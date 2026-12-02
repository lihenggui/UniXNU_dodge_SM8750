#!/usr/bin/env python3
"""Build and verify the Dodge iPadOS 27 Metal/Turnip addon on a Linux host."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shlex
import shutil
import struct
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = Path(os.environ.get("DODGE_REFERENCE", ROOT if (ROOT / ".toolchains").is_dir()
                                else ROOT.parent.parent)).resolve()
UPSTREAM = REFERENCE / "sources/UniXNU"
OUT = ROOT / "build/ipados27-dodge-metal"
BUILD = OUT / "upstream"
REPORT = ROOT / "reports/public/ipados27-dodge-metal.json"
FRONTEND = UPSTREAM / "drivers/AdrenoMetal"
COMPONENT = "bfb49d4e7230e03898a51dea0d51c2ba79e69645"
SDK_REV = "4a48e5409f8ea6ac422c44d91b86fa0f8ae010ff"
RUST_SOURCE_SHA = "0e977492aed5ff137815bf9b4b796e8a85b80fb2367ed64e82d5c5839870f2bf"
LLD_RELEASE = "24~++20261117042646+59551e9f844e-1~exp1~20261117042658.3439"
LLD_PACKAGES = {
    "libllvm24": "4b0942759d22b1e827946b2ef2ab3b78e2d5d41aaa93c7538f8861f23ac84bf1",
    "lld-24": "487684986025a219052e3901e8572706d753c07d3276dc0998d2e51a61b4a641",
}
TARGET = "arm64e-apple-ios27.0"
RUST = REFERENCE / ".toolchains/rust-gpu"
LLVM = RUST / "lib/rustlib/x86_64-unknown-linux-gnu/bin"
CLANG = REFERENCE / ".toolchains/xnu-linux/llvm/bin"
GPU_HOST = REFERENCE / ".toolchains/gpu-host"
PYTHON = REFERENCE / ".venv-gpu/bin/python"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def git(path, *args, **kwargs):
    return subprocess.check_output(["git", "-C", path, *args], timeout=180, **kwargs)


def run(args, *, log=None, **kwargs):
    if log is None:
        return subprocess.run(args, check=True, timeout=120, **kwargs)
    with log.open("wb") as stream:
        result = subprocess.run(args, stdout=stream, stderr=subprocess.STDOUT, timeout=3600, **kwargs)
    require(result.returncode == 0, f"{Path(args[0]).name} failed. See {log.relative_to(ROOT)}")
    return result


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def wrapper(path, text):
    if path.is_symlink():
        path.unlink()
    if not path.exists() or path.read_text() != text:
        path.write_text(text)
        path.chmod(0o755)


def link(path, target):
    if path.is_symlink() and path.resolve() != Path(target).resolve():
        path.unlink()
    if not path.exists():
        path.symlink_to(target)


def prepare_sdk(requested):
    if requested:
        source = requested.resolve()
        origin = {"source": "supplied iPhoneOS SDK"}
    else:
        repo = OUT / "sdk"
        if not (repo / ".git").is_dir():
            repo.mkdir(exist_ok=True)
            run(["git", "init", "-q", repo])
        if not (repo / "iPhoneOS27.0.sdk/SDKSettings.json").is_file():
            run(["git", "-C", repo, "config", "remote.origin.url", "https://github.com/xybp888/iOS-SDKs.git"])
            run(["git", "-C", repo, "config", "remote.origin.promisor", "true"])
            run(["git", "-C", repo, "config", "remote.origin.partialclonefilter", "blob:none"])
            run(["git", "-C", repo, "sparse-checkout", "set", "iPhoneOS27.0.sdk"])
            run(["git", "-C", repo, "fetch", "--depth", "1", "--filter=blob:none", "origin", SDK_REV],
                log=OUT / "sdk-fetch.log")
            run(["git", "-C", repo, "checkout", "--quiet", "--detach", "FETCH_HEAD"], log=OUT / "sdk-checkout.log")
        require(git(repo, "rev-parse", "HEAD", text=True).strip() == SDK_REV and
                not git(repo, "status", "--porcelain"), "iOS 27 SDK mirror differs from its pin")
        source = repo / "iPhoneOS27.0.sdk"
        origin = {"source": "xybp888/iOS-SDKs mirror", "revision": SDK_REV}
    settings = source / "SDKSettings.json"
    require(json.loads(settings.read_text())["Version"] == "27.0", "An iPhoneOS 27.0 SDK is required")
    sdk = OUT / "linux-sdk/iPhoneOS27.0.sdk"
    receipt = sdk.parent / "source"
    if not receipt.exists() or receipt.read_text() != str(source):
        if sdk.exists():
            shutil.rmtree(sdk)
        shutil.copytree(source, sdk, symlinks=True)
        for path in sdk.rglob("*.tbd"):
            if path.is_symlink():
                continue
            original = path.read_bytes()
            # LLD 22 understands arm64e-ios. Remove only the newer sibling
            # from target lists that also contain arm64e-ios.
            adjusted = re.sub(rb"(arm64e-ios), *arm64e\.x1-ios\b", rb"\1", original)
            if original != adjusted:
                path.write_bytes(adjusted)
        receipt.write_text(str(source))
    return sdk, {**origin, "version": "27.0", "settings_sha256": sha(settings),
                 "linker_adapter": "Removed paired arm64e.x1-ios aliases from staged TAPI stubs for the Linux linker."}


def prepare_tools(sdk):
    tools = OUT / "bin"
    tools.mkdir(exist_ok=True)
    # The Rust toolchain's older lld has no authenticated Mach-O relocations.
    packages = OUT / "llvm24"
    packages.mkdir(exist_ok=True)
    for name, checksum in LLD_PACKAGES.items():
        archive = packages / (name + ".deb")
        if not archive.is_file():
            url = "https://apt.llvm.org/jammy/pool/main/l/llvm-toolchain-snapshot/"
            run(["curl", "-fsSL", "--retry", "2", url + f"{name}_{LLD_RELEASE}_amd64.deb", "-o", archive])
        require(sha(archive) == checksum, f"{name} package digest mismatch")
    linker = packages / "usr/lib/llvm-24/bin/ld64.lld"
    if not linker.is_file():
        for name in LLD_PACKAGES:
            run(["dpkg-deb", "-x", packages / (name + ".deb"), packages])
    link(tools / "glslangValidator", GPU_HOST / "bin/glslang")
    link(tools / "nm", LLVM / "llvm-nm")
    for name in ("clang", "clang++"):
        wrapper(tools / name, f"""#!/bin/bash
for arg in "$@"; do
    case "$arg" in
        arm64e-apple-ios*|--target=arm64e-apple-ios*)
            exec {shlex.quote(str(CLANG / name))} -mlinker-version=1115 --ld-path={shlex.quote(str(linker))} -Qunused-arguments "$@"
            ;;
    esac
done
exec /usr/bin/{name}-14 "$@"
""")
    wrapper(tools / "xcrun", f"""#!/bin/bash
if [[ $1 == --sdk ]]; then shift 2; fi
case "$1" in
    --show-sdk-path) printf '%s\n' {shlex.quote(str(sdk))} ;;
    --find) case "$2" in
        clang*) printf '%s\n' {shlex.quote(str(tools))}/"$2" ;;
        ar|strip) printf '%s\n' "/usr/bin/llvm-$2-14" ;;
        *) exit 2 ;;
    esac ;;
    *) exec "$@" ;;
esac
""")
    local_rust = OUT / "rust"
    rustlib = local_rust / "lib/rustlib"
    rustbin = local_rust / "bin"
    rustlib.mkdir(parents=True, exist_ok=True)
    rustbin.mkdir(exist_ok=True)
    if not (rustlib / "src/rust/library/Cargo.lock").exists():
        archive = OUT / "rust-src.tar.xz"
        if not archive.is_file():
            run(["curl", "-fsSL", "--retry", "2", "https://static.rust-lang.org/dist/rust-src-1.98.0.tar.xz",
                 "-o", archive])
        require(sha(archive) == RUST_SOURCE_SHA, "Rust 1.98.0 source archive digest mismatch")
        run(["tar", "xf", archive, "--strip-components=2", "-C", local_rust])
    link(rustlib / "x86_64-unknown-linux-gnu", LLVM.parent)
    link(rustbin / "llvm-as", LLVM / "llvm-as")
    wrapper(rustbin / "rustc", "#!/bin/bash\nexec " + shlex.join(
        [str(RUST / "bin/rustc"), "--sysroot", str(local_rust)]) + ' "$@"\n')
    wrapper(rustbin / "cargo", '#!/bin/bash\nif [[ $1 == +1.98.0 ]]; then shift; fi\nexec ' +
            shlex.quote(str(RUST / "bin/cargo")) + ' "$@"\n')
    version = run([RUST / "bin/rustc", "--version"], capture_output=True, text=True).stdout
    require(version.startswith("rustc 1.98.0 "), "Expected Rust 1.98.0")
    return dict(os.environ, LD_LIBRARY_PATH=str(packages / "usr/lib/x86_64-linux-gnu"),
                PATH=f"{tools}:{rustbin}:{GPU_HOST / 'usr/bin'}:{os.environ['PATH']}",
                CARGO_HOME=str(OUT / "cargo"), CARGO_BUILD_JOBS="4", CARGO_HTTP_MULTIPLEXING="false",
                RUSTC=str(rustbin / "rustc"), SDKROOT=str(sdk), CC_arm64e_apple_ios=str(tools / "clang"))


def prepare_sources():
    require(git(FRONTEND, "rev-parse", "HEAD", text=True).strip() == COMPONENT and
            not git(FRONTEND, "status", "--porcelain"), "AdrenoMetal checkout must match bfb49d4e")
    stage = BUILD / "scripts"
    (stage / "data").mkdir(parents=True, exist_ok=True)
    (BUILD / ".cache").mkdir(exist_ok=True)
    link(BUILD / "drivers", UPSTREAM / "drivers")
    link(BUILD / "patches", UPSTREAM / "patches")
    link(BUILD / ".cache/mesa-venv", PYTHON.parent.parent)
    for name in ("build-adreno-metal-bridge.py", "check-metal-runtime-interface.py", "mesa_patch_identity.py",
                 "data/gpu-metal-vulkan-inputs.json", "data/adreno-compiler-inputs.json"):
        shutil.copyfile(UPSTREAM / "scripts" / name, stage / name)
    translator_pin = json.loads((stage / "data/gpu-metal-vulkan-inputs.json").read_text())["translator"]
    translator = OUT / "translator-probe"
    if not (translator / "Cargo.toml").is_file():
        translator.mkdir(exist_ok=True)
        run(["git", "init", "-q", translator])
        run(["git", "-C", translator, "fetch", "--depth", "1", translator_pin["repository"], translator_pin["commit"]],
            log=OUT / "translator-fetch.log")
        run(["git", "-C", translator, "checkout", "--quiet", "--detach", "FETCH_HEAD"])
    mesa_pin = json.loads((stage / "data/adreno-compiler-inputs.json").read_text())
    mesa = OUT / "mesa-copy"
    if not (mesa / "meson.build").is_file():
        source = REFERENCE / "sources/mesa"
        require(git(source, "rev-parse", "HEAD", text=True).strip() == mesa_pin["mesa"]["commit"] and
                not git(source, "status", "--porcelain"), "Unexpected baseline Mesa source")
        shutil.copytree(source, mesa, symlinks=True, dirs_exist_ok=True)
        for patch in mesa_pin["patches"]:
            run(["git", "-C", mesa, "apply", "--whitespace=nowarn", UPSTREAM / patch])
    recipe = (UPSTREAM / "scripts/build-turnip-darwin.py").read_text()
    recipe = recipe.replace("SOURCE = ROOT / '.cache/mesa-work'", f"SOURCE = Path({str(mesa)!r})")
    recipe = recipe.replace("'-j6'", "'-j4'")
    # Keep the response file/link setup from upstream, adding an ad-hoc
    # signature to link outputs so the post-link fixups can be rehashed.
    recipe = recipe.replace("setup += ['--cross-file', cross]",
                            "setup += ['--cross-file', cross, '-Dcpp_link_args=' + "
                            "repr(flags + ['-Wl,-adhoc_codesign'])]")
    (stage / "build-turnip-darwin.py").write_text(recipe)
    return translator, translator_pin["commit"], mesa, mesa_pin["mesa"]["commit"]


def bridge_build(translator, env):
    run([PYTHON, BUILD / "scripts/build-adreno-metal-bridge.py", "--target", "ios27", "--source", translator,
         "--reuse-current"], log=OUT / "exact-bridge-build.log", env=env)
    archive = BUILD / "build/adreno-metal-bridge/ios27/libadreno_metal_bridge.a"
    attestation = json.loads(archive.with_suffix(".a.json").read_text())
    require(attestation["sha256"] == sha(archive) and attestation["identity"]["component"] == COMPONENT and
            attestation["identity"]["target"] == "ios27", "Rust bridge output differs from its build identity")
    return archive, attestation["identity"]


def turnip_build(env):
    run([PYTHON, BUILD / "scripts/build-turnip-darwin.py", "--target", "ios27"],
        log=OUT / "turnip-exact-build.log", env=env)
    return BUILD / "build/mesa-tu-ios27/src/freedreno/vulkan/libvulkan_freedreno.dylib"


def smoke_shaders(stage, env):
    lines = ["#pragma once", "#include <stdint.h>"]
    results = {}
    for source in sorted((FRONTEND / "shaders").glob("smoke_*")):
        spv = stage / (source.name + ".spv")
        run(["glslangValidator", "-V", "--target-env", "vulkan1.1", source, "-o", spv], env=env, capture_output=True)
        run(["spirv-val", "--target-env", "vulkan1.1", spv], env=env, capture_output=True)
        words = struct.unpack("<" + "I" * (spv.stat().st_size // 4), spv.read_bytes())
        lines.append("static const uint32_t kSpv_" + source.name.replace(".", "_") + "[] = {" +
                     ",".join(map(hex, words)) + "};")
        results[source.name] = sha(spv)
    require(len(results) >= 3, "Smoke shader inputs are incomplete")
    (stage / "NativeTurnipShaders.h").write_text("\n".join(lines) + "\n")
    return results



def check_failed_scheduling(stage, frontend):
    # Exercise the upstream transition on Linux. Only translate the NSArray,
    # block iteration and lock syntax to host equivalents. The Darwin fixture
    # is separately cross-compiled with the real SDK types.
    first = frontend.index(" NSArray *scheduledHandlers=nil;\n bool leaveScheduling=false;")
    last = frontend.index(" if(!watched.empty())", first)
    transition = frontend[first:last]
    for old, new in (
        ("NSArray *scheduledHandlers=nil;", "Handlers scheduledHandlers;"),
        ("NSArray *completedHandlers;", "Handlers completedHandlers;"),
        ("std::lock_guard<std::mutex> lock(_callbackLock);", "std::lock_guard<std::mutex> lock(_callbackLock);"),
        ("YES", "true"),
        ("[_scheduledHandlers copy]", "_scheduledHandlers"),
        ("[_completedHandlers copy]", "_completedHandlers"),
        ("[_scheduledHandlers removeAllObjects]", "_scheduledHandlers.clear()"),
        ("[_completedHandlers removeAllObjects]", "_completedHandlers.clear()"),
        ("for(MTLCommandBufferHandler block in scheduledHandlers)block((id<MTLCommandBuffer>)self);",
         "for(const auto &block : scheduledHandlers) block();"),
        ("dispatch_group_leave(self->_schedulingHandlers);", "++signaled;"),
    ):
        require(old in transition, "Upstream completion transition changed")
        transition = transition.replace(old, new)
    fixture = stage / "failed-scheduling-host.cpp"
    fixture.write_text("""#include <cassert>
#include <functional>
#include <mutex>
#include <vector>
using Handlers = std::vector<std::function<void()>>;
void check(bool alreadyScheduled) {
    std::mutex _callbackLock;
    bool _schedulingDelivered = alreadyScheduled;
    bool _completionDelivered = false;
    unsigned scheduled = alreadyScheduled, signaled = alreadyScheduled, completed = 0;
    auto onScheduled = [&] { assert(completed == 0); ++scheduled; };
    Handlers _scheduledHandlers;
    if (!alreadyScheduled) _scheduledHandlers.push_back(onScheduled);
    Handlers _completedHandlers{[&] {
        assert(scheduled == 1 && signaled == 1);
        ++completed;
    }};
""" + transition + """
    for (const auto &block : completedHandlers) block();
    assert(_schedulingDelivered && _completionDelivered);
    assert(_scheduledHandlers.empty() && _completedHandlers.empty());
    assert(scheduled == 1 && signaled == 1 && completed == 1);
}
int main() { check(false); check(true); }
""")
    binary = stage / "failed-scheduling-host"
    run(["clang++-14", "-std=c++17", "-O1", "-g", "-fno-pie", "-no-pie",
         "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
         "-fno-sanitize-recover=all", fixture, "-o", binary])
    run([binary], env=dict(os.environ, ASAN_OPTIONS="halt_on_error=1:detect_leaks=1",
                           UBSAN_OPTIONS="halt_on_error=1"))
    return 2

def check_client(stage, mesa, translator, sdk, env):
    source = stage / "MetalClientContract.cpp"
    source.write_text("""#include "NativeAdrenoABI.h"
static_assert(NativeAdrenoMethodSubmitManifest == 19);
static_assert(NativeAdrenoMethodGetSurfaceGen == 20);
static_assert(sizeof(NativeAdrenoAbiSubmitAccessLegacy) == 16);
static_assert(sizeof(NativeAdrenoAbiSubmitAccess) == 24);
static_assert(sizeof(NativeAdrenoAbiSubmitManifest) == 4080);
static_assert(sizeof(NativeAdrenoAbiSurfaceGenQuery) == 8);
static_assert(sizeof(NativeAdrenoAbiSurfaceGenReply) == 8);
static_assert(60 * sizeof(NativeAdrenoAbiSubmitAccessLegacy) == 40 * sizeof(NativeAdrenoAbiSubmitAccess));
""")
    run([CLANG / "clang++", "-target", TARGET, "-isysroot", sdk, "-std=c++17", "-Werror",
         "-I", UPSTREAM / "drivers/Adreno740", "-c", source, "-o", stage / "MetalClientContract.o"])
    turnip = (mesa / "src/freedreno/vulkan/tu_knl_darwin.cc").read_text()
    frontend = (FRONTEND / "NativeBridgeMetalFrontend.mm").read_text()
    vulkan = (mesa / "src/freedreno/vulkan/tu_image.cc").read_text()
    methods = ("dw_call(NativeAdrenoMethodSubmitManifest", "dw_call(NativeAdrenoMethodGetSurfaceGen",
               "NativeAdrenoAbiSubmitAccessLegacy legacy[", "NativeAdrenoManifestFlagHasCpuTags")
    require(all(name in turnip for name in methods), "Turnip client omits a required manifest/surface-generation path")
    require("static_cast<MTLBarrierScope>(1u<<2)" in frontend, "iOS barrier scope compatibility fix missing")
    scheduling = frontend[frontend.index("bool leaveScheduling=false;"):]
    require(scheduling.index("in scheduledHandlers") < scheduling.index("in completedHandlers"),
            "Failed-command-buffer handler order changed")
    runtime = (translator / "crates/metal2vulkan-runtime/src/texture.rs").read_text()
    require(".tiling(vk::ImageTiling::OPTIMAL)" in runtime and
            all(name in vulkan for name in ("VK_IMAGE_TILING_LINEAR", "ubwc_possible", "TILE6_3")),
            "Vulkan optimal-tiling and Turnip tile/UBWC selection contracts differ")
    require(re.search(r"fn host_import_range\(&self\) -> Option<crate::obs3::ImportedRange> \{\s*self.host_import\s*\}",
                      runtime), "Runtime host-import path lost its cached lookup")
    run([CLANG / "clang++", "-target", TARGET, "-isysroot", sdk, "-std=c++17", "-fobjc-arc",
         "-Wno-unguarded-availability-new", "-I", mesa / "include", "-c", FRONTEND / "bridge/scheduled_host.mm",
         "-o", stage / "scheduled_host.o"], env=env, log=stage / "scheduled-compile.log")
    cases = check_failed_scheduling(stage, frontend)
    return {"method_19_entry_bytes": [16, 24], "method_20_query_reply_bytes": [8, 8],
            "ios_barrier_scope": "Compiled from bfb49d4e against the iOS 27 headers",
            "failed_command_buffer": {"host_transition_cases": cases, "darwin_fixture": "cross-compiled",
                                      "scope": "Scheduled handler order and exactly-once delivery on refusal."},
            "layout": "The bridge requests Vulkan optimal tiling and Turnip selects TILED/UBWC for eligible images. "
                      "Imported IOSurface scanout layout was not exercised.",
            "cached_host_import": True}


def shader_validation(translator, mesa, env):
    stage = OUT / "shader-probe"
    stage.mkdir(exist_ok=True)
    lock = json.loads((ROOT / "upstream.lock.json").read_text())
    base = REFERENCE / lock["a830_metal_reference"]["path"] / "tools/MetalVulkanProbe.rs"
    require(git(base.parent, "rev-parse", "HEAD", text=True).strip() ==
            lock["a830_metal_reference"]["revision"], "Unexpected offline consumer source revision")
    source = stage / "MetalVulkanProbe.rs"
    shutil.copyfile(base, source)
    for key in ("metal_translation_consumer_patch", "metal_translation_tile_overlay"):
        spec = lock[key]
        patch = ROOT / spec["path"]
        require(sha(patch) == spec["sha256"], "Offline consumer patch digest mismatch")
        run(["git", "apply", "--directory=" + str(stage.relative_to(ROOT)), patch], cwd=ROOT)
    consumer = source.read_text()
    require("DevicePolicy::default().exact_answers()" in consumer and "Device::new(description" in consumer,
            "Offline consumer API changed")
    source.write_text(consumer.replace("DevicePolicy::default().exact_answers()",
                                       "if tile { DevicePolicy::RESIDENT_TABLES } else { DevicePolicy::default() }")
                      .replace("Device::new(description", "Device::from_queries(description")
                      .replace('"exact_answers+exact_sampling"',
                               'if tile { "resident_tables" } else { "runtime_default" }'))
    manifest = stage / "Cargo.toml"
    manifest.write_text(f"""[package]
name = "native-metal-vulkan-probe"
version = "0.1.0"
edition = "2021"
rust-version = "1.98"
[workspace]
[[bin]]
name = "adreno-metal-vulkan-probe"
path = {json.dumps(str(source))}
[dependencies]
metal2vulkan = {{ path = {json.dumps(str(translator / 'crates/metal2vulkan'))}, features = ["serde"] }}
serde_json = "=1.0.154"
[profile.release]
incremental = true
""")
    run([OUT / "rust/bin/cargo", "build", "--release", "--manifest-path", manifest, "-j4"],
        env=env, log=stage / "build.log")
    binary = stage / "target/release/adreno-metal-vulkan-probe"
    require(binary.read_bytes()[:5] == b"\x7fELF\x02" and
            "libvulkan" not in run(["readelf", "-d", binary], capture_output=True, text=True).stdout,
            "AIR probe must run without a Vulkan loader")
    fixture = translator / "crates/metal2vulkan-validation"
    floor = fixture / "profiles/runtime-floor.json"
    profile = stage / "turnip-declared-profile.json"
    features = json.loads(floor.read_text())
    advertised = (mesa / "src/freedreno/vulkan/tu_device.cc").read_text()
    values = features["capabilities"]["vulkan10requirements"]["features"]["VkPhysicalDeviceFeatures"]
    for name in ("shaderStorageImageReadWithoutFormat", "shaderStorageImageWriteWithoutFormat"):
        require(re.search(r"\b" + name + r"\s*=\s*true[;,]", advertised), "Turnip feature declaration changed")
        values[name] = True
    write_json(profile, features)
    colors = stage / "colors.json"
    write_json(colors, {"0": "BGRA8Unorm"})
    scratch = BUILD / "build/adreno-metal-bridge"
    examples, scanout = scratch / "runtime_examples.air", scratch / "scanout_convert.air"
    tiles = []
    for name in ("kernel_imageblock_word", "kernel_implicit_imageblock_half4"):
        air = stage / (name + ".air")
        run([LLVM / "llvm-as", fixture / f"fixtures/public/{name}.ll", "-o", air])
        tiles.append(air)
    cases = {
        "compute-buffer": [profile, examples, "scale_and_offset"],
        "compute-texture": [profile, examples, "invert_texels"],
        "render-colored": ["--color-attachments", colors, profile, examples, "colored_vertex", examples, "colored_fragment"],
        "scanout-opaque": [profile, scanout, "scanout_opaque"],
        "scanout-convert": [profile, scanout, "scanout_convert"],
        "tile-word": ["--tile", profile, tiles[0], "imageblock_word"],
        "tile-attachment": ["--tile", "--color-attachments", colors, profile, tiles[1], "kernel_implicit_imageblock_half4"],
    }
    compiled = {}
    for name, arguments in cases.items():
        result = subprocess.run([binary, *arguments], capture_output=True, timeout=30)
        (stage / (name + ".log")).write_bytes(result.stderr)
        require(result.returncode == 0, f"AIR translation failed for {name}: {result.stderr.decode().strip()}")
        value = json.loads(result.stdout)
        require(value["gpu_execution"] is False and value["validation_envs"] and value["stages"],
                f"No offline validation contract for {name}")
        compiled[name] = []
        for index, module in enumerate(value["stages"]):
            words = module["spirv"]
            require(5 <= len(words) <= 1024 * 1024 and words[0] == 0x07230203, f"Malformed SPIR-V for {name}")
            spv = stage / f"{name}-{index}.spv"
            spv.write_bytes(struct.pack(f"<{len(words)}I", *words))
            for target in value["validation_envs"]:
                run(["spirv-val", "--target-env", target, *value["validation_relaxations"], spv],
                    env=env, capture_output=True)
            compiled[name].append({"entry": module["entry_point"], "sha256": sha(spv)})
    malformed = stage / "truncated.bc"
    malformed.write_bytes(b"BC\xc0\xde")
    controls = [
        ["--list", malformed],
        [profile, examples, "__missing__"],
        [profile, examples, "colored_fragment"],
        ["--tile", profile, examples, "colored_vertex"],
        [profile, examples, "colored_vertex", examples, "colored_fragment"],
    ]
    for arguments in controls:
        invalid = subprocess.run([binary, *arguments], capture_output=True, timeout=30)
        require(invalid.returncode == 2 and not invalid.stdout and invalid.stderr.startswith(b"REFUSED:"),
                "Translator accepted an invalid pipeline")
    return {"pipelines": compiled, "negative_controls": len(controls), "profile_sha256": sha(profile),
            "tile_policy": "Offline resident-table policy for imageblock fixtures", "gpu_execution": False}


def cache_validation(mesa):
    stage = OUT / "cache-host"
    stage.mkdir(exist_ok=True)
    # Reuse the repository's source-hash checks and pthread/sanitizer fixture.
    # Run it with its output redirected into this task's build directory.
    script = """
import json
import sys
from pathlib import Path
import check_native_a830_cache as checks
checks.ROOT, checks.OUT, mesa = map(Path, sys.argv[1:])
checks.REPORT = checks.OUT / "cache.json"
sys.argv = [sys.argv[0]]
checks.main()
lock = json.loads((checks.ROOT / "upstream.lock.json").read_text())
overlay = checks.production(lock, False)
for path, names in [
    (checks.PIPELINE, ("tu_pipeline_cache_lookup", "tu_pipeline_cache_insert")),
    (checks.DARWIN, ("darwin_collect_retired", "dw_wait_fence_locked_free")),
]:
    for name in names:
        if checks.function((mesa / path).read_text(), name) != checks.function((overlay / path).read_text(), name):
            raise SystemExit("Built Turnip function differs from the host-verified function: " + name)
"""
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    env["PYTHONPATH"] = os.pathsep.join(map(str, [ROOT / "scripts", UPSTREAM / "kits/XnuPrelink"]))
    run([PYTHON, "-c", script, REFERENCE, stage, mesa], env=env, log=stage / "verify.log")
    result = json.loads((stage / "cache.json").read_text())
    return {"cases": result["cases"], "concurrent_lookups": result["concurrent_lookups"],
            "sanitizers": result["sanitizers"],
            "scope": "Pipeline-cache lookup/insert and fence/retirement functions match the built Turnip. "
                     "The BO-allocation cases use the existing Dodge A830 overlay.",
            "source_sha256": {Path(path).name: digest for path, digest in result["source_sha256"].items()}}


PAC_RENAMES = {
    "_pthread_create": "_nmb_pac_pthread_create", "__tlv_atexit": "_nmb_pac_tlv_atexit",
    "_atexit": "_nmb_pac_atexit", "___cxa_atexit": "_nmb_pac_cxa_atexit",
    "__dyld_register_func_for_add_image": "_nmb_pac_dyld_register_func_for_add_image",
    "__Unwind_Backtrace": "_nmb_pac_Unwind_Backtrace", "_dlsym": "_nmb_pac_dlsym",
}


def plugin_build(stage, sdk, mesa, archive, identity, turnip, env):
    bundle = stage / "NativeAdrenoMetal.bundle"
    bundle.mkdir(exist_ok=True)
    profile = json.loads((turnip.parents[3] / "builtin-build-profile.json").read_text())
    build_id = hashlib.sha256()
    for path in sorted(FRONTEND.rglob("*")):
        relative = path.relative_to(FRONTEND)
        if path.is_file() and relative.parts[0] != "tools" and path.suffix in (".h", ".mm", ".cpp", ".rs", ".patch"):
            build_id.update(str(relative).encode())
            build_id.update(path.read_bytes())
    base = ["-target", TARGET, "-isysroot", sdk, "-O2", "-g", "-Wall", "-Wextra", "-Werror",
            "-fstack-protector-strong", f'-DNATIVE_METAL_BUILD_ID="{build_id.hexdigest()}"']
    includes = ["-I", UPSTREAM / "drivers/Adreno740", "-I", UPSTREAM / "kits/AdrenoPM4",
                "-I", mesa / "include", "-I", stage]
    sources = (FRONTEND / "NativeAdrenoMetalPlugin.mm", FRONTEND / "NativeBridgeMetalFrontend.mm",
               UPSTREAM / "kits/AdrenoPM4/AdrenoPM4.c", FRONTEND / "bridge/RustPacBoundary.c")

    def build_unit(source):
        obj = stage / (source.stem + ".o")
        if source.suffix == ".mm":
            language = ["-std=c++17", "-fobjc-arc", "-Wno-deprecated-declarations", "-Wno-unused-but-set-global"]
        else:
            language = ["-std=c11"]
        run([OUT / "bin/clang", *base, *includes, *language, "-c", source, "-o", obj], env=env,
            log=obj.with_suffix(".log"))
        return obj

    with ThreadPoolExecutor(max_workers=4) as workers:
        objects = list(workers.map(build_unit, sources))
    pac_archive = stage / "libadreno_metal_bridge_pac.a"
    run([LLVM / "llvm-objcopy", *[f"--redefine-sym={src}={dst}" for src, dst in PAC_RENAMES.items()],
         archive, pac_archive], env=env)
    exe = bundle / "NativeAdrenoMetal"
    link_map = stage / "NativeAdrenoMetal.map"
    run([OUT / "bin/clang++", *base, "-bundle", *objects, pac_archive, "-Wl,-dead_strip",
         "-Wl,-adhoc_codesign", "-Wl,-map," + str(link_map), "-lobjc", "-framework", "Foundation",
         "-framework", "Metal", "-framework", "IOSurface", "-o", exe], env=env, log=stage / "link.log")
    run([PYTHON, UPSTREAM / "scripts/rust-pac-rewrite.py", exe, link_map, pac_archive.name],
        log=stage / "pac.log", env=env)
    dylib = bundle / turnip.name
    shutil.copyfile(turnip, dylib)
    run([PYTHON, UPSTREAM / "scripts/macho-self-bind-weak-imports.py", dylib],
        env=env, log=stage / "turnip-bind.log")
    (_, _, _, _, turnip_uuid), signatures = seal(dylib, 6)
    _, plugin_signature = seal(exe, 8)
    (bundle / "Info.plist").write_bytes(plistlib.dumps(dict(
        CFBundleIdentifier="org.blu-sharky.NativeAdrenoMetal", CFBundleExecutable=exe.name,
        CFBundlePackageType="BNDL", CFBundleVersion="1", CFBundleShortVersionString="1",
        NSPrincipalClass="NativeAdrenoMetalDevice", MinimumOSVersion="27.0")))
    write_json(bundle / "gpu-build.json", {
        "metal_source_sha256": build_id.hexdigest(), "target": "ios27", "component": COMPONENT,
        "bridge_component": identity["component"], "runtime": identity["runtime"], "turnip_uuid": turnip_uuid,
        "cache_build": identity["runtime"] + "-" + turnip_uuid,
        "turnip": {key: profile[key] for key in ("source_id", "embedded_pack_sha256", "builtin_pack_required")},
    })
    return bundle, {exe.name: plugin_signature, dylib.name: signatures}


def code_directory(data, kind):
    require(len(data) >= 32 and struct.unpack_from("<4I", data) ==
            (0xfeedfacf, 0x0100000c, 0x80000002, kind), "Expected iOS PAC00 arm64e Mach-O")
    count, commands = struct.unpack_from("<2I", data, 16)
    offset, end = 32, 32 + commands
    require(end <= len(data), "Truncated Mach-O load commands")
    seen = {}
    for _ in range(count):
        require(offset + 8 <= end, "Truncated Mach-O command header")
        command, size = struct.unpack_from("<II", data, offset)
        require(size >= 8 and size % 8 == 0 and offset + size <= end, "Malformed Mach-O command")
        if command in (0x1b, 0x1d, 0x32, 0x80000034):
            require(command not in seen, "Repeated Mach-O load command")
            seen[command] = (offset, size)
        offset += size
    require(offset == end and all(command in seen for command in (0x1b, 0x1d, 0x32, 0x80000034)),
            "Missing UUID, signature, deployment target or arm64e fixups")
    version, size = seen[0x32]
    require(size >= 24 and struct.unpack_from("<III", data, version + 8) == (2, 27 << 16, 27 << 16),
            "Expected iOS 27 deployment and SDK")
    uid, size = seen[0x1b]
    require(size == 24, "Malformed UUID")
    identifier = data[uid + 8:uid + size].hex()
    sig, size = seen[0x1d]
    require(size == 16, "Malformed LC_CODE_SIGNATURE")
    signed, extent = struct.unpack_from("<II", data, sig + 8)
    require(signed >= end and signed + extent == len(data) and extent >= 20, "Code signature out of bounds")
    magic, length, slots = struct.unpack_from(">III", data, signed)
    require(magic == 0xfade0cc0 and 12 + slots * 8 <= length <= extent, "Malformed signature superblob")
    primary = [pos for slot, pos in (struct.unpack_from(">II", data, signed + 12 + i * 8)
                                    for i in range(slots)) if slot == 0]
    require(len(primary) == 1 and 12 + slots * 8 <= primary[0] <= length - 48, "Missing CodeDirectory")
    start = signed + primary[0]
    magic, size, version, flags, hashes, name, special, pages, limit, width, kind, platform, page, _ = (
        struct.unpack_from(">9I4BI", data, start))
    require(magic == 0xfade0c02 and version >= 0x20100 and size <= length - primary[0] and flags & 2,
            "Expected an ad-hoc CodeDirectory")
    require((width, kind, platform, page, special) == (32, 2, 0, 12, 0) and
            struct.unpack_from(">I", data, start + 44)[0] == 0 and limit == signed and
            pages == (limit + 4095) // 4096 and 48 <= name < hashes and hashes + pages * 32 <= size,
            "Expected complete 4 KiB SHA-256 page coverage")
    return start, size, hashes, pages, identifier


def signature_pages(data, start, base, count, signed):
    for page in range(count):
        position = start + base + page * 32
        digest = hashlib.sha256(data[page * 4096:min(signed, (page + 1) * 4096)]).digest()
        yield position, digest


def seal(path, kind):
    # PAC and weak-bind fixups update loadable bytes in place. Rehash the
    # owner's existing linker-generated ad-hoc CodeDirectory after the edits.
    data = bytearray(path.read_bytes())
    coordinates = code_directory(data, kind)
    start, size, hashes, pages, identifier = coordinates
    def limit(blob):
        return struct.unpack_from(">I", blob, start + 32)[0]

    for pos, digest in signature_pages(data, start, hashes, pages, limit(data)):
        data[pos:pos + 32] = digest
    path.write_bytes(data)
    final = path.read_bytes()
    require(code_directory(final, kind) == coordinates, "Signature layout changed during signing")
    for pos, expected in signature_pages(final, start, hashes, pages, limit(final)):
        require(final[pos:pos + 32] == expected, "CodeDirectory page hash readback failed")
    damaged = bytearray(final)
    damaged[limit(final) - 1] ^= 1
    require(any(damaged[pos:pos + 32] != expected for pos, expected in
                signature_pages(damaged, start, hashes, pages, limit(final))), "Page tamper control passed")
    return coordinates, {"cdhash": hashlib.sha256(final[start:start + size]).hexdigest()[:40],
                         "hash_page_bytes": 4096, "signed_pages": pages, "macho_uuid": identifier,
                         "sha256": sha(path), "tamper_control": "rejected"}


def package(stage, bundle, signatures, env):
    sys.path.insert(0, str(UPSTREAM / "kits/XnuPrelink"))
    from build_native_a830_addon import modules, unpack_addon

    publish = stage / "gpuaddon.bin"
    temporary = stage / ".gpuaddon.tmp"
    temporary.unlink(missing_ok=True)
    run([PYTHON, UPSTREAM / "scripts/make-gpu-addon.py", "--publish", "--no-daemon", temporary],
        env={**env, "ADRENO_PLUGIN_DIR": str(stage)}, capture_output=True)
    data = temporary.read_bytes()
    files = unpack_addon(data)
    prefix = "addons/NativeAdrenoMetal.bundle/"
    expected = {prefix + p.name: {"sha256": sha(p), "mode": 0o755 if p.name in signatures else 0o644,
                                   "bytes": p.stat().st_size} for p in bundle.iterdir()}
    expected["addons/NativeAdrenoMetal.publish"] = {
        "sha256": hashlib.sha256(b"1\n").hexdigest(), "mode": 0o644, "bytes": 2}
    require(files == expected, "NGPUADD2 payload differs from the verified bundle")
    temporary.replace(publish)

    hashes = sorted(bytes.fromhex(item["cdhash"]) for item in signatures.values())
    require(len(hashes) == len(set(hashes)) == 2, "Expected two distinct owner code hashes")
    identifier = uuid.uuid5(uuid.NAMESPACE_URL, "Dodge/iPadOS27/" + "".join(code.hex() for code in hashes))
    owner = struct.pack("<I16sI", 2, identifier.bytes, len(hashes))
    owner += b"".join(code + bytes([2, 0, 0, 0]) for code in hashes)
    trust = struct.pack("<II", 1, 8) + owner
    verified, = modules(trust)
    require(verified == owner and [verified[pos:pos + 20] for pos in range(24, len(verified), 24)] == hashes,
            "Disagreement between the TrustCache and signed binary CDHashes")
    trust_path = stage / "owner-trust.bundle"
    trust_path.write_bytes(trust)
    manifest = {"cdhash": signatures["NativeAdrenoMetal"]["cdhash"],
                "turnip_cdhash": signatures["libvulkan_freedreno.dylib"]["cdhash"],
                "bundle": bundle.name, "trust_cache_version": 2, "hash_page_bytes": 4096}
    write_json(stage / "trust.json", manifest)
    return {"format": "NGPUADD2", "sha256": sha(publish), "files": files,
            "trust_cache": {**manifest, "modules": 1, "entries": len(hashes), "sha256": sha(trust_path)}}


def dodge_gpu(mesa):
    names = ("dodge-native-a830.json", "dodge-gpu-firmware.json")
    paths = [ROOT / "hardware" / name for name in names]
    gpu, firmware = (json.loads(path.read_text()) for path in paths)
    chip_id = gpu["chip_id"]
    require(chip_id == int(firmware["chip_id"], 16) and gpu["ubwc_mode"] == 5 and firmware["soc"] == "SM8750",
            "Inconsistent Dodge GPU and firmware inventories")
    devices = (mesa / "src/freedreno/common/freedreno_devices.py").read_text()
    require(f'GPUId(chip_id={chip_id:#x}, name="Adreno (TM) 830")' in devices,
            "Built Mesa device catalog is missing the Dodge A830 chip ID")
    return {"chip_id": f"{chip_id:#x}", "ubwc_mode": gpu["ubwc_mode"],
            "inventory_sha256": {path.name: sha(path) for path in paths}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk", type=Path, help="Use a local iPhoneOS 27.0 SDK instead of fetching the pinned mirror")
    args = parser.parse_args()
    sys.dont_write_bytecode = True
    OUT.mkdir(parents=True, exist_ok=True)
    sdk, sdk_identity = prepare_sdk(args.sdk)
    env = prepare_tools(sdk)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    translator, translator_pin, mesa, mesa_pin = prepare_sources()
    stage = OUT / "plugin"
    stage.mkdir(exist_ok=True)
    # Run independent host and target checks while the upstream builds run.
    with ThreadPoolExecutor(max_workers=2) as workers:
        cache = workers.submit(cache_validation, mesa)
        turnip = workers.submit(turnip_build, env)
        archive, identity = bridge_build(translator, env)
        spin = smoke_shaders(stage, env)
        client = check_client(stage, mesa, translator, sdk, env)
        shaders = shader_validation(translator, mesa, env)
        bundle, signatures = plugin_build(stage, sdk, mesa, archive, identity, turnip.result(), env)
        cache = cache.result()
    require(identity["translator"] == translator_pin, "Unexpected metal2vulkan build revision")
    result = {
        "result": "PASS", "target": TARGET, "hardware_tested": False,
        "scope": "Cross-built userspace addon, offline shader translation and host cache tests. "
                 "iPadOS loading, Objective-C callback execution, scanout and GPU rendering require device validation.",
        "sources": {
            "adreno_metal": COMPONENT, "metal2vulkan": translator_pin, "metal2vulkan_patched_tree": identity["source_tree"],
            "metal2vulkan_runtime_patches": {p.name: sha(p) for p in sorted((FRONTEND / "bridge/patches").glob("*.patch"))},
            "mesa": mesa_pin, "sdk": sdk_identity, "lld_release": LLD_RELEASE,
            "rust_dependency_locks": {
                "bridge": sha(archive.parents[1] / "Cargo.lock"),
                "offline_consumer": sha(OUT / "shader-probe/Cargo.lock"),
            },
            "dodge_gpu": dodge_gpu(mesa),
        },
        "client_contract": client,
        "shader_translation": shaders, "glslang_smoke_shaders": spin,
        "turnip_cache_host": cache, "arm64e_binaries": signatures, "rust_bridge_sha256": sha(archive),
        "addon": package(stage, bundle, signatures, env),
        "architecture_comparison": "AdrenoMetal uses metal2vulkan and Turnip. "
                                   "NativeMetal on Sheng lowers AIR directly to Mesa NIR/IR3 and emits Adreno PM4.",
    }
    serialized = json.dumps(result, indent=2) + "\n"
    require("/home/" not in serialized, "Unsanitized public report")
    temporary = OUT / REPORT.name
    temporary.write_text(serialized)
    temporary.replace(REPORT)
    print(f"PASS: arm64e Metal/Turnip, {len(shaders['pipelines'])} AIR pipelines, "
          f"{cache['cases']} cache cases/{cache['concurrent_lookups']} concurrent lookups, NGPUADD2 and 4 KiB signatures. "
          "Hardware untested.")


if __name__ == "__main__":
    # The shared addon reader imports tomllib. Use the GPU environment on
    # older host distributions, even when invoked with their default python3.
    if sys.version_info < (3, 11):
        os.execv(PYTHON, [str(PYTHON), __file__, *sys.argv[1:]])
    main()
