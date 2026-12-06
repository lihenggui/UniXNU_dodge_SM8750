#!/usr/bin/env python3
"""Build and qualify the Dodge iPadOS 27 display library with offline host peers."""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
DRIVER = ROOT / "drivers/DodgeDisplay27"
TEST = ROOT / "tests/DodgeDisplay27Test.cpp"
OUT = ROOT / "build/ipados27-dodge-display"
REPORT = ROOT / "reports/public/ipados27-dodge-display.json"
TOOLCHAIN = Path(".toolchains/xnu-linux/llvm/bin/clang")
GOP_REVISION = "2bb3503f0d6206a14011abe5104448e82700f19d"
TARGET = "arm64e-apple-ios27.0"
TESTS = (
    "aa569_power_dcs_backlight",
    "dpu_geometry_iova_te_commit",
    "pll_120hz_drift_self_healing",
    "producer_fence_irq_and_gpu_recovery",
    "scanout_fault_timeout_and_drain",
    "snapshot_teardown_and_scan_return",
    "legacy_24A446_frame_swap_info_and_timed_present",
)


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def run(args, **kwargs):
    return subprocess.run(args, cwd=ROOT, check=True, timeout=90, **kwargs)


def verify_macho(raw, name):
    require(len(raw) >= 32, f"{name} has a truncated Mach-O header")
    magic, cpu, subtype, kind, ncommands, command_bytes = struct.unpack_from("<6I", raw)
    # CPU_SUBTYPE_ARM64E | CPU_SUBTYPE_PTRAUTH_ABI. The PAC version bits are zero.
    require((magic, cpu, subtype, kind) == (0xFEEDFACF, 0x0100000C, 0x80000002, 1),
            f"{name} must be a Mach-O 64-bit arm64e PAC00 kernel object")
    offset = 32
    end = offset + command_bytes
    require(end <= len(raw) and ncommands <= command_bytes // 8, f"{name} has invalid load commands")
    platforms = []
    for _ in range(ncommands):
        require(offset + 8 <= end, f"{name} has a truncated load command")
        cmd, size = struct.unpack_from("<II", raw, offset)
        require(size >= 8 and size % 8 == 0 and offset + size <= end, f"{name} has an invalid load command")
        if cmd == 0x32:  # LC_BUILD_VERSION
            require(size >= 24, f"{name} has a truncated build version")
            platforms.append(struct.unpack_from("<II", raw, offset + 8))
        offset += size
    require(offset == end and platforms == [(2, 27 << 16)], f"{name} must target iOS 27.0")


def check_abi(clang, flags, reference_root):
    gop = reference_root / "sources/UniXNU/drivers/GopFramebuffer"
    run(["git", "-C", gop, "cat-file", "-e", f"{GOP_REVISION}^{{commit}}"])
    fixture = reference_root / "sources/refs/UniXNU-sheng/scripts/legacy-display-24A446.json"
    source = fixture.read_bytes()
    abi = json.loads(source)
    fields = dict(abi["request"])
    fields["dimensions"] = fields.pop("dims")
    fields["previous"] = fields.pop("prev")
    display_fields = dict(abi["display"])
    display_fields["vsyncClients"] = display_fields.pop("vsync_clients")
    display_fields["defaultSurface"] = display_fields.pop("default_surface")
    display_fields["surfaceRoot"] = display_fields.pop("surface_root")
    fields.update(display_fields, instanceBytes=int(abi["instance_size"], 16))
    checks = ['#include "DodgeLegacyDisplay27.h"',
              "using Abi = dodge_display27::DodgeLegacyDisplay27::Layout24A446;"]
    checks.extend(f"static_assert(Abi::{name} == {value});" for name, value in fields.items())
    run([clang, *flags, "-I", DRIVER, "-x", "c++", "-fsyntax-only", "-"],
        input="\n".join(checks) + "\n", text=True)
    return digest(source)


def compile_library(clang, flags, sources):
    def compile_one(source):
        obj = OUT / (source.stem + ".o")
        run([clang, *flags, "-c", source, "-o", obj])
        verify_macho(obj.read_bytes(), obj.name)
        return obj

    with ThreadPoolExecutor(max_workers=4) as pool:
        objects = list(pool.map(compile_one, sources))

    archive = OUT / "libDodgeDisplay27.a"
    with tempfile.TemporaryDirectory(dir=OUT) as scratch:
        candidate = Path(scratch) / archive.name
        ar = "llvm-ar-14"
        run([ar, "--format=darwin", "rcsD", candidate, *objects])
        members = run([ar, "t", candidate], capture_output=True, text=True).stdout.splitlines()
        require(members == [obj.name for obj in objects], "Archive members differ from the compiled object list")
        for obj in objects:
            raw = run([ar, "p", candidate, obj.name], capture_output=True).stdout
            require(raw == obj.read_bytes(), f"Archive contains different bytes for {obj.name}")
            verify_macho(raw, obj.name)
        candidate.replace(archive)
    return archive, objects


def run_host_tests(sources):
    exe = OUT / "DodgeDisplay27Test"
    run(["clang++-14", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-O1", "-g", "-pthread",
         "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer",
         "-fno-pie", "-no-pie", "-I", DRIVER, *sources, TEST, "-o", exe])
    env = dict(os.environ, ASAN_OPTIONS="detect_leaks=1:halt_on_error=1",
               UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
    test = subprocess.run([exe], cwd=ROOT, env=env, timeout=30, capture_output=True, text=True)
    if test.stderr:
        print(test.stderr, end="")
    test.check_returncode()
    passed = re.findall(r"^PASS ([a-zA-Z0-9_]+)$", test.stdout, flags=re.MULTILINE)
    require(tuple(passed) == TESTS and not test.stderr, "Incomplete or invalid sanitizer test output")
    return passed


def verify_imports(objects):
    def symbols(path, mode):
        return set(run(["llvm-nm-14", "-j", mode, "--extern-only", path],
                       capture_output=True, text=True).stdout.splitlines())

    defined = set().union(*(symbols(obj, "--defined-only") for obj in objects))
    imports = set().union(*(symbols(obj, "--undefined-only") for obj in objects)) - defined
    runtime = {"_memcpy", "_memset", "___stack_chk_fail", "___stack_chk_guard"}
    require(imports <= runtime, "Display archive has an unexpected external dependency")
    return sorted(imports)


def main():
    reference_root = next((path for path in (ROOT, *ROOT.parents) if (path / TOOLCHAIN).is_file()), None)
    require(reference_root is not None, "The XNU LLVM compiler is missing")
    clang = reference_root / TOOLCHAIN
    flags = ["-target", TARGET, "-std=c++17", "-ffreestanding", "-mkernel", "-fno-exceptions", "-fno-rtti",
             "-Wall", "-Wextra", "-Werror", "-O2"]
    sources = sorted(DRIVER.glob("*.cpp"))
    require(len(sources) == 4, "Expected the four DodgeDisplay27 translation units")
    OUT.mkdir(parents=True, exist_ok=True)
    abi_hash = check_abi(clang, flags, reference_root)
    archive, objects = compile_library(clang, flags, sources)
    imports = verify_imports(objects)
    passed = run_host_tests(sources)
    inputs = [*sources, *sorted(DRIVER.glob("*.h")), TEST, Path(__file__).resolve()]
    report = {
        "schema_version": 1,
        "status": "PASS",
        "hardware_tested": False,
        "scope": "Offline arm64e archive, reference ABI layout, and simulated hardware peers under ASan/UBSan",
        "device": "OnePlus 13 (dodge), SM8750",
        "panel": {
            "compatible": "qcom,mdss_dsi_panel_AA569_P_3_A0019_dsc_cmd",
            "width": 1440,
            "height": 3168,
            "refresh_hz": 120,
        },
        "os_build": "24A446",
        "xnu": "xnu-12377.121.6",
        "target": TARGET,
        "gop_framebuffer_revision": GOP_REVISION,
        "legacy_abi_sha256": abi_hash,
        "archive": {
            "path": archive.relative_to(ROOT).as_posix(),
            "sha256": digest(archive.read_bytes()),
            "object_format": "Mach-O 64-bit arm64e (PAC00)",
            "objects": {obj.name: digest(obj.read_bytes()) for obj in objects},
            "external_symbols": imports,
        },
        "host_tests": {
            "compiler": "clang++-14",
            "sanitizers": ["address", "undefined"],
            "passed": len(passed),
            "total": len(TESTS),
            "pass_percent": 100,
            "cases": passed,
        },
        "source_sha256": {path.relative_to(ROOT).as_posix(): digest(path.read_bytes()) for path in inputs},
    }
    payload = json.dumps(report, indent=2) + "\n"
    require("/home/" not in payload, "Public report contains a local path")
    REPORT.write_text(payload, encoding="utf-8")
    print(f"PASS DodgeDisplay27 | {len(objects)} arm64e PAC00 objects | "
          f"{len(passed)}/{len(TESTS)} ASan/UBSan suites (100%) | hardware_tested=false")


if __name__ == "__main__":
    main()
