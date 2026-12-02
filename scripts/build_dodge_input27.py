#!/usr/bin/env python3
"""Build and verify the Dodge iPadOS 27 touch and HID archive."""
# SPDX-License-Identifier: BSD-2-Clause-Patent

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
TARGET = "arm64e-apple-ios27.0"
XNU = "xnu-12377.121.6"
TOOLCHAIN_REL = Path(".toolchains/xnu-linux/llvm/bin/clang")

COMMON_FLAGS = ["-std=c++17", "-Wall", "-Wextra", "-Werror"]
TARGET_FLAGS = [
    "-target", TARGET, "-ffreestanding", "-mkernel", "-O2",
    "-fno-exceptions", "-fno-rtti", "-fptrauth-function-pointer-type-discrimination",
]
HOST_FLAGS = [
    "-O1", "-g", "-pthread", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
    "-fno-omit-frame-pointer", "-fno-pie", "-no-pie",
]


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def command(*args, **options):
    return subprocess.run(args, cwd=ROOT, check=True, **options)


def checkouts():
    # A linked worktree shares the main checkout's gitignored toolchains.
    common = command("git", "rev-parse", "--path-format=absolute", "--git-common-dir",
                     capture_output=True, text=True)
    return ROOT, Path(common.stdout.strip()).parent


def input_path(relative, roots):
    for root in roots:
        path = root / relative
        if path.exists():
            return path
    raise RuntimeError(f"Could not find {relative} in the checkout or shared inputs")


def native_flags(roots):
    xnu = input_path("sources/xnu-12377", roots)
    revision = command("git", "-C", xnu, "describe", "--tags", "--exact-match", "HEAD",
                       capture_output=True, text=True).stdout.strip()
    require(revision == XNU, f"Expected {XNU} kernel headers")
    # Use the repo's SDK for base headers required by the pinned XNU headers.
    sdk = input_path("sources/iphoneos-sdk/iPhoneOS16.5.sdk", roots)
    marker = input_path(
        "build/unixnu/dodge/ipados-27.0.1-24A446/dodge_ipados27/tree/build/xnu/ios-obj/EXPORT_HDRS/iokit/DriverKit/OSObject.h",
        roots)
    exports = marker.parents[2]
    parts = ("libkern", "osfmk", "bsd", "pexpert", "iokit", "libsa")
    includes = [item for part in parts for item in ("-isystem", exports / part, "-isystem", xnu / part)]
    includes.extend(("-isystem", xnu / "osfmk/libsa"))
    return ["-DKERNEL", "-DKERNEL_PRIVATE", "-DPRIVATE", "-isysroot", sdk,
            "-idirafter", xnu / "EXTERNAL_HEADERS", *includes]


def verify_object(name, data):
    require(len(data) >= 32, f"{name} has a truncated Mach-O header")
    magic, cpu, subtype, kind, count, size = struct.unpack_from("<6I", data)
    # CPU_SUBTYPE_ARM64E plus the versioned pointer-authentication ABI bit.
    # Zero bits in the ABI version field select PAC00.
    require((magic, cpu, subtype, kind) == (0xfeedfacf, 0x0100000c, 0x80000002, 1),
            f"{name} is not a 64-bit arm64e PAC00 Mach-O object")
    offset, end = 32, 32 + size
    require(end <= len(data), f"{name} has truncated Mach-O load commands")
    deployment = []
    for _ in range(count):
        require(offset + 8 <= end, f"{name} has a truncated Mach-O load command")
        load, length = struct.unpack_from("<II", data, offset)
        require(length >= 8 and offset + length <= end, f"{name} has an invalid load command")
        if load == 0x32:  # LC_BUILD_VERSION
            require(length >= 24, f"{name} has a truncated LC_BUILD_VERSION")
            deployment.append(struct.unpack_from("<II", data, offset + 8))
        offset += length
    require(offset == end and deployment == [(2, 27 << 16)],
            f"{name} does not target iOS 27.0")


def source_flags(source):
    return ["-std=c11"] if source.suffix == ".c" else ["-std=c++17"]


def compile_object(compiler, source, stage, includes, extra_flags):
    obj = stage / source.with_suffix(".o").name
    command(compiler, "-Wall", "-Wextra", "-Werror", *source_flags(source), *TARGET_FLAGS,
            *includes, *extra_flags, "-c", source, "-o", obj)
    verify_object(obj.name, obj.read_bytes())
    return obj


def build_archive(compiler, archiver, name, sources, stage, includes, extras):
    with ThreadPoolExecutor(max_workers=4) as pool:
        objects = list(pool.map(
            lambda source: compile_object(compiler, source, stage, includes, extras.get(source, [])),
            sources))
    archive = stage / name
    command(archiver, "--format=darwin", "rcsD", archive, *objects)
    listing = command(archiver, "t", archive, capture_output=True, text=True).stdout.splitlines()
    require(listing == [obj.name for obj in objects], "Archive member listing differs from the build")
    for obj in objects:
        member = command(archiver, "p", archive, obj.name, capture_output=True).stdout
        require(member == obj.read_bytes(), f"{obj.name} differs from the verified object")
    return archive, listing


def run_tests(compiler, test, sources, stage, includes):
    binary = stage / "host-tests"
    c_compiler = shutil.which("clang-14")
    host_objects = []
    for source in sources:
        if source.suffix != ".c":
            continue
        require(c_compiler, "Install clang-14 for the shared C sources")
        obj = stage / (source.stem + ".host.o")
        flags = [flag for flag in HOST_FLAGS if flag != "-no-pie"]
        command(c_compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", *flags, *includes,
                "-c", source, "-o", obj)
        host_objects.append(obj)
    cpp = [source for source in sources if source.suffix == ".cpp"]
    command(compiler, *COMMON_FLAGS, *HOST_FLAGS, *includes, test, *cpp, *host_objects, "-o", binary)
    env = {**os.environ, "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
           "LSAN_OPTIONS": "exitcode=23", "UBSAN_OPTIONS": "halt_on_error=1"}
    process = subprocess.run([binary], cwd=ROOT, capture_output=True, text=True, timeout=60, env=env)
    if process.returncode or process.stderr:
        sys.stderr.write(process.stdout + process.stderr)
        raise RuntimeError("Host sanitizer checks failed")
    lines = process.stdout.splitlines()
    require(lines and lines[-1].startswith("RESULT ") and all(line.startswith("PASS ") for line in lines[:-1]),
            "Unexpected host test output")
    passed, total = map(int, lines[-1].removeprefix("RESULT ").split("/"))
    names = [line.removeprefix("PASS ") for line in lines[:-1]]
    require(passed == total == len(names) == len(set(names)) and total > 0,
            "Host test counts do not match")
    return {"passed": passed, "total": total, "percent_passed": 100,
            "sanitizers": ["address", "undefined", "leak"], "cases": names}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()



def build(component, library, *, dependencies=(), includes=(), extras=None, evidence=None, builders=()):
    roots = checkouts()
    compiler = input_path(TOOLCHAIN_REL, roots)
    host = shutil.which("clang++-14")
    archiver = shutil.which("llvm-ar-14") or shutil.which("llvm-ar")
    require(host and archiver, "Install clang++-14 with compiler-rt and llvm-ar")
    drivers = ROOT / "drivers" / library
    test = ROOT / "tests" / f"{library}Test.cpp"
    output = ROOT / "build" / f"ipados27-dodge-{component}"
    report_path = ROOT / "reports" / "public" / f"ipados27-dodge-{component}.json"
    sources = sorted(drivers.glob("*.cpp")) + list(dependencies)
    include_flags = [flag for path in (drivers, *includes) for flag in ("-I", path)]
    files = sorted([*sources, *drivers.glob("*.h"), test, Path(__file__).resolve(), *builders])

    def relative(path):
        for root in roots:
            if path.is_relative_to(root):
                return path.relative_to(root).as_posix()
        raise RuntimeError("Unexpected public source provenance path")

    output.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".build-", dir=output) as directory:
        stage = Path(directory)
        archive, members = build_archive(compiler, archiver, f"lib{library}.a", sources,
                                         stage, include_flags, extras or {})
        tests = run_tests(host, test, sources, stage, include_flags)
        final_archive = output / archive.name
        report = {
            "result": "PASS",
            "target": TARGET,
            "xnu": XNU,
            "device": "OnePlus 13 (dodge)",
            "soc": "SM8750",
            "hardware_tested": False,
            "kernel_boot_tested": False,
            "archive": {
                "path": relative(final_archive),
                "sha256": digest(archive),
                "object_format": "Mach-O 64-bit arm64e (PAC00)",
                "members": members,
            },
            "host_tests": tests,
            "verification": evidence or {},
            "source_sha256": dict(sorted((relative(path), digest(path)) for path in files)),
        }
        serialized = json.dumps(report, indent=2) + "\n"
        require("/home/" not in serialized, "Public report contains a home path")
        stage_report = stage / report_path.name
        stage_report.write_text(serialized, encoding="utf-8")
        archive.replace(final_archive)
        stage_report.replace(report_path)
    print(f"{library} PASS: {len(members)} Mach-O arm64e (PAC00) objects, "
          f"{tests['passed']}/{tests['total']} ASan/UBSan/LSan tests (100%)")


def verify_hid_fixture(roots):
    fixture_path = input_path("sources/refs/UniXNU-sheng/scripts/hid-device-24A446.json", roots)
    fixture = json.loads(fixture_path.read_text())
    expected = "38e6d9fa5f789b8228f4617ef4c6d2a3fd8ab564abdc9b62920f1db53fc1780a"
    require(fixture["kernelcache_sha256"] == expected and int(fixture["instance_size"], 16) == 0xd0
            and len(fixture["slots"]) == 207, "Unexpected IOHIDDevice fixture")
    kernelcache = input_path("build/unixnu/ipsw/24A446/kernelcache.decompressed", roots)
    raw = kernelcache.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == expected, "Unexpected 24A446 kernelcache hash")
    library = input_path("sources/UniXNU/kits/XnuPrelink/kc_image.py", roots)
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(library.parent))
    from kc_image import Image
    image = Image(raw)
    fixups = image.fixups()
    table = int(fixture["vtable"], 16)
    for i, (target, diversity) in enumerate(fixture["slots"]):
        require(fixups.get(table + 8 * i) == (int(target, 16), 1, 0, int(diversity, 16), 1),
                f"24A446 IOHIDDevice slot {i} differs from the reviewed fixture")
    require(fixups.get(table + 8 * 207, (None, 0))[1] != 1, "Unexpected IOHIDDevice vtable tail")
    require(int(fixture["slots"][181][1], 16) == 0xd548, "Unexpected handleReport PAC discriminator")

    # IOHIDEventDriver's pinned 24A446 table and ShengHidInput's discriminator signature.
    event_driver = 0xfffffe000834f3d8
    event_service = 0xfffffe000834e758
    signature = "024c558a9e63c30c4c21b4a8d1f7248e64600291a07062a528253f315d390e35"
    entries = [fixups[event_driver + 8 * i] for i in range(220)]
    require(all(e[1] and e[2] == 0 and e[4] == 1 for e in entries)
            and fixups.get(event_driver + 8 * 220, (None, 0))[1] != 1,
            "Unexpected IOHIDEventDriver PAC layout")
    diversities = struct.pack("<220H", *(e[3] for e in entries))
    require(entries[198][3] == 0x1134 and hashlib.sha256(diversities).hexdigest() == signature,
            "24A446 IOHIDEventDriver signature differs from the reviewed layout")
    # In each free routine, the first expansion load is followed immediately
    # by a load through it. Confirm the offsets used by the partial-init path.
    free_checks = (
        (table, 17, 0xf9406661, 0xf9401020),
        (event_service, 7, 0xf9406001, 0xf9400020),
        (event_driver, 6, 0xf9408001, 0xf9401420),
    )
    for vtable, index, load_expansion, load_field in free_checks:
        target = fixups[vtable + 8 * 14][0]
        require(struct.unpack("<2I", image.read(target + 4 * index, 8)) == (load_expansion, load_field),
                "24A446 HID free path differs from the reviewed expansion layout")
    return {"build": "24A446", "device_slots_verified": 207, "fixture_sha256": digest(fixture_path),
            "event_driver_slot_signature_verified": 220, "partial_init_free_layouts_verified": 3,
            "native_report_bridge_compiled": True, "native_personality_linked": False,
            "parent_callbacks": "host reference-counted peers"}


def main():
    roots = checkouts()
    geni = input_path("sources/UniXNU/drivers/QcomGeniSpi/GeniSpi.h", roots)
    touch = input_path("sources/UniXNU-Pagani-Drivers/drivers/PaganiInput/S3910.c", roots)
    peripheral = input_path("sources/UniXNU-sm8750-common/kits/Sm8750Platform/PeripheralIO.h", roots)
    report_types = input_path("sources/IOHIDFamily-ios16/IOHIDFamily/IOHIDDeviceTypes.h", roots)
    sdk = input_path("sources/iphoneos-sdk/iPhoneOS16.5.sdk", roots)
    native = ROOT / "drivers" / "DodgeInput27" / "DodgeHidLifecycle27.cpp"
    build("input", "DodgeInput27", dependencies=(ROOT / "drivers/DodgeInput/geni/GeniSpi.c", touch),
          includes=(geni.parent, touch.parent, peripheral.parent),
          extras={native: ["-DDODGE_INPUT27_XNU", "-isystem", report_types.parent, *native_flags(roots)],
                  touch: ["-isysroot", sdk]},
          evidence={"hid_abi_fixture": verify_hid_fixture(roots),
                    "transport": "GENI register and S3910 protocol models",
                    "board_power_dma_bindings": "provided by platform callbacks at integration"},
          builders=(geni, touch.with_suffix(".h"), peripheral, report_types))


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.SubprocessError, ValueError, KeyError) as error:
        sys.exit(f"DodgeInput27 build failed: {error}")
