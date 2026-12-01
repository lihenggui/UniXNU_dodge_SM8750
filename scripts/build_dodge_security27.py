#!/usr/bin/env python3
"""Build the iPadOS 27 security archive and verify its host policy tests."""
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
DRIVERS = ROOT / "drivers" / "DodgeSecurity27"
TEST = ROOT / "tests" / "DodgeSecurity27Test.cpp"
OUT = ROOT / "build" / "ipados27-dodge-security"
REPORT = ROOT / "reports" / "public" / "ipados27-dodge-security.json"
TARGET = "arm64e-apple-ios27.0"
XNU = "xnu-12377.121.6"
TOOLCHAIN_REL = Path(".toolchains/xnu-linux/llvm/bin/clang")
NATIVE_SOURCE = "DodgeXnuBindings.cpp"

COMMON_FLAGS = ["-std=c++17", "-Wall", "-Wextra", "-Werror"]
TARGET_FLAGS = [
    "-target", TARGET, "-ffreestanding", "-mkernel", "-O2",
    "-fno-exceptions", "-fno-rtti", "-fptrauth-function-pointer-type-discrimination",
]
HOST_FLAGS = [
    "-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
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
    includes = [item for part in ("libkern", "osfmk", "bsd", "pexpert", "iokit")
                for item in ("-I", xnu / part)]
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


def compile_object(compiler, source, stage, xnu_flags):
    obj = stage / source.with_suffix(".o").name
    flags = xnu_flags if source.name == NATIVE_SOURCE else []
    command(compiler, *COMMON_FLAGS, *TARGET_FLAGS, *flags, "-c", source.relative_to(ROOT), "-o", obj)
    verify_object(obj.name, obj.read_bytes())
    return obj


def build_archive(compiler, archiver, sources, stage, xnu_flags):
    with ThreadPoolExecutor(max_workers=4) as pool:
        objects = list(pool.map(lambda source: compile_object(compiler, source, stage, xnu_flags), sources))
    archive = stage / "libDodgeSecurity27.a"
    command(archiver, "--format=darwin", "rcsD", archive, *objects)
    listing = command(archiver, "t", archive, capture_output=True, text=True).stdout.splitlines()
    require(listing == [obj.name for obj in objects], "Archive member listing differs from the build")
    for obj in objects:
        member = command(archiver, "p", archive, obj.name, capture_output=True).stdout
        verify_object(obj.name, member)
        require(member == obj.read_bytes(), f"{obj.name} differs from the compiled object")
    return archive, listing


def run_tests(compiler, sources, stage):
    binary = stage / "dodge-security27-host"
    command(compiler, *COMMON_FLAGS, *HOST_FLAGS, "-I", DRIVERS.relative_to(ROOT),
            TEST.relative_to(ROOT), *(source.relative_to(ROOT) for source in sources),
            "-lcrypto", "-o", binary)
    env = {**os.environ, "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
           "UBSAN_OPTIONS": "halt_on_error=1"}
    process = subprocess.run([binary], cwd=ROOT, capture_output=True, text=True, timeout=60, env=env)
    if process.returncode or process.stderr:
        sys.stderr.write(process.stdout + process.stderr)
        raise RuntimeError("Host ASan/UBSan checks failed")
    lines = process.stdout.splitlines()
    require(lines and lines[-1].startswith("RESULT ") and all(line.startswith("PASS ") for line in lines[:-1]),
            "Unexpected host test output")
    passed, total = map(int, lines[-1].removeprefix("RESULT ").split("/"))
    names = [line.removeprefix("PASS ") for line in lines[:-1]]
    require(passed == total == len(names) == len(set(names)) and total > 0,
            "Host test counts do not match")
    return {"passed": passed, "total": total, "percent_passed": 100,
            "sanitizers": ["address", "undefined"], "cases": names}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    roots = checkouts()
    compiler = input_path(TOOLCHAIN_REL, roots)
    xnu_flags = native_flags(roots)
    host = shutil.which("clang++-14")
    archiver = shutil.which("llvm-ar-14") or shutil.which("llvm-ar")
    require(host and archiver, "Install clang++-14 with compiler-rt and llvm-ar")
    sources = sorted(DRIVERS.glob("*.cpp"))
    host_sources = [source for source in sources if source.name != NATIVE_SOURCE]
    require(host_sources and (DRIVERS / NATIVE_SOURCE).is_file(), "Missing DodgeSecurity27 implementation sources")
    OUT.mkdir(parents=True, exist_ok=True)
    REPORT.parent.mkdir(parents=True, exist_ok=True)

    with TemporaryDirectory(prefix=".build-", dir=OUT) as directory:
        stage = Path(directory)
        archive, members = build_archive(compiler, archiver, sources, stage, xnu_flags)
        tests = run_tests(host, host_sources, stage)
        files = sorted([*sources, *DRIVERS.glob("*.h"), TEST, Path(__file__).resolve()])
        final_archive = OUT / archive.name
        report = {
            "result": "PASS",
            "target": TARGET,
            "xnu": XNU,
            "device": "OnePlus 13 (dodge)",
            "soc": "SM8750",
            "hardware_tested": False,
            "kernel_boot_tested": False,
            "entropy_rate_qualified": False,
            "archive": {
                "path": final_archive.relative_to(ROOT).as_posix(),
                "sha256": digest(archive),
                "object_format": "Mach-O 64-bit arm64e (PAC00)",
                "members": members,
            },
            "host_tests": tests,
            "references": {
                "software_aes": "e060206f9128b40569edf12b46991828fa4633d3",
                "apple_key_store_state": "309cf58559f4671cc8541c9375440801a698c671",
            },
            "source_sha256": {path.relative_to(ROOT).as_posix(): digest(path) for path in files},
        }
        serialized = json.dumps(report, indent=2) + "\n"
        require("/home/" not in serialized, "Public report contains a home path")
        stage_report = stage / REPORT.name
        stage_report.write_text(serialized, encoding="utf-8")
        archive.replace(final_archive)
        stage_report.replace(REPORT)

    print(f"PASS: {len(members)} Mach-O arm64e (PAC00) objects, "
          f"{tests['passed']}/{tests['total']} ASan/UBSan tests (100%), hardware_tested=false")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.SubprocessError, ValueError) as error:
        sys.exit(f"DodgeSecurity27 build failed: {error}")
