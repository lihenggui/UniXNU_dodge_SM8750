#!/usr/bin/env python3
"""Cross-build the Dodge baseband archive and run its sanitizer tests."""
# SPDX-License-Identifier: BSD-2-Clause-Patent

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
DRIVER = "DodgeBaseband27"
BUILD = "ipados27-dodge-baseband"
TARGET = "arm64e-apple-ios27.0"
ARCHIVE_FORMAT = "Mach-O 64-bit arm64e (PAC00)"
COMMON = ["-std=c++17", "-Wall", "-Wextra", "-Werror"]
EXPECTED = 8
REFERENCES = {"QcomBaseband": "dd0199c", "inventory": "hardware/dodge-modem-gnss.json"}
LIMITS = ["Host fixtures model PAS/SMP2P, GLINK/QRTR, QMI and IPA QMAP.",
          "Native PAS, SMEM/GLINK, IPA/GSI and CoreLocation bindings are supplied by the platform.",
          "GNSS is a runtime QMI LOC service on modem QRTR and has no standalone DTB node."]


def run(*args, **kwargs):
    return subprocess.run(args, cwd=ROOT, check=True, **kwargs)


def require(check, message):
    if not check:
        raise RuntimeError(message)


def verify_macho(data, name):
    require(len(data) >= 32, f"{name} has a truncated Mach-O header")
    magic, cpu, subtype, kind, count, size = struct.unpack_from("<6I", data)
    require((magic, cpu, subtype, kind) == (0xfeedfacf, 0x100000c, 0x80000002, 1),
            f"{name} must be {ARCHIVE_FORMAT}")
    offset, end = 32, 32 + size
    require(end <= len(data), f"{name} has truncated load commands")
    versions = []
    for _ in range(count):
        require(end - offset >= 8, f"{name} has a truncated load command")
        command, length = struct.unpack_from("<II", data, offset)
        require(8 <= length <= end - offset, f"{name} has an invalid load command")
        if command == 0x32:  # LC_BUILD_VERSION
            require(length >= 24, f"{name} has a truncated deployment target")
            versions.append(struct.unpack_from("<II", data, offset + 8))
        offset += length
    require(offset == end and versions == [(2, 27 << 16)], f"{name} must target iOS 27.0")


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_tests(host, source_dir, sources, stage):
    binary = stage / (DRIVER + "-host")
    test = Path("tests") / (DRIVER + "Test.cpp")
    run(host, *COMMON, "-O1", "-g", "-fsanitize=address,undefined",
        "-fno-sanitize-recover=all", "-fno-omit-frame-pointer", "-fno-pie", "-no-pie",
        "-pthread", "-I", source_dir, test, *sources, "-o", binary)
    env = {**os.environ, "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
           "UBSAN_OPTIONS": "halt_on_error=1"}
    result = subprocess.run([binary], cwd=ROOT, capture_output=True, text=True,
                            timeout=60, env=env)
    if result.returncode or result.stderr:
        sys.stderr.write(result.stdout + result.stderr)
        raise RuntimeError("Host sanitizer tests failed")
    lines = result.stdout.splitlines()
    require(len(lines) == EXPECTED + 1 and lines[-1] == f"RESULT {EXPECTED}/{EXPECTED}" and
            all(line.startswith("PASS ") and len(line) > 5 for line in lines[:-1]),
            "Incomplete host test results")
    cases = [line[5:] for line in lines[:-1]]
    require(len(set(cases)) == EXPECTED, "Duplicate host test names")
    return test, {"passed": EXPECTED, "total": EXPECTED, "percent_passed": 100,
                  "sanitizers": ["address", "undefined"], "cases": cases}


def main():
    common_dir = run("git", "rev-parse", "--path-format=absolute", "--git-common-dir",
                     text=True, capture_output=True).stdout.strip()
    clang_path = Path(".toolchains/xnu-linux/llvm/bin/clang")
    clang = next((checkout / clang_path for checkout in (ROOT, Path(common_dir).parent)
                  if (checkout / clang_path).is_file()), None)
    host = shutil.which("clang++-14")
    ar = shutil.which("llvm-ar-14") or shutil.which("llvm-ar")
    require(clang and host and ar, "The pinned cross clang, clang++-14 and llvm-ar are required")
    source_dir = Path("drivers") / DRIVER
    sources = sorted(path.relative_to(ROOT) for path in (ROOT / source_dir).glob("*.cpp"))
    require(len(sources) == 3, f"Expected three implementation units for {DRIVER}")
    out = ROOT / "build" / BUILD
    out.mkdir(parents=True, exist_ok=True)
    report = ROOT / "reports/public" / (BUILD + ".json")

    with TemporaryDirectory(prefix=".build-", dir=out) as directory:
        stage = Path(directory)
        objects = [stage / source.with_suffix(".o").name for source in sources]

        def compile_one(pair):
            source, obj = pair
            run(clang, "-target", TARGET, *COMMON, "-ffreestanding", "-mkernel", "-O2",
                "-fno-exceptions", "-fno-rtti", "-fptrauth-function-pointer-type-discrimination",
                "-c", source, "-o", obj)
            verify_macho(obj.read_bytes(), obj.name)

        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(compile_one, zip(sources, objects)))

        archive = stage / ("lib" + DRIVER + ".a")
        run(ar, "--format=darwin", "rcsD", archive, *objects)
        members = run(ar, "t", archive, text=True, capture_output=True).stdout.splitlines()
        require(members == [obj.name for obj in objects], "Unexpected archive member list")
        for obj in objects:
            member = run(ar, "p", archive, obj.name, capture_output=True).stdout
            require(member == obj.read_bytes(), f"Archive member differs from {obj.name}")

        test, tests = run_tests(host, source_dir, sources, stage)
        files = sorted([ROOT / path for path in [*sources, test]] +
                       list((ROOT / source_dir).glob("*.h")) + [Path(__file__).resolve()])
        final_archive = out / archive.name
        data = {
            "result": "PASS",
            "target": TARGET,
            "xnu": "xnu-12377.121.6",
            "device": "OnePlus 13 (dodge)",
            "soc": "SM8750",
            "hardware_tested": False,
            "qemu_boot_tested": False,
            "archive": {"path": final_archive.relative_to(ROOT).as_posix(),
                        "sha256": sha256(archive), "object_format": ARCHIVE_FORMAT,
                        "members": members},
            "host_tests": tests,
            "references": REFERENCES,
            "validation_scope": LIMITS,
            "source_sha256": {path.relative_to(ROOT).as_posix(): sha256(path) for path in files},
        }
        serialized = json.dumps(data, indent=2) + "\n"
        require("/home/" not in serialized, "The public report contains a local path")
        staged_report = stage / report.name
        staged_report.write_text(serialized, encoding="utf-8")
        archive.replace(final_archive)
        staged_report.replace(report)

    print(f"{DRIVER} PASS | {len(members)} arm64e PAC00 objects | "
          f"{EXPECTED}/{EXPECTED} ASan/UBSan tests (100%) | hardware_tested=false")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.SubprocessError, ValueError) as error:
        sys.exit(f"{DRIVER} build failed: {error}")
