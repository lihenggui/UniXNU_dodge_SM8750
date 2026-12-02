#!/usr/bin/env python3
"""Build and validate the Dodge iPadOS 27 camera archive."""
# SPDX-License-Identifier: BSD-2-Clause-Patent

from concurrent.futures import ThreadPoolExecutor
import fcntl
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

# Linked worktrees keep the scripts directory free of generated Python bytecode.
sys.dont_write_bytecode = True
from build_dodge_security27 import (  # noqa: E402
    COMMON_FLAGS, HOST_FLAGS, ROOT, TARGET, TOOLCHAIN_REL, XNU,
    checkouts, command as checked_command, compile_object, digest, input_path, require, verify_object,
)


def build_archive(compiler, archiver, sources, stage, name):
    with ThreadPoolExecutor(max_workers=4) as pool:
        objects = list(pool.map(lambda source: compile_object(compiler, source, stage, []), sources))
    archive = stage / name
    checked_command(archiver, "--format=darwin", "rcsD", archive, *objects)
    members = checked_command(archiver, "t", archive, capture_output=True, text=True).stdout.splitlines()
    require(members == [obj.name for obj in objects], "Archive member listing differs from the build")
    for obj in objects:
        member = checked_command(archiver, "p", archive, obj.name, capture_output=True).stdout
        verify_object(obj.name, member)
        require(member == obj.read_bytes(), f"{obj.name} differs from the compiled object")
    return archive, members


def run_host_tests(host, driver, test, sources, stage):
    binary = stage / "host-tests"
    checked_command(host, *COMMON_FLAGS, *HOST_FLAGS, "-I", driver.relative_to(ROOT),
                    test.relative_to(ROOT), *(source.relative_to(ROOT) for source in sources),
                    "-o", binary)
    env = {**os.environ, "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
           "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1"}
    process = subprocess.run([binary], cwd=ROOT, env=env, timeout=60, capture_output=True, text=True)
    if process.returncode or process.stderr:
        sys.stderr.write(process.stdout + process.stderr)
        raise RuntimeError("Host ASan/UBSan checks failed")
    lines = process.stdout.splitlines()
    require(lines and lines[-1].startswith("RESULT ") and
            all(line.startswith("PASS ") for line in lines[:-1]), "Unexpected host test output")
    names = [line.removeprefix("PASS ") for line in lines[:-1]]
    passed, total = map(int, lines[-1].removeprefix("RESULT ").split("/"))
    require(passed == total == len(names) == len(set(names)) and total > 0,
            "Host test counts do not match")
    return {"passed": passed, "total": total, "percent_passed": 100,
            "sanitizers": ["address", "undefined"], "cases": names}


def build_driver(directory, subsystem, units, hardware, script, coverage):
    driver = ROOT / "drivers" / directory
    test = ROOT / "tests" / f"{directory}Test.cpp"
    output = ROOT / "build" / f"ipados27-dodge-{subsystem}"
    report = ROOT / "reports" / "public" / f"ipados27-dodge-{subsystem}.json"
    sources = [driver / f"{unit}.cpp" for unit in units]
    require(set(driver.glob("*.cpp")) == set(sources), "Driver compilation unit list differs from source")
    require(test.is_file(), "Missing host test suite")
    roots = checkouts()
    compiler = input_path(TOOLCHAIN_REL, roots)
    host = shutil.which("clang++-14")
    archiver = shutil.which("llvm-ar-14") or shutil.which("llvm-ar")
    require(host and archiver, "Install clang++-14 with compiler-rt and llvm-ar")
    hardware_ref = input_path(hardware, roots)

    output.mkdir(parents=True, exist_ok=True)
    report.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix=".build-", dir=output) as temp:
        stage = Path(temp)
        archive, members = build_archive(compiler, archiver, sources, stage,
                                         f"lib{directory}.a")
        tests = run_host_tests(host, driver, test, sources, stage)
        final_archive = output / archive.name
        files = sorted({*sources, *driver.glob("*.h"), *driver.glob("*.md"), test, script,
                        Path(__file__).resolve(), ROOT / "scripts" / "build_dodge_security27.py"})
        result = {
            "result": "PASS",
            "target": TARGET,
            "xnu": XNU,
            "device": "OnePlus 13 (dodge)",
            "soc": "SM8750",
            "hardware_tested": False,
            "kernel_boot_tested": False,
            "qemu_boot_tested": False,
            "qemu_no_hardware_fallback": "host-tested with unbound controller backends",
            "coverage": coverage,
            "hardware_reference": {"path": hardware, "sha256": digest(hardware_ref)},
            "archive": {"path": final_archive.relative_to(ROOT).as_posix(),
                        "object_format": "Mach-O 64-bit arm64e (PAC00)",
                        "sha256": digest(archive), "members": members},
            "host_tests": tests,
            "source_sha256": {path.relative_to(ROOT).as_posix(): digest(path) for path in files},
        }
        serialized = json.dumps(result, indent=2) + "\n"
        require("/home/" not in serialized, "Public report contains a home path")
        stage_report = stage / report.name
        stage_report.write_text(serialized, encoding="utf-8")
        lock = os.open(output, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            archive.replace(final_archive)
            stage_report.replace(report)
        finally:
            os.close(lock)
    print(f"{directory} PASS | {len(members)} arm64e PAC00 objects | "
          f"{tests['passed']}/{tests['total']} ASan/UBSan (100%) | hardware_tested=false")


def main():
    build_driver("DodgeCamera27", "camera",
                 ("DodgeCamssCci27", "DodgePm8550Flash27", "DodgeAvCaptureBridge27"),
                 "hardware/dodge-camera-flash.json", Path(__file__).resolve(),
                 {"camss": "mocked MMIO CCI and injected CSIPHY/CSID/IFE bindings",
                  "flash": "mocked SPMI and thermal inputs",
                  "apple_frameworks": "userspace adapter contract tested on host"})


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, subprocess.SubprocessError, ValueError) as error:
        sys.exit(f"DodgeCamera27 build failed: {error}")
