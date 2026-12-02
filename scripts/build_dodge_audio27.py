#!/usr/bin/env python3
"""Build and host-test the Dodge iPadOS 27 audio driver archive."""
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
TOOLCHAIN = Path(".toolchains/xnu-linux/llvm/bin/clang")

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


def command(*args, **kwargs):
    return subprocess.run(args, cwd=ROOT, check=True, **kwargs)


def compiler_path():
    common_dir = command("git", "rev-parse", "--path-format=absolute", "--git-common-dir",
                         capture_output=True, text=True).stdout.strip()
    for checkout in (ROOT, Path(common_dir).parent):
        compiler = checkout / TOOLCHAIN
        if compiler.is_file():
            return compiler
    raise RuntimeError(f"Cannot locate {TOOLCHAIN} in the worktree or shared checkout")


def verify_object(name, data):
    require(len(data) >= 32, f"{name} has a truncated Mach-O header")
    magic, cpu, subtype, kind, count, size = struct.unpack_from("<6I", data)
    # MH_MAGIC_64, CPU_TYPE_ARM64, versioned ARM64E PAC00, MH_OBJECT.
    require((magic, cpu, subtype, kind) == (0xfeedfacf, 0x0100000c, 0x80000002, 1),
            f"{name} is not a Mach-O 64-bit arm64e (PAC00) object")
    offset, end = 32, 32 + size
    require(end <= len(data), f"{name} has truncated load commands")
    deployment = []
    for _ in range(count):
        require(offset + 8 <= end, f"{name} has a truncated load command")
        kind, length = struct.unpack_from("<II", data, offset)
        require(length >= 8 and offset + length <= end, f"{name} has an invalid load command")
        if kind == 0x32:  # LC_BUILD_VERSION
            require(length >= 24, f"{name} has a truncated LC_BUILD_VERSION")
            deployment.append(struct.unpack_from("<II", data, offset + 8))
        offset += length
    require(offset == end and deployment == [(2, 27 << 16)], f"{name} does not target iOS 27.0")


def build_archive(compiler, archiver, sources, archive):
    def compile_source(source):
        obj = archive.parent / source.with_suffix(".o").name
        command(compiler, *COMMON_FLAGS, *TARGET_FLAGS, "-c", source.relative_to(ROOT), "-o", obj)
        verify_object(obj.name, obj.read_bytes())
        return obj

    with ThreadPoolExecutor(max_workers=4) as pool:
        objects = list(pool.map(compile_source, sources))

    command(archiver, "--format=darwin", "rcsD", archive, *objects)
    members = command(archiver, "t", archive, capture_output=True, text=True).stdout.splitlines()
    require(members == [obj.name for obj in objects], "Unexpected archive member list")
    for obj in objects:
        member = command(archiver, "p", archive, obj.name, capture_output=True).stdout
        require(member == obj.read_bytes(), f"Archive member {obj.name} differs from its verified object")
    return members


def run_tests(host, sources, test, binary):
    command(host, *COMMON_FLAGS, *HOST_FLAGS, "-I", sources[0].parent.relative_to(ROOT),
            test.relative_to(ROOT), *(source.relative_to(ROOT) for source in sources), "-o", binary)
    env = {**os.environ, "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
           "UBSAN_OPTIONS": "halt_on_error=1"}
    result = subprocess.run([binary], cwd=ROOT, capture_output=True, text=True, timeout=60, env=env)
    if result.returncode or result.stderr:
        sys.stderr.write(result.stdout + result.stderr)
        raise RuntimeError("Host ASan/UBSan tests failed")
    lines = result.stdout.splitlines()
    require(lines and lines[-1].startswith("RESULT ") and all(x.startswith("PASS ") for x in lines[:-1]),
            "Unexpected host test output")
    passed, total = map(int, lines[-1].removeprefix("RESULT ").split("/"))
    names = [line.removeprefix("PASS ") for line in lines[:-1]]
    require(passed == total == len(names) == len(set(names)) and total > 0, "Host test counts do not match")
    return {"passed": passed, "total": total, "percent_passed": 100,
            "sanitizers": ["address", "undefined"], "cases": names}


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(component, driver, entry_script, bindings):
    compiler = compiler_path()
    host = shutil.which("clang++-14")
    archiver = shutil.which("llvm-ar-14") or shutil.which("llvm-ar")
    require(host and archiver, "Install clang++-14 with compiler-rt and llvm-ar")
    drivers = ROOT / "drivers" / driver
    sources = sorted(drivers.glob("*.cpp"))
    test = ROOT / "tests" / f"{driver}Test.cpp"
    require(sources and test.is_file(), f"Missing {driver} sources or host tests")
    name = f"ipados27-dodge-{component}"
    out = ROOT / "build" / name
    report = ROOT / "reports" / "public" / f"{name}.json"
    out.mkdir(parents=True, exist_ok=True)
    report.parent.mkdir(parents=True, exist_ok=True)

    with TemporaryDirectory(prefix=".build-", dir=out) as directory:
        stage = Path(directory)
        archive = stage / f"lib{driver}.a"
        members = build_archive(compiler, archiver, sources, archive)
        tests = run_tests(host, sources, test, stage / f"dodge-{component}27-host")
        inputs = {*sources, *drivers.glob("*.h"), test, Path(__file__).resolve(), entry_script}
        final_archive = out / archive.name
        payload = {
            "result": "PASS",
            "target": TARGET,
            "ipados_build": "24A446",
            "xnu": XNU,
            "device": "OnePlus 13 (dodge)",
            "soc": "SM8750",
            "hardware_tested": False,
            "kernel_boot_tested": False,
            "qemu_boot_tested": False,
            "verification_scope": "arm64e archive and sanitizer-backed host tests with injected transports",
            "platform_bindings_required": bindings,
            "archive": {
                "path": final_archive.relative_to(ROOT).as_posix(),
                "sha256": sha256(archive),
                "object_format": "Mach-O 64-bit arm64e (PAC00)",
                "members": members,
            },
            "host_tests": tests,
            "source_sha256": {path.relative_to(ROOT).as_posix(): sha256(path) for path in sorted(inputs)},
        }
        document = json.dumps(payload, indent=2) + "\n"
        require("/home/" not in document, "Public report contains a home path")
        staged_report = stage / report.name
        staged_report.write_text(document, encoding="utf-8")
        archive.replace(final_archive)
        staged_report.replace(report)

    print(f"PASS {driver}: {len(members)} Mach-O arm64e (PAC00) objects, "
          f"{tests['passed']}/{tests['total']} ASan/UBSan tests (100%), hardware_tested=false")


def run(component, driver, script, bindings):
    try:
        build(component, driver, Path(script).resolve(), bindings)
    except (RuntimeError, OSError, subprocess.SubprocessError, ValueError) as error:
        sys.exit(f"{driver} build failed: {error}")


if __name__ == "__main__":
    run("audio", "DodgeAudio27", __file__, [
        "ADSP PIL/PAS, GPR GLINK, Dodge AudioReach topology and DMA mappings",
        "LPASS SoundWire controller, Awinic I2C profiles and live amp telemetry",
        "AudioServerPlugIn registration and USB-C audio provider",
    ])
