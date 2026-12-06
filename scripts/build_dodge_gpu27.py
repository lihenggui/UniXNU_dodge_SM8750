#!/usr/bin/env python3
"""Build and verify the Dodge Adreno 830 iPadOS 27 kernel archive and host tests."""

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TARGET = "arm64e-apple-ios27.0"
XNU_TAG = "xnu-12377.121.6"
BUILD = ROOT / "build/ipados27-dodge-gpu"
REPORT = ROOT / "reports/public/ipados27-dodge-gpu.json"
PINS = {
    "Adreno740": "a8a41de8c65c903887083ad7e02ef2b69ab8cbde",
    "AdrenoMetal": "bfb49d4e7230e03898a51dea0d51c2ba79e69645",
    "ArmSmmu4K": "83969cd874503e65997ff7639f7dcf3d0a92cd17",
    "Adreno830-native": "1a1321056ffc5428ae925f4680093718b46ca7c2",
    "AdrenoPM4": "282606b528b2595bc4274ea7490b62b323f35a5f",
}
TESTS = (
    "board_firmware", "board_dcvs", "smmu_ttbr0_isolation", "smmu_alias_teardown",
    "smmu_timeout_retention", "manifest_and_surface_generation", "ring_fifo_and_validation",
    "status_preemption_fallback", "display_watch", "surface_fault_recovery", "terminal_dma_drain",
    "qemu_no_hardware_model",
)


def run(args, **kwargs):
    return subprocess.run(args, cwd=ROOT, check=True, timeout=120, text=True, **kwargs)


def output(*args):
    return run(args, capture_output=True).stdout.strip()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def verify_object(path):
    data = path.read_bytes()
    # MH_MAGIC_64, CPU_TYPE_ARM64, ARM64E with the versioned PAC00 ABI, MH_OBJECT.
    require(struct.unpack_from("<4I", data) == (0xfeedfacf, 0x0100000c, 0x80000002, 1),
            f"{path.name} is not a PAC00 arm64e Mach-O object")
    commands, bytes_of_commands = struct.unpack_from("<II", data, 16)
    cursor, limit, versions = 32, 32 + bytes_of_commands, []
    require(limit <= len(data), f"Malformed Mach-O commands in {path.name}")
    for _ in range(commands):
        require(cursor + 8 <= limit, f"Truncated Mach-O command in {path.name}")
        command, size = struct.unpack_from("<II", data, cursor)
        require(size >= 8 and size % 8 == 0 and cursor + size <= limit,
                f"Malformed Mach-O command in {path.name}")
        if command == 0x32:  # LC_BUILD_VERSION
            require(size >= 24, f"Malformed LC_BUILD_VERSION in {path.name}")
            versions.append(struct.unpack_from("<II", data, cursor + 8))
        cursor += size
    require(cursor == limit and versions == [(2, 27 << 16)], f"{path.name} does not target iOS 27.0")


def verify_stack(path):
    frames = [line.split("\t") for line in path.with_suffix(".su").read_text().splitlines()]
    require(frames and all(len(record) == 3 and record[2] == "static" and int(record[1]) < 1024
                           for record in frames), f"Unbounded or oversized stack frame in {path.name}")
    return max(int(record[1]) for record in frames)


def main():
    shared = Path(output("git", "rev-parse", "--path-format=absolute", "--git-common-dir")).parent
    sources = shared / "sources"
    unixnu = sources / "UniXNU"
    xnu = sources / "xnu-12377"
    require(output("git", "-C", xnu, "describe", "--tags", "--exact-match", "HEAD") == XNU_TAG,
            f"Expected local XNU {XNU_TAG}")
    references = {
        "Adreno740": unixnu / "drivers/Adreno740",
        "AdrenoMetal": unixnu / "drivers/AdrenoMetal",
        "ArmSmmu4K": unixnu / "kits/ArmSmmu4K",
        "Adreno830-native": sources / "Adreno830-native",
        "AdrenoPM4": unixnu / "kits/AdrenoPM4",
    }
    for name, path in references.items():
        require(output("git", "-C", path, "rev-parse", "HEAD") == PINS[name],
                f"{name} checkout differs from its pinned revision")
        require(not output("git", "-C", path, "status", "--porcelain", "--untracked-files=no"),
                f"{name} tracked sources differ from the pinned checkout")

    firmware_capture = ROOT / "hardware/dodge-gpu-firmware.json"
    firmware = json.loads(firmware_capture.read_text())["firmware"]["files"]
    firmware_dir = Path(os.environ.get("DODGE_GPU27_FIRMWARE_DIR", shared / "build/cph2653-gpu-firmware"))
    for name, expected in firmware.items():
        path = firmware_dir / name
        require(path.is_file() and path.stat().st_size == expected["bytes"] and digest(path) == expected["sha256"],
                f"Missing or mismatched stock firmware fixture {name}. Set DODGE_GPU27_FIRMWARE_DIR.")

    driver = ROOT / "drivers/DodgeGpu27"
    test = ROOT / "tests/DodgeGpu27Test.cpp"
    smmu = references["ArmSmmu4K"]
    pm4 = references["AdrenoPM4"]
    native = references["Adreno830-native"]
    units = [*sorted(driver.glob("*.cpp")), native / "NativeAdrenoSha256.cpp", pm4 / "AdrenoPM4.c",
             *(smmu / f"ArmSmmu4K{suffix}.c" for suffix in ("", "Context", "Live", "Program", "Streams"))]
    require(len({source.stem for source in units}) == len(units), "Duplicate object names")
    includes = [arg for directory in (driver, references["Adreno740"], smmu, pm4, native)
                for arg in ("-I", directory)]
    xnu_headers = [arg for directory in ("bsd", "osfmk", "libkern", "osfmk/libsa", "EXTERNAL_HEADERS", "iokit")
                   for arg in ("-idirafter", xnu / directory)]
    warnings = ["-Wall", "-Wextra", "-Werror"]
    cross = shared / ".toolchains/xnu-linux/llvm/bin/clang"
    cross_flags = ["-target", TARGET, "-ffreestanding", "-mkernel", "-nostdlibinc", "-DKERNEL",
                   "-O2", "-Wframe-larger-than=1024", "-fstack-usage", *warnings, *xnu_headers]
    host_flags = ["-O1", "-g", "-fno-omit-frame-pointer", "-fno-pie",
                  "-fsanitize=address,undefined", *warnings]
    BUILD.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=BUILD, prefix="verify-") as staging:
        stage = Path(staging)

        def compile_unit(source):
            cpp = source.suffix == ".cpp"
            standard = "-std=c++17" if cpp else "-std=c11"
            obj = stage / (source.stem + ".o")
            host_obj = stage / (source.stem + ".host.o")
            run([cross, standard, *cross_flags, *includes, "-c", source, "-o", obj])
            verify_object(obj)
            frame = verify_stack(obj)
            run(["clang++-14" if cpp else "clang-14", standard, *host_flags, *includes,
                 "-c", source, "-o", host_obj])
            return obj, host_obj, frame

        with ThreadPoolExecutor(max_workers=4) as pool:
            compiled = list(pool.map(compile_unit, units))

        binary = stage / "DodgeGpu27Test"
        run(["clang++-14", "-std=c++17", *host_flags, *includes, "-no-pie", "-pthread", test,
             *(host for _, host, _ in compiled), "-o", binary])
        environment = dict(os.environ, ASAN_OPTIONS="detect_leaks=1:halt_on_error=1",
                           UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
        result = run([binary, firmware_dir], env=environment, stdout=subprocess.PIPE)
        lines = result.stdout.splitlines()
        require(lines == [f"PASS {name}" for name in TESTS], "Host tests did not report the expected PASS cases")

        archive = stage / "libDodgeGpu27.a"
        run(["llvm-ar-14", "rcsD", archive, *(obj for obj, _, _ in compiled)])
        require(output("llvm-ar-14", "t", archive).splitlines() == [obj.name for obj, _, _ in compiled],
                "Archive membership differs from the verified objects")
        destination = BUILD / archive.name
        archive.replace(destination)

    max_frame = max(frame for _, _, frame in compiled)
    report = {
        "result": "PASS",
        "task": "T16",
        "board": "OnePlus 13 CPH2653 (dodge, SM8750)",
        "target": TARGET,
        "xnu": XNU_TAG,
        "references": PINS,
        "board_capture_sha256": digest(ROOT / "hardware/dodge-native-a830.json"),
        "firmware_capture_sha256": digest(firmware_capture),
        "stock_firmware_digests_verified": len(firmware),
        "archive": destination.relative_to(ROOT).as_posix(),
        "archive_sha256": digest(destination),
        "object_format": "Mach-O 64-bit arm64e (PAC00)",
        "objects_verified": len(compiled),
        "maximum_kernel_frame_bytes": max_frame,
        "host": {"compiler": "clang++-14", "sanitizers": ["ASan", "UBSan"], "passed": len(TESTS),
                 "total": len(TESTS), "pass_percent": 100, "cases": list(TESTS)},
        "hardware_tested": False,
        "qemu_boot_tested": False,
        "kernel_service_link_tested": False,
        "basis": "Cross-compiled static archive and host tests with simulated MMIO, DMA, task lookup, and absent hardware.",
    }
    serialized = json.dumps(report, indent=2) + "\n"
    require("/home/" not in serialized, "Unexpected private path in the public report")
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(serialized)
    print(f"PASS: {len(TESTS)}/{len(TESTS)} ASan/UBSan tests (100%), {len(compiled)} PAC00 arm64e objects, "
          f"largest kernel frame {max_frame} B")
    print(f"{destination.relative_to(ROOT)} and {REPORT.relative_to(ROOT)}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"DodgeGpu27 build failed: {error}", file=sys.stderr)
        sys.exit(1)
