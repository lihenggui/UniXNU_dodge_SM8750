#!/usr/bin/env python3
"""Build the SM8750 UFS kernel archive and run the sanitized transport model."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
REFERENCES = Path("/home/mercury/oneplus13")
DRIVER = ROOT / "drivers/DodgeUfs"
OUT = ROOT / "build/ipados27-dodge-ufs"
REPORT = ROOT / "reports/public/ipados27-dodge-ufs.json"
CLANG = REFERENCES / ".toolchains/xnu-linux/llvm/bin/clang"
VROOT = REFERENCES / "sources/UniXNU/kits/VerifiedRoot"
TARGET = "arm64e-apple-ios27.0"
UNITS = ("DodgeUfsController", "DodgeUfsScsiRpmb", "DodgeUfsWindows")
SUITES = (
    "PRDT 4 KiB scatter/gather and bounds",
    "legacy doorbell, tag reuse, discovery and UIC",
    "MCQ multi-queue wraparound and interrupt completion",
    "SCSI multi-segment I/O, cache flush and FUA durability",
    "timeouts, transport reset, aborts and DMA quarantine",
    "startup errors and capability handling",
    "RPMB W-LUN authenticated frames, counters and error handling",
    "mirrored GPT, VerifiedRoot and persistent overlay bounds",
    "six captured GPT tables",
)
WARNINGS = ["-Wall", "-Wextra", "-Werror"]
SANITIZERS = ["-fsanitize=address,undefined", "-fno-sanitize-recover=all",
              "-fno-omit-frame-pointer", "-O1", "-g"]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(command, **kwargs):
    return subprocess.run(command, cwd=ROOT, check=True, timeout=90, **kwargs)


def macho(data):
    magic, cpu, subtype, kind, count, commands_bytes = struct.unpack_from("<6I", data)
    require((magic, cpu, subtype, kind) == (0xFEEDFACF, 0x0100000C, 0x80000002, 1),
            "Expected a Mach-O 64-bit arm64e PAC00 relocatable object")
    end = 32 + commands_bytes
    require(end <= len(data), "Truncated Mach-O load commands")
    offset = 32
    deployments = []
    for _ in range(count):
        require(offset + 8 <= end, "Truncated Mach-O load command")
        command, length = struct.unpack_from("<2I", data, offset)
        require(length >= 8 and length % 8 == 0 and offset + length <= end, "Invalid Mach-O load command")
        if command == 0x32:
            require(length >= 24, "Truncated LC_BUILD_VERSION")
            deployments.append(struct.unpack_from("<2I", data, offset + 8))
        offset += length
    require(offset == end and deployments == [(2, 27 << 16)], "Expected the iOS 27.0 deployment target")
    return {"format": "Mach-O 64-bit", "arch": "arm64e", "capabilities": "PAC00",
            "cpu_subtype": f"0x{subtype:08x}", "minimum_os": "27.0",
            "sha256": hashlib.sha256(data).hexdigest()}


def capture_arguments():
    capture = json.loads((ROOT / "hardware/dodge-ufs.json").read_text())
    provenance = capture["provenance"]["sources"]
    luns = capture["gpt"]["luns"]
    require([row["capture_disk"] for row in luns] == [f"sd{letter}" for letter in "abcdef"],
            "Unexpected Dodge GPT capture inventory")
    args = []
    for row in luns:
        name = row["source"]
        spec = provenance[name]
        matching = [path for path in sorted((REFERENCES / "backups").glob(f"*/{name}"))
                    if path.is_file() and path.stat().st_size == spec["bytes"] and sha(path) == spec["sha256"]]
        require(matching and row["logical_block_bytes"] == 4096, "Missing pinned Dodge GPT capture")
        args.extend([matching[0], str(row["logical_blocks"]), str(len(row["partitions"]))])
    return args


def build_archive(staging, ar):
    includes = ["-I", VROOT / "include"]

    def cross(unit):
        obj = staging / f"{unit}.o"
        run([CLANG, "-target", TARGET, "-std=c++17", "-ffreestanding", "-mkernel",
             "-mgeneral-regs-only", "-fno-exceptions", "-fno-rtti", "-O2", *WARNINGS,
             *includes, "-c", DRIVER / f"{unit}.cpp", "-o", obj])
        return obj

    with ThreadPoolExecutor(max_workers=3) as pool:
        objects = list(pool.map(cross, UNITS))
    archive = staging / "libDodgeUfs.a"
    run([ar, "rcsD", archive, *objects])
    names = run([ar, "t", archive], capture_output=True, text=True).stdout.splitlines()
    require(names == [obj.name for obj in objects], "Unexpected archive membership")
    verified = {}
    for obj in objects:
        member = run([ar, "p", archive, obj.name], capture_output=True).stdout
        require(member == obj.read_bytes(), "Archive member differs from compiler output")
        verified[obj.name] = macho(member)
    return archive, objects, verified


def host_tests(staging):
    verified_root = staging / "verified_root.host.o"
    binary = staging / "DodgeUfsTest"
    includes = ["-I", VROOT / "include", "-I", DRIVER]
    run(["clang++-14", "-x", "c", "-std=c11", *WARNINGS, *SANITIZERS,
         *includes, "-c", VROOT / "src/verified_root.c", "-o", verified_root])
    run(["clang++-14", "-std=c++17", *WARNINGS, *SANITIZERS, "-no-pie", "-pthread",
         *includes, ROOT / "tests/DodgeUfsTest.cpp", *(DRIVER / f"{name}.cpp" for name in UNITS),
         verified_root, "-lcrypto", "-lz", "-o", binary])
    env = dict(os.environ, ASAN_OPTIONS="detect_leaks=1:halt_on_error=1",
               UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
    output = run([binary, *capture_arguments()], env=env, stdout=subprocess.PIPE, text=True).stdout
    require(output.splitlines() == [f"PASS {name}" for name in SUITES], "Host suite results incomplete")
    return output


def main():
    ar = shutil.which("llvm-ar-14") or shutil.which("llvm-ar")
    require(ar and CLANG.is_file() and shutil.which("clang++-14"), "Required native or host toolchain missing")
    OUT.mkdir(parents=True, exist_ok=True)
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="check-", dir=OUT) as directory:
        staging = Path(directory)
        archive, objects, verified = build_archive(staging, ar)
        output = host_tests(staging)
        report = {
            "schema_version": 1,
            "result": "PASS",
            "device": "OnePlus 13 (dodge)",
            "soc": "SM8750",
            "storage": "UFS 4.0",
            "target": TARGET,
            "xnu": "xnu-12377.121.6",
            "archive": str((OUT / archive.name).relative_to(ROOT)),
            "archive_sha256": sha(archive),
            "objects": verified,
            "source_sha256": {
                str(path.relative_to(ROOT)): sha(path)
                for path in sorted([*DRIVER.glob("*.h"), *DRIVER.glob("*.cpp"),
                                    ROOT / "tests/DodgeUfsTest.cpp",
                                    *ROOT.glob("tests/DodgeUfs/*.h"), Path(__file__).resolve()])
            },
            "host_test_compiler": "clang++-14",
            "host_sanitizers": ["address", "undefined"],
            "host_tests": {"passed": len(SUITES), "total": len(SUITES), "suites": list(SUITES)},
            "gpt_capture_tables_passed": 6,
            "hardware_tested": False,
            "scope": "Static kernel archive, synthetic hardware model, and offline captured GPT tables. "
                     "Native integration supplies SM8750 platform callbacks and XNU VerifiedRoot.",
        }
        report_text = json.dumps(report, indent=2) + "\n"
        require("/home/" not in report_text, "Public report contains a private path")
        for path in [*objects, archive]:
            path.replace(OUT / path.name)
        (OUT / "host-tests.log").write_text(output)
        REPORT.write_text(report_text)
    print(f"PASS: {len(UNITS)} arm64e PAC00 objects, {len(SUITES)}/{len(SUITES)} ASan/UBSan suites, hardware_tested=false")


if __name__ == "__main__":
    main()
