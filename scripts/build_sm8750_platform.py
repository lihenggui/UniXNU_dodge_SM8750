#!/usr/bin/env python3
"""Compile and verify the Dodge SM8750 platform library and sanitizer tests."""

import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MAIN = ROOT.parent.parent if ROOT.parent.name == ".worktrees" else ROOT
DRIVER = ROOT / "drivers/DodgeSm8750Platform"
TEST = ROOT / "tests/DodgeSm8750PlatformTest.cpp"
BUILD = ROOT / "build/ipados27-sm8750-platform"
REPORT = ROOT / "reports/public/ipados27-sm8750-platform.json"
TARGET = "arm64e-apple-ios27.0"
WARNINGS = ["-Wall", "-Wextra", "-Werror", "-Wpedantic"]
SANITIZERS = ["-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer"]


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(*args, **kwargs):
    return subprocess.run(args, check=True, cwd=ROOT, **kwargs)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verify_object(data, name):
    require(len(data) >= 32, f"{name} has a truncated Mach-O header")
    magic, cpu, subtype, kind, count, commands = struct.unpack_from("<6I", data)
    require((magic, cpu, subtype, kind) == (0xFEEDFACF, 0x0100000C, 0x80000002, 1),
            f"{name} is not a Mach-O 64-bit arm64e PAC00 relocatable object")
    end = 32 + commands
    require(end <= len(data), f"{name} has truncated load commands")
    offset = 32
    found = False
    for _ in range(count):
        require(offset + 8 <= end, f"{name} has a truncated load command")
        cmd, length = struct.unpack_from("<II", data, offset)
        require(length >= 8 and offset + length <= end, f"{name} has an invalid load command")
        if cmd == 0x32:  # LC_BUILD_VERSION
            require(length >= 24, f"{name} has an incomplete LC_BUILD_VERSION")
            platform, minimum = struct.unpack_from("<II", data, offset + 8)
            require((platform, minimum) == (2, 27 << 16), f"{name} has the wrong deployment target")
            found = True
        elif cmd == 0x25:  # LC_VERSION_MIN_IPHONEOS
            require(length >= 16, f"{name} has an incomplete LC_VERSION_MIN_IPHONEOS")
            require(struct.unpack_from("<I", data, offset + 8)[0] == 27 << 16,
                    f"{name} has the wrong deployment target")
            found = True
        offset += length
    require(found and offset == end, f"{name} has no verified iOS deployment target")


def standard(path):
    return "-std=c++17" if path.suffix == ".cpp" else "-std=c11"


def verify_board_ranges(host):
    memory = json.loads((MAIN / "hardware/dodge-platform-memory.json").read_text())
    power = json.loads((MAIN / "hardware/dodge-power.json").read_text())
    dram = memory["dram"]
    expected = {}
    for key, field in [("bank", "bootloader_ddr_banks"), ("runtime", "runtime_memory_reg_entries"),
                       ("hole", "holes_inside_ddr_banks")]:
        expected[key] = [(int(row["start"], 16), row["bytes"]) for row in dram[field]]
    expected["reservation"] = [
        (int(reg["physical"], 16), reg["bytes"])
        for node in dram["reserved_memory_nodes"] if node["enabled_in_runtime_tree"]
        for reg in node.get("reg", []) if "physical" in reg and reg["bytes"]
    ]
    components = memory["components"]
    for key, component, paths in [
        ("gic", "gic", ("interrupt-controller@", "msi-controller@")),
        ("rsc", "rpmh_cmd_db", ("/rsc@",)),
        ("spmi", "spmi", ("/qcom,spmi@", "/spmi-debug@")),
        ("tlmm", "tlmm", ("/pinctrl@",)),
        ("shared", "smem_glink_ipcc", ("/smem_region@", "/qcom,ipcc@")),
        ("cmddb", "rpmh_cmd_db", ("/aop_cmd_db_region@",)),
        ("smmu", "smmu", ("/apps-smmu@",)),
        ("rtc", "rtc", ("/rtc@",)),
    ]:
        expected[key] = [
            (int(reg.get("physical", reg["address"]), 16), reg.get("bytes", 0))
            for node in components[component]["runtime_nodes"]
            if any(path in node["path"] for path in paths)
            for reg in node.get("reg", [])
        ]
    pmk = next((node for node in power["components"]["spmi_pmics"]["runtime_nodes"]
                if node["path"] == "/soc/qcom,spmi@c42d000/qcom,pmk8550@0"), None)
    require(pmk and pmk["enabled_in_runtime_tree"], "PMK8550 is absent from the power inventory")
    expected["rtc"].append((int(pmk["reg"][0]["address"], 16), 0))
    actual = {}
    completed = run(host, "--board-ranges", capture_output=True, text=True)
    for row in completed.stdout.splitlines():
        key, base, length = row.split()
        actual.setdefault(key, []).append((int(base, 16), int(length, 16)))
    require(actual.keys() == expected.keys(), "Board map range groups differ from the inventory")
    for key in expected:
        require(sorted(actual[key]) == sorted(expected[key]), f"Board map range mismatch in {key}")


def build(output):
    clang = MAIN / ".toolchains/xnu-linux/llvm/bin/clang"
    host = shutil.which("clang++-14")
    host_c = shutil.which("clang-14")
    archive_tool = shutil.which("llvm-ar-14") or shutil.which("llvm-ar")
    require(clang.is_file() and host and host_c and archive_tool, "Clang, Clang 14 and llvm-ar are required")
    sources = sorted(p for p in DRIVER.rglob("*") if p.is_file() and p.suffix in {".c", ".cpp"})
    require(sources, "No platform compilation units found")
    names = [p.relative_to(DRIVER).as_posix().replace("/", "__") + ".o" for p in sources]
    require(len(set(names)) == len(sources), "Platform archive member names collide")

    def compile_unit(pair):
        source, name = pair
        target_object = output / name
        host_object = output / f"host-{name}"
        cross_flags = ["-fno-exceptions", "-fno-rtti"] if source.suffix == ".cpp" else []
        run(clang, "-target", TARGET, "-ffreestanding", "-mkernel", "-O2", standard(source),
            *WARNINGS, *cross_flags, "-I", DRIVER, "-c", source, "-o", target_object)
        verify_object(target_object.read_bytes(), name)
        compiler = host if source.suffix == ".cpp" else host_c
        run(compiler, standard(source), "-O1", "-g", *WARNINGS, *SANITIZERS,
            "-I", DRIVER, "-c", source, "-o", host_object)
        return target_object, host_object

    with ThreadPoolExecutor(max_workers=4) as executor:
        target_objects, host_objects = zip(*executor.map(compile_unit, zip(sources, names)))
    archive = output / "libDodgeSm8750Platform.a"
    run(archive_tool, "--format=darwin", "rcs", archive, *target_objects)
    listing = run(archive_tool, "t", archive, capture_output=True, text=True).stdout.splitlines()
    require(listing == names, "Archive member list differs from the compiled source list")
    members = []
    for source, target_object in zip(sources, target_objects):
        raw = run(archive_tool, "p", archive, target_object.name, capture_output=True).stdout
        verify_object(raw, target_object.name)
        require(raw == target_object.read_bytes(), f"Archive member changed: {target_object.name}")
        members.append({"source": source.relative_to(ROOT).as_posix(),
                        "object": target_object.name, "sha256": digest(raw)})

    executable = output / "DodgeSm8750PlatformTest"
    run(host, "-std=c++17", "-O1", "-g", "-no-pie", *WARNINGS, *SANITIZERS,
        "-I", DRIVER, TEST, *host_objects, "-o", executable)
    environment = dict(os.environ, ASAN_OPTIONS="detect_leaks=1:halt_on_error=1",
                       UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
    completed = run(executable, env=environment, stdout=subprocess.PIPE, text=True)
    lines = completed.stdout.splitlines()
    require(lines and all(re.fullmatch(r"PASS [a-z0-9_]+", line) for line in lines),
            f"Unexpected test results: {completed.stdout}")
    cases = [line[5:] for line in lines]
    require(len(set(cases)) == len(cases), "Duplicate host test case names")
    verify_board_ranges(executable)
    return archive, members, cases


def main():
    BUILD.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="verify-", dir=BUILD) as temporary:
        output = Path(temporary)
        archive, members, cases = build(output)
        report = {
            "schema_version": 1,
            "result": "PASS",
            "target": TARGET,
            "xnu": "xnu-12377.121.6",
            "device": "OnePlus 13 PJZ110 / CPH2653 (dodge)",
            "hardware_tested": False,
            "board_map": {
                "inventories": {
                    name: digest((MAIN / "hardware" / name).read_bytes())
                    for name in ("dodge-platform-memory.json", "dodge-power.json")
                },
                "firmware_dtb_indices_for_gcc_tcsr_and_s7i": list(range(2, 10)),
                "legacy_rpm_glink": "Requires a caller-supplied message-RAM mapping",
            },
            "archive": {
                "path": (BUILD / archive.name).relative_to(ROOT).as_posix(),
                "sha256": digest(archive.read_bytes()),
                "format": "Mach-O 64-bit arm64e PAC00",
                "objects": members,
            },
            "host_tests": {
                "compiler": "clang++-14",
                "sanitizers": ["address", "undefined"],
                "total": len(cases),
                "passed": len(cases),
                "pass_percent": 100,
                "cases": cases,
                "capture_range_comparison": "PASS",
            },
        }
        serialized = json.dumps(report, indent=2) + "\n"
        require("/home/" not in serialized, "Public report contains an absolute workspace path")
        archive.replace(BUILD / archive.name)
        REPORT.write_text(serialized)
    print(f"PASS: {len(members)} Mach-O arm64e PAC00 objects archived; "
          f"{len(cases)}/{len(cases)} ASan/UBSan tests passed; board ranges verified.")


if __name__ == "__main__":
    main()
