#!/usr/bin/env python3
"""Build and exercise the iPadOS 27 DodgePower kernel archive."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_REFERENCE = ROOT if (ROOT / ".toolchains/xnu-linux").is_dir() else ROOT.parent.parent
REFERENCE = Path(os.environ.get("DODGE_POWER_REFERENCE", DEFAULT_REFERENCE)).resolve()
DRIVERS = ROOT / "drivers/DodgePower"
OUT = ROOT / "build/ipados27-dodge-power"
REPORT = ROOT / "reports/public/ipados27-dodge-power.json"
TRIPLE = "arm64e-apple-ios27.0"
XNU = "xnu-12377.121.6"
SOURCES = tuple(sorted(DRIVERS.glob("*.cpp")))
ARMCPU = REFERENCE / "sources/UniXNU/drivers/ArmCpu"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(args, **kwargs):
    return subprocess.run(args, check=True, timeout=90, **kwargs)


def thermal_table(data):
    rows, profiles = [], {}
    for zone in data["thermal_zones"]:
        if not zone["enabled_in_runtime_tree"]:
            continue
        sensor, = zone["references"]["thermal-sensors"]
        provider, args = sensor["provider"], sensor["args"]
        name = zone["path"].rsplit("/", 1)[1]
        tsens = re.fullmatch(r"/soc/tsens([0-3])@c22[89ab]000", provider)
        alarm = re.search(r"@(\w+)/[^/]+-temp-alarm(?:-lite)?@(\w+)$", provider)
        cpu = re.match(r"cpu(?:ss)?-([01])-", name)
        selector = 0
        if tsens:
            selector, (channel,), bus = int(tsens[1]), args, "Tsens"
            require(0 <= channel < 16, "TSENS sensor outside the controller")
        elif provider.endswith("/qcom,pmk8550@0/vadc@9000"):
            (channel,), bus = args, "Adc"
        elif alarm:
            selector, channel, bus = int(alarm[1], 16), int(alarm[2], 16), "PmicAlarm"
        elif provider == "/soc/qmi-ts-sensors":
            (channel,), bus = args, "Qmi"
        else:
            require(re.search(r"/bcl(?:@4700|-soc)$", provider), f"Unknown thermal sensor provider {provider}")
            # BCL pseudo-zones carry current/voltage/SoC rather than temperature.
            continue
        properties = [trip["properties"] for trip in zone["trips"] if trip["enabled_in_runtime_tree"]]
        passives = sorted({p["temperature"] for p in properties if p["type"] == "passive"})
        trips = []
        for p in properties:
            temp, hyst, kind = p["temperature"], p["hysteresis"], p["type"]
            require(-50000 <= temp <= 175000 and 0 <= hyst <= 50000, "Invalid Celsius trip")
            level = {"hot": "Hot", "critical": "Critical"}.get(kind)
            if kind == "passive":
                level = "Passive" if temp == passives[0] else "Severe"
            require(level is not None, "Unknown trip kind")
            trips.append((temp, hyst, level))
        require(0 < len(trips) <= 16, "Invalid thermal trip count")
        profile = profiles.setdefault(tuple(trips), len(profiles))
        cpu_mask = (1 << int(cpu[1])) if cpu else 0
        rows.append(f'    {{"{name}", SensorBus::{bus}, {selector}, {channel}, {cpu_mask}, '
                    f'Trips{profile}, {len(trips)}}},')
    lines = ["// Generated from hardware/dodge-power.json."]
    for trips, index in profiles.items():
        body = ", ".join(f"{{{t}, {h}, ThermalLevel::{kind}}}" for t, h, kind in trips)
        lines.append(f"constexpr ThermalTrip Trips{index}[] = {{{body}}};")
    lines += ["constexpr ThermalZone BoardZones[] = {", *rows, "};", ""]
    return "\n".join(lines), len(rows)


def recipe_flags():
    # Use the generated headers and preprocessor definitions from the real
    # XNU target. Build the archive as Mach-O objects instead of XNU's LTO IR.
    native = REFERENCE / "build/unixnu/dodge/ipados-27.0.1-24A446/dodge_ipados27/tree"
    records = sorted(native.glob("build/xnu/fileset-reference/*/lto-obj/"
                                 "RELEASE_ARM64_BCM2837/iokit/RELEASE/IOPMPowerSource.cpo.json"))
    for record in records:
        manifest = record.parents[4] / "inputs.json"
        if not manifest.is_file():
            continue
        versions = json.loads(manifest.read_text()).get("versions", {})
        if (versions.get("UNIXNU_XNU_VERSION") != XNU.removeprefix("xnu-") or
                versions.get("UNIXNU_IOS_VERSION") != "27.0"):
            continue
        recipe = json.loads(record.read_text().strip().rstrip(","))
        directory = Path(recipe["directory"])
        if not (directory / "meta_features.h").is_file():
            continue
        original = iter(recipe["arguments"])
        flags = []
        for opt in original:
            if opt in ("-D", "-U", "-I", "-include"):
                value = next(original)
                if opt in ("-I", "-include"):
                    value = str(directory / value)
                flags += ["-isystem" if opt == "-I" else opt, value]
        return directory, flags, native
    raise ValueError(f"Build the {XNU} iPadOS 27 reference kernel headers first")


def verify_macho(data):
    expected = (0xfeedfacf, 0x0100000c, 0x80000002, 1)
    require(struct.unpack_from("<4I", data) == expected, "Expected Mach-O arm64e (PAC00) object")
    ncmds, sizeofcmds = struct.unpack_from("<2I", data, 16)
    offset, versions = 32, []
    end = offset + sizeofcmds
    require(end <= len(data), "Truncated Mach-O commands")
    for _ in range(ncmds):
        require(offset + 8 <= end, "Truncated Mach-O command")
        command, length = struct.unpack_from("<II", data, offset)
        require(length >= 8 and length % 8 == 0 and offset + length <= end, "Invalid Mach-O command")
        if command == 0x32:
            require(length >= 24, "Invalid Mach-O build version command")
            versions.append(struct.unpack_from("<II", data, offset + 8))
        offset += length
    require(offset == end and versions == [(2, 27 << 16)], "Expected iOS 27.0 deployment")


def validate_inventory(power, platform):
    require(power["device"]["codename"] == platform["device"]["codename"] == "dodge",
            "Expected Dodge hardware inventory")
    require([c["core_count"] for c in platform["cpu_topology"]["clusters"]] == [6, 2],
            "Unexpected Oryon topology")
    require(not power["components"]["cpu_static_opp_tables"]["observed_in_captured_dtb"],
            "Review CPU firmware OPP discovery against the updated capture")


def main():
    power_path = REFERENCE / "hardware/dodge-power.json"
    platform_path = REFERENCE / "hardware/dodge-platform-memory.json"
    power = json.loads(power_path.read_text())
    platform = json.loads(platform_path.read_text())
    validate_inventory(power, platform)
    table, zones = thermal_table(power)
    directory, flags, native = recipe_flags()
    clang = REFERENCE / ".toolchains/xnu-linux/llvm/bin/clang"
    ar = shutil.which("llvm-ar-14") or shutil.which("llvm-ar")
    require(ar is not None, "LLVM ar is required")
    require(len(SOURCES) >= 4, "Incomplete driver source set")
    OUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=OUT) as temporary:
        stage = Path(temporary)
        (stage / "DodgeThermalZones.inc").write_text(table)
        common = ["-std=c++17", "-Wall", "-Wextra", "-Werror", "-I", DRIVERS, "-I", ARMCPU, "-I", stage]
        cross = [clang, "-target", TRIPLE, "-ffreestanding", "-mkernel", "-fapple-kext",
                 "-fptrauth-function-pointer-type-discrimination", "-nostdlibinc",
                 "-mgeneral-regs-only", "-O2", "-DDODGE_POWER_XNU", *common, *flags,
                 "-isystem", native / ".cache/fakeroot/System/Library/Frameworks/Kernel.framework/Versions/A/PrivateHeaders"]

        def compile_unit(source):
            obj = stage / (source.stem + ".o")
            run([*cross, "-c", source, "-o", obj], cwd=directory)
            verify_macho(obj.read_bytes())
            return obj

        with ThreadPoolExecutor(max_workers=4) as pool:
            objects = list(pool.map(compile_unit, SOURCES))
        archive = stage / "libDodgePower.a"
        run([ar, "rcs", archive, *objects])
        members = run([ar, "t", archive], capture_output=True, text=True).stdout.splitlines()
        require(members == [obj.name for obj in objects], "Archive object list mismatch")
        for member, obj in zip(members, objects):
            data = run([ar, "p", archive, member], capture_output=True).stdout
            verify_macho(data)
            require(data == obj.read_bytes(), "Archive member differs from the verified object")

        exe = stage / "DodgePowerTest"
        run(["clang++-14", *common, "-O1", "-g", "-fno-omit-frame-pointer", "-fno-pie", "-no-pie",
             "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
             ROOT / "tests/DodgePowerTest.cpp", *SOURCES, "-o", exe])
        env = dict(os.environ, ASAN_OPTIONS="halt_on_error=1:detect_leaks=1",
                   UBSAN_OPTIONS="halt_on_error=1")
        process = subprocess.run([exe], stdout=subprocess.PIPE, text=True, env=env, timeout=90)
        test = process.stdout.strip()
        if process.returncode:
            print(test, file=sys.stderr)
            raise SystemExit(process.returncode if process.returncode > 0 else 1)
        match = re.fullmatch(r"PASS (\d+)/(\d+) checks across (\d+) suites", test)
        require(match and int(match[1]) == int(match[2]) and int(match[1]) and int(match[3]) == 6,
                "Incomplete host test result")
        report = {
            "result": "PASS", "target": TRIPLE, "xnu": XNU, "architecture": "arm64e (PAC00)",
            "archive": str((OUT / archive.name).relative_to(ROOT)),
            "archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
            "objects": members, "thermal_zones": zones, "cpu_frequency_source": "SCMI firmware OPP discovery",
            "inventory_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                                 for p in (power_path, platform_path)},
            "host_tests": {"passed": int(match[1]), "total": int(match[2]), "suites": int(match[3]),
                           "sanitizers": ["address", "undefined"]},
            "hardware_tested": False,
            "runtime_bound": False,
            "scope": "Kernel archive and host transport models",
        }
        serialized = json.dumps(report, indent=2) + "\n"
        require("/home/" not in serialized, "Unsanitized report")
        staged_report = stage / REPORT.name
        staged_report.write_text(serialized)
        archive.replace(OUT / archive.name)
        staged_report.replace(REPORT)
    print(f"{test} (ASan/UBSan). {len(members)} Mach-O arm64e (PAC00) objects. Hardware untested.")


if __name__ == "__main__":
    main()
