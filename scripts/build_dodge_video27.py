#!/usr/bin/env python3
"""Cross-build and host-verify the SM8750 Iris VPU35 kernel archive."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = Path(os.environ.get("DODGE_REFERENCE", ROOT if (ROOT / ".toolchains").is_dir()
                                else ROOT.parent.parent)).resolve()
TARGET = "arm64e-apple-ios27.0"
DRIVER = ROOT / "drivers/DodgeVideo27"
OUTPUT = ROOT / "build/ipados27-dodge-video"
REPORT = ROOT / "reports/public/ipados27-dodge-video.json"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(args, **kwargs):
    return subprocess.run(args, check=True, timeout=120, **kwargs)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_object(data):
    require(len(data) >= 32 and struct.unpack_from("<4I", data) ==
            (0xfeedfacf, 0x0100000c, 0x80000002, 1), "Expected Mach-O arm64e PAC00 relocatable")
    count, extent = struct.unpack_from("<II", data, 16)
    end, offset, versions = 32 + extent, 32, []
    require(end <= len(data), "Out-of-bounds Mach-O commands")
    for _ in range(count):
        require(offset + 8 <= end, "Truncated Mach-O command")
        command, length = struct.unpack_from("<II", data, offset)
        require(length >= 8 and length % 8 == 0 and offset + length <= end, "Invalid Mach-O command")
        if command == 0x32:
            require(length >= 24, "Truncated Mach-O build version")
            versions.append(struct.unpack_from("<II", data, offset + 8))
        offset += length
    require(offset == end and versions == [(2, 27 << 16)], "Expected iOS 27.0 deployment")


def inventory_model(path):
    data = json.loads(path.read_text())
    require(data["device"]["soc"] == "SM8750" and data["device"]["codename"] == "dodge",
            "Unexpected video hardware capture")
    nodes = data["components"]
    codec, = nodes["codec"]["runtime_nodes"]
    require(codec["enabled_in_runtime_tree"], "Dodge stock VPU is not enabled")
    irq_type, irq, irq_flags = codec["properties"]["interrupts"]
    require((irq_type, irq_flags) == (0, 4), "Expected a level-high GIC SPI")

    def window(section):
        node, = nodes[section]["runtime_nodes"]
        reg, = node["reg"]
        return [int(reg["physical"], 16), reg["bytes"]]

    def resources(names, key):
        return [[name, int(ref["provider"].rsplit("@", 1)[1], 16), ref["args"][0]]
                for name, ref in zip(codec["properties"][names], codec["references"][key], strict=True)]

    streams = []
    secure_bitstream_mask = None
    for node in nodes["codec_context_banks"]["runtime_nodes"]:
        iommu = node["references"].get("iommus", [])
        for stream in iommu:
            require(stream["provider"] == "/soc/apps-smmu@15000000", "Unexpected video SMMU provider")
            streams.append(int(stream["stream_id"], 16))
            if node["path"].endswith("/secure_bitstream_cb"):
                secure_bitstream_mask = int(stream["stream_match_mask"], 16)
    return {
        "compatible": codec["compatible"][0], "codec": window("codec"),
        "video_cc": window("clock_power_controller"), "firmware_memory": window("reserved_firmware_memory"),
        "interrupt": irq + 32, "streams": streams, "secure_bitstream_mask": secure_bitstream_mask,
        "clocks": resources("clock-names", "clocks"),
        "domains": resources("power-domain-names", "power-domains"), "resets": resources("reset-names", "resets"),
    }


def main():
    clang = REFERENCE / ".toolchains/xnu-linux/llvm/bin/clang++"
    ar, nm = shutil.which("llvm-ar-14"), shutil.which("llvm-nm-14")
    require(clang.is_file() and ar and nm and shutil.which("clang++-14"), "Required Clang tools are unavailable")
    hardware = ROOT / "hardware/dodge-video.json"
    expected = inventory_model(hardware)
    sources = sorted(DRIVER.glob("*.cpp"))
    require(sources, "No cross-build sources")
    test = ROOT / "tests/DodgeVideo27Test.cpp"
    common = ["-std=c++17", "-Wall", "-Wextra", "-Werror", "-I", DRIVER]
    flags = ["-target", TARGET, "-ffreestanding", "-mkernel", "-fapple-kext", "-nostdlibinc",
             "-fptrauth-function-pointer-type-discrimination", "-mgeneral-regs-only", "-O2"]
    OUTPUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=OUTPUT) as scratch:
        stage = Path(scratch)

        def compile_unit(source):
            obj = stage / (source.stem + ".o")
            run([clang, *flags, *common, "-c", source, "-o", obj])
            verify_object(obj.read_bytes())
            return obj

        with ThreadPoolExecutor(max_workers=4) as workers:
            objects = list(workers.map(compile_unit, sources))
        archive = stage / "libDodgeVideo27.a"
        run([ar, "rcs", archive, *objects])
        names = run([ar, "t", archive], capture_output=True, text=True).stdout.splitlines()
        require(names == [obj.name for obj in objects], "Unexpected archive members")
        for obj in objects:
            data = run([ar, "p", archive, obj.name], capture_output=True).stdout
            verify_object(data)
            require(data == obj.read_bytes(), "Archive member differs from compiled object")
        definitions = set()
        undefined = set()
        for obj in objects:
            definitions.update(line.split()[-1] for line in run(
                [nm, "--defined-only", "--extern-only", obj], capture_output=True, text=True).stdout.splitlines())
            undefined.update(line.split()[-1] for line in run(
                [nm, "--undefined-only", obj], capture_output=True, text=True).stdout.splitlines())
        kernel_imports = sorted(undefined - definitions)
        require(set(kernel_imports) <= {"_memcpy", "_memset", "_bzero", "_memmove",
                                        "___stack_chk_fail", "___stack_chk_guard"},
                "Unexpected driver archive imports")

        exe = stage / "DodgeVideo27Test"
        run(["clang++-14", *common, "-O1", "-g", "-fno-omit-frame-pointer", "-fno-pie", "-no-pie",
             "-fsanitize=address,undefined", "-fno-sanitize-recover=all", test, *sources, "-o", exe])
        env = dict(os.environ, ASAN_OPTIONS="halt_on_error=1:detect_leaks=1", UBSAN_OPTIONS="halt_on_error=1")
        counts = run([exe], env=env, capture_output=True, text=True).stdout.strip()
        match = re.fullmatch(r"PASS (\d+)/(\d+) checks across (\d+) suites", counts)
        require(match and int(match[1]) > 0 and match[1] == match[2] and match[3] == "6",
                "Incomplete sanitizer result")
        actual = json.loads(run([exe, "--inventory"], env=env, capture_output=True, text=True).stdout)
        require(expected == actual, "Compiled VPU register inventory differs from the Dodge runtime FDT")
        references = {}
        for name in ("UniXNU-sheng", "Thxsry-unixnu-elden"):
            references[name] = run(["git", "-C", REFERENCE / "sources/refs" / name,
                                    "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        report = {
            "result": "PASS", "target": TARGET, "xnu": "xnu-12377.121.6",
            "hardware_tested": False, "runtime_bound": False,
            "scope": "Freestanding kernel archive with platform-owned power, PAS, SMMU, workloop and IOSurface callbacks. "
                     "The host firmware peer exercises Gen2 packets; the device and VideoToolbox integration remain untested.",
            "archive": str((OUTPUT / archive.name).relative_to(ROOT)), "archive_sha256": sha(archive),
            "object_format": "Mach-O 64-bit arm64e (PAC00)", "members": names, "kernel_imports": kernel_imports,
            "inventory": actual, "inventory_sha256": sha(hardware), "references": references,
            "host_tests": {
                "passed": int(match[1]), "total": int(match[2]),
                "suites": ["HFI ring and wraparound", "H.264, HEVC and AV1 parameters", "HEVC EOS",
                           "H.264 EOS", "IOSurface bounds, encode and teardown", "fault, timeout and reset recovery"],
                "sanitizers": ["address", "undefined"],
            },
        }
        sanitized = json.dumps(report, indent=2) + "\n"
        require("/home/" not in sanitized, "Unsanitized public report")
        staged_report = stage / REPORT.name
        staged_report.write_text(sanitized)
        archive.replace(OUTPUT / archive.name)
        staged_report.replace(REPORT)
    print(f"{counts} (ASan/UBSan). {len(names)} Mach-O arm64e (PAC00) objects. Hardware untested.")


if __name__ == "__main__":
    main()
