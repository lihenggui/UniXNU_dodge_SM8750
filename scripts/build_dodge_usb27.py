#!/usr/bin/env python3
"""Build and verify the dodge USB library for the iPadOS 27 kernel ABI."""
# SPDX-License-Identifier: BSD-2-Clause-Patent

from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.dont_write_bytecode = True
from build_dodge_security27 import (COMMON_FLAGS, HOST_FLAGS, ROOT, TARGET,
                                  TARGET_FLAGS, TOOLCHAIN_REL, XNU, checkouts,
                                  command, digest, input_path, require, verify_object)

USB_FIXTURES = {
    "xdci": ("Xdci", 0x2650, 280, "cb10c5cfd2ad707d4e165ad64622776ab46090239ebb53e410ca1d8fab96eb64"),
    "xhci": ("Xhci", 0x0f88, 323, "6b886fe9f38e7f71deedb9c998cdeb35012df01ad9d647904277604b8b4dcbc6"),
}
KERNELCACHE = "38e6d9fa5f789b8228f4617ef4c6d2a3fd8ab564abdc9b62920f1db53fc1780a"


def prepare_usb(stage, roots):
    lines = ['#pragma once', 'namespace dodge::usb27 {']
    checks = []
    fixtures = {}
    signatures = {"": "v", "uint32_t": "j", "void *,uint32_t": "Pvj",
                  "void *,uint32_t,uint64_t": "Pvjy"}
    for kind, (name, instance, slots, sha256) in USB_FIXTURES.items():
        basename = f"usb-{kind}-24A446.json"
        path = input_path(Path("sources/refs/UniXNU-sheng/scripts") / basename, roots)
        data = path.read_bytes()
        require(hashlib.sha256(data).hexdigest() == sha256, f"{basename} differs from the reviewed ABI")
        fixture = json.loads(data)
        vtable = int(fixture["vtable"], 16)
        methods = fixture["methods"]
        klass = f"AppleUSB{name.upper()}"
        require(fixture["kernelcache_sha256"] == KERNELCACHE and
                int(fixture["instance_size"], 16) == instance and len(fixture["slots"]) == slots and
                set(methods) == {str(index) for index in range(168, slots)} and
                int(fixture["bindings"][f"__ZTV12{klass}"], 16) == vtable - 16,
                f"{basename} has inconsistent layout or bindings")
        fingerprint = ", ".join(f"0x{part:02x}" for part in bytes.fromhex(sha256))
        lines.append(f"constexpr AbiIdentity k{name}Abi{{kBuild24A446, {instance}, {slots}, " f"{{{fingerprint}}}" "};")
        for index, method in methods.items():
            method_name = method["name"]
            mangled = f"_ZN12{klass}{len(method_name)}{method_name}E{signatures[method['parameters']]}"
            discriminator = int(fixture["slots"][int(index)][1], 16)
            checks.append(f'static_assert(__builtin_ptrauth_string_discriminator("{mangled}") == '
                          f'0x{discriminator:04x}, "{kind} PAC slot {index}");')
        fixtures[kind] = {"fixture": basename, "sha256": sha256, "instance_bytes": instance,
                          "slots": slots, "pac_slots_checked": len(methods)}
    lines.extend(["#if defined(__arm64e__)", *checks, "#endif", "}"])
    (stage / "DodgeUsbAbi27.generated.h").write_text("\n".join(lines) + "\n", encoding="utf-8")

    hardware = ROOT / "hardware/dodge-usb.json"
    data = json.loads(hardware.read_text())
    components = data["components"]
    layout = {node["path"]: node for group in components.values() for node in group["runtime_nodes"]}
    for path, base in (("/soc/hsphy@88e3000", "0x88e3000"), ("/soc/ssphy@88e8000", "0x88e8000"),
                       ("/soc/ssusb@a600000/dwc3@a600000", "0xa600000")):
        require(layout[path]["reg"][0]["physical"] == base, f"Unexpected USB capture window for {path}")
    require(layout["/soc/ssusb@a600000/dwc3@a600000"]["properties"]["interrupts"] == [0, 133, 4],
            "Unexpected DWC3 IRQ")
    return [], [], {"kernelcache_sha256": KERNELCACHE, "abi_24A446": fixtures,
                    "references": {
                        "m31_eusb2": "https://github.com/torvalds/linux/blob/v7.0/drivers/phy/qualcomm/phy-qcom-m31-eusb2.c",
                        "sm8750_qmp": "https://github.com/torvalds/linux/blob/v7.0/drivers/phy/qualcomm/phy-qcom-qmp-combo.c",
                        "usb_mux": "https://github.com/libimobiledevice/usbmuxd/blob/master/src/device.c",
                    },
                    "hardware_capture_sha256": digest(hardware),
                    "kernel_boot_tested": False, "qemu_boot_tested": False,
                    "scope": ("Host-tested PHY, USB role and DMA contracts, EP0, composite descriptors, "
                              "and usbmux/Lockdown framing. Native Apple stack binding, GLINK, DMA, "
                              "and display callbacks require platform integration.")}


def run_tests(host, test, inputs, includes, stage):
    binary = stage / "host-tests"
    command(host, *COMMON_FLAGS, *HOST_FLAGS, *includes, test, *inputs, "-o", binary)
    env = {**os.environ, "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
           "UBSAN_OPTIONS": "halt_on_error=1"}
    process = subprocess.run([binary], cwd=ROOT, capture_output=True, text=True, timeout=60, env=env)
    if process.returncode or process.stderr:
        sys.stderr.write(process.stdout + process.stderr)
        raise RuntimeError("Host ASan/UBSan checks failed")
    lines = process.stdout.splitlines()
    require(lines and lines[-1].startswith("RESULT "), "Missing host test result")
    passed, total = map(int, lines[-1].removeprefix("RESULT ").split("/"))
    cases = [line.removeprefix("PASS suite ") for line in lines[:-1] if line.startswith("PASS suite ")]
    require(passed == total == len(cases) == len(set(cases)) and total > 0, "Host test counts differ")
    return {"passed": passed, "total": total, "percent_passed": 100,
            "compiler": "clang++-14", "sanitizers": ["address", "undefined"], "cases": cases}


def build_archive(component, script, prepare):
    roots = checkouts()
    compiler = input_path(TOOLCHAIN_REL, roots)
    xnu = input_path(Path("sources/xnu-12377"), roots)
    revision = command("git", "-C", xnu, "describe", "--tags", "--exact-match", "HEAD",
                       text=True, capture_output=True).stdout.strip()
    require(revision == XNU, f"Expected pinned XNU release {XNU}")
    host = shutil.which("clang++-14")
    c_host = shutil.which("clang-14")
    archiver = shutil.which("llvm-ar-14") or shutil.which("llvm-ar")
    require(host and c_host and archiver, "Need Clang 14 with compiler-rt and llvm-ar")
    driver = ROOT / f"drivers/Dodge{component}27"
    test = ROOT / f"tests/Dodge{component}27Test.cpp"
    suffix = f"ipados27-dodge-{component.lower()}"
    output = ROOT / "build" / suffix
    report = ROOT / "reports/public" / f"{suffix}.json"
    output.mkdir(parents=True, exist_ok=True)
    report.parent.mkdir(parents=True, exist_ok=True)
    sources = sorted(driver.glob("*.cpp"))
    require(len(sources) >= 3 and test.is_file(), f"Missing Dodge{component}27 inputs")
    with TemporaryDirectory(prefix=".build-", dir=output) as tmp:
        stage = Path(tmp)
        support, extra_includes, details = prepare(stage, roots)
        includes = [flag for path in (driver, stage, *extra_includes) for flag in ("-I", path)]
        all_sources = [*sources, *support]
        require(len({source.stem for source in all_sources}) == len(all_sources), "Duplicate archive member")
        c_flags = []
        if any(source.suffix == ".c" for source in all_sources):
            sdk = input_path(Path("sources/iphoneos-sdk/iPhoneOS16.5.sdk"), roots)
            c_flags = ["-isysroot", sdk, "-Wno-unused-command-line-argument"]

        def compile_one(source):
            obj = stage / f"{source.stem}.o"
            flags = COMMON_FLAGS if source.suffix == ".cpp" else ["-std=c11", *COMMON_FLAGS[1:]]
            extra = c_flags if source.suffix == ".c" else []
            command(compiler, *flags, *TARGET_FLAGS, *extra, *includes, "-c", source, "-o", obj)
            verify_object(obj.name, obj.read_bytes())
            return obj

        with ThreadPoolExecutor(max_workers=4) as pool:
            objects = list(pool.map(compile_one, all_sources))
        archive = stage / f"libDodge{component}27.a"
        command(archiver, "--format=darwin", "rcsD", archive, *objects)
        listing = command(archiver, "t", archive, capture_output=True, text=True).stdout.splitlines()
        require(listing == [obj.name for obj in objects], "Archive members differ from compiled drivers")
        for obj in objects:
            member = command(archiver, "p", archive, obj.name, capture_output=True).stdout
            verify_object(obj.name, member)
            require(member == obj.read_bytes(), f"{obj.name} archive member differs")
        host_inputs = []
        for source in all_sources:
            if source.suffix == ".c":
                host_obj = stage / f"{source.stem}-host.o"
                command(c_host, "-std=c11", *COMMON_FLAGS[1:], *HOST_FLAGS, "-Qunused-arguments",
                        *includes, "-c", source, "-o", host_obj)
                host_inputs.append(host_obj)
            else:
                host_inputs.append(source)
        tests = run_tests(host, test, host_inputs, includes, stage)
        final_archive = output / archive.name
        files = sorted({*sources, *driver.glob("*.h"), test, script.resolve(), Path(__file__).resolve(),
                        ROOT / "scripts/build_dodge_security27.py"})
        payload = {
            "schema_version": 1,
            "result": "PASS", "target": TARGET, "xnu": XNU,
            "device": "OnePlus 13 (dodge)", "soc": "SM8750", "hardware_tested": False,
            "archive": {"path": final_archive.relative_to(ROOT).as_posix(), "sha256": digest(archive),
                        "object_format": "Mach-O 64-bit arm64e (PAC00)", "members": listing},
            "host_tests": tests, **details,
            "source_sha256": {path.relative_to(ROOT).as_posix(): digest(path) for path in files},
        }
        serialized = json.dumps(payload, indent=2) + "\n"
        require("/home/" not in serialized, "Public report contains an absolute home path")
        stage_report = stage / report.name
        stage_report.write_text(serialized, encoding="utf-8")
        archive.replace(final_archive)
        stage_report.replace(report)
    print(f"Dodge{component}27 PASS | {len(listing)} Mach-O arm64e (PAC00) objects | "
          f"{tests['passed']}/{tests['total']} ASan/UBSan tests (100%) | hardware_tested=false")


if __name__ == "__main__":
    try:
        build_archive("Usb", Path(__file__), prepare_usb)
    except (KeyError, RuntimeError, OSError, subprocess.SubprocessError, ValueError) as error:
        sys.exit(f"DodgeUsb27 build failed: {error}")
