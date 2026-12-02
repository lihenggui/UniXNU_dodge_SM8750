#!/usr/bin/env python3
"""Build and verify the dodge Peach library for iPadOS 27."""
# SPDX-License-Identifier: BSD-2-Clause-Patent

import hashlib
import json
from pathlib import Path
import plistlib
import re
import struct
import subprocess
import sys

sys.dont_write_bytecode = True
from build_dodge_usb27 import build_archive
from build_dodge_security27 import ROOT, command, digest, input_path, require

ATH_HEAD = "61c3fac122ccfdc54c4adc70eae93c545918928c"


def has_revision(repo, revision):
    return repo.is_dir() and subprocess.run(
        ["git", "-C", repo, "cat-file", "-e", f"{revision}^{{commit}}"],
        capture_output=True).returncode == 0


def file_at(repo, revision, path):
    return command("git", "-C", repo, "show", f"{revision}:{path}", capture_output=True).stdout


def check_tables(pagani, facts):
    tables = (pagani / "PaganiWifiTables.h").read_text()

    def block(declaration):
        return tables.split(declaration + " = {", 1)[1].split("};", 1)[0]

    sequence = re.findall(r"\{(0x[\da-f]+),\s*(0x[\da-f]+)\}", block("constexpr Write kSequence[]"))
    words = [word for offset, value in sequence for word in (int(offset, 16), int(value, 16), 0)]
    require(len(sequence) == facts["phy_writes"] == 128 and
            hashlib.sha256(struct.pack(">384I", *words)).hexdigest() == facts["phy_sequence_sha256"],
            "Compiled PCIe QMP writes differ from the captured sequence")
    pins = re.findall(r'\{"([^"]+)",\s*(\d+),', block("constexpr Pin kPins[]"))
    require({name: int(pin) for name, pin in pins} == facts["gpio"] and len(pins) == 8,
            "Compiled pins differ from the capture")
    rails = re.findall(r'\{"([^"]+)",\s*"([^"]+)",\s*"([^"]+)",\s*0x[\da-f]+,\s*'
                       r'(\d+),\s*(\d+),\s*(\d+),\s*(\d+),', block("constexpr Rail kRails[]"))
    require(len(rails) == len(facts["rails"]) == 6, "Wrong WLAN rail count")
    for row, rail in zip(rails, facts["rails"]):
        supply, resource, regulator, minimum, maximum, chosen, load = row
        require((supply, resource, regulator, int(minimum), int(maximum), int(load)) ==
                tuple(rail[key] for key in ("supply", "resource", "regulator", "minimum_mv", "maximum_mv", "load_ma"))
                and int(chosen) == rail["minimum_mv"], f"Compiled regulator differs from {supply}")
    windows = re.findall(r'\{"([^"]+)",\s*(0x[\da-f]+),\s*(0x[\da-f]+),', block("constexpr Window kPcie0Windows[]"))
    parsed = {name: (int(base, 16), int(length, 16)) for name, base, length in windows}
    aliases = {"dm_core": "dbi", "iatu": "atu", "conf": "config"}
    for window in facts["registers"]:
        name = window["name"]
        require(parsed.get(aliases.get(name, name)) == (int(window["physical"], 16), window["bytes"]),
                f"Compiled PCIe window differs from {name}")


def prepare_wifi(stage, roots):
    spec = json.loads((ROOT / "profiles/os/ios-16.7.16-20H392/wifi-source.json").read_text())
    pin = spec["revision"]
    repo = next((base / relative for base in roots for relative in
                 (".cache/upstream-review/pagani-drivers", ".cache/dodge-wifi/reference.git",
                  "sources/UniXNU-Pagani-Drivers") if has_revision(base / relative, pin)), None)
    require(repo is not None, "Missing pinned local Pagani WLAN bring-up source")
    pagani = stage / "pagani"
    pagani.mkdir()
    names = ("PaganiWifiTables.h", "WifiBringup.h", "WifiBringup.cpp", "WifiUtil.h", "Test/bringup.cpp")
    for name in names:
        file = pagani / name
        file.parent.mkdir(exist_ok=True)
        file.write_bytes(file_at(repo, pin, f"{spec['source_directory']}/{name}"))
        if name in spec["before_sha256"]:
            require(digest(file) == spec["before_sha256"][name], f"Unexpected WLAN source {name}")
    patch = ROOT / spec["patch"]
    require(digest(patch) == spec["patch_sha256"], "Unexpected six-rail board patch")
    # Use the reviewed board and host-fixture hunks. The firmware-only test
    # patch belongs to the older builder and does not enter this archive.
    board_patch = patch.read_text().split("--- a/Test/firmware.c", 1)[0]
    patched = subprocess.run(["patch", "--batch", "--fuzz=0", "-p1"],
                             input=board_patch, cwd=pagani, text=True, check=True, capture_output=True)
    require("offset" not in patched.stdout.lower(), "Six-rail patch was not exact")
    for name in names:
        if name in spec["after_sha256"]:
            require(digest(pagani / name) == spec["after_sha256"][name], f"Unexpected patched WLAN source {name}")
    hardware = ROOT / "hardware/dodge-wifi.json"
    facts = json.loads(hardware.read_text())
    check_tables(pagani, facts)
    require(facts["supported_pci_device"] == "17cb:110e" and facts["controller"] == 0 and
            facts["iommu_streams"] == {"root": "0x1400", "endpoint": "0x1401"},
            "Unexpected PCIe0 identity or stream IDs")

    ath = input_path(Path("sources/refs/Ath12kWifi"), roots)
    require(has_revision(ath, ATH_HEAD), "Missing pinned Ath12kWifi source")
    control = stage / "ath12k"
    control.mkdir()
    for name in ("include/nw_control.h", "src/nw_control_wire.c"):
        (control / Path(name).name).write_bytes(file_at(ath, ATH_HEAD, name))
    old = ROOT / "drivers/DodgeWifi"
    launchd = ROOT / "drivers/DodgeWifi27/org.unixnu.wifi.supplicant.plist"
    job = plistlib.loads(launchd.read_bytes())
    require(job["Label"] == "org.unixnu.wifi.supplicant" and job["ProgramArguments"] ==
            ["/usr/libexec/unixnu-wpa_supplicant", "-Dsheng", "-ien0",
             "-c/private/var/ngpu/etc/wifi/wpa_supplicant.conf", "-q", "-s"] and
            job["RunAtLoad"] is True and job["KeepAlive"] is True and
            job["UserName"] == "root" and job["Umask"] == 0o77,
            "LaunchDaemon contract differs from the referenced iPadOS supplicant")
    sources = [pagani / "WifiBringup.cpp", old / "DodgeWifi.cpp", control / "nw_control_wire.c"]
    sha = {f"PaganiWifi/{name}": digest(pagani / name) for name in names}
    sha.update({f"Ath12kWifi/{name}": digest(control / name)
                for name in ("nw_control.h", "nw_control_wire.c")})
    sha.update({path.relative_to(ROOT).as_posix(): digest(path)
                for path in (old / "DodgeWifi.cpp", old / "DodgeWifi.h")})
    return sources, [pagani, control, old], {
        "references": {"pagani": pin, "ath12k_wifi": ATH_HEAD,
                       "six_rail_patch_sha256": digest(patch), "sources_sha256": sha,
                       "awdl_wire": "https://github.com/seemoo-lab/owl"},
        "hardware_capture_sha256": digest(hardware),
        "launchd": {"label": job["Label"], "manifest_sha256": digest(launchd),
                    "control_service": "org.unixnu.wifi.control"},
        "board": {"pci_device": facts["supported_pci_device"], "regulator_rails": len(facts["rails"]),
                  "pins": len(facts["gpio"]), "qmp_phy_writes": facts["phy_writes"]},
        "kernel_boot_tested": False, "qemu_boot_tested": False, "awdl_interoperability_tested": False,
        "scope": ("Offline board bring-up and recovery, DMA/MSI and firmware contracts, station policy, "
                  "Ath12kWifi user control framing, and AWDL peer scheduling. Radio firmware, native "
                  "network registration, supplicant service installation and AWDL interoperability "
                  "require platform integration."),
    }


if __name__ == "__main__":
    try:
        build_archive("Wifi", Path(__file__), prepare_wifi)
    except (KeyError, RuntimeError, OSError, subprocess.SubprocessError, ValueError) as error:
        sys.exit(f"DodgeWifi27 build failed: {error}")
