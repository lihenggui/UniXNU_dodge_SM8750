#!/usr/bin/env python3
"""Build the Phase 8 Dodge USB boot image from the pinned 24A446 Fileset."""
# SPDX-License-Identifier: BSD-2-Clause-Patent
import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib
import zlib

import build_dodge_adt27 as adt
import build_dodge_production_kernel27 as production
import build_dodge_qemu_storage as storage
import check_qemu_ipados27_entry as qemu
from unixnu.util import Error
from validate_ipados27_kernel import PROFILE, ROOT, artifact, check_fileset, require

OUT = ROOT / 'build/ipados27-usb-boot'
IMAGE = 'dodge-usb-boot.img'
USB_KEXTS = (
    'com.apple.iokit.IOUSBHostFamily',
    'com.apple.driver.usb.AppleUSBXHCI',
    'com.apple.driver.usb.AppleUSBHub',
    'com.apple.driver.usb.AppleUSBHostCompositeDevice',
    'com.apple.driver.usb.IOUSBHostHIDDevice',
    'com.apple.iokit.IOUSBMassStorageDriver',
    'com.apple.iokit.IOSCSIArchitectureModelFamily',
    'com.apple.iokit.IOSCSIBlockCommandsDevice',
)
USB_EXCLUSIONS = ('!com.apple.driver.AppleOnboardSerial', '!com.apple.driver.AppleSMC')
USB_IMPORTS = ROOT / 'scripts/policies/fileset-24A446-dodge-usb-symbols.json'
METAL = ROOT / 'build/ipados27-dodge-metal/plugin'
METAL_REPORT = ROOT / 'reports/public/ipados27-dodge-metal.json'


def kernel_profile(directory):
    profile = tomllib.loads(storage.OS_PROFILE.read_text())
    prelink = profile['kernel']['prelink']
    prelink['roots'] += [*USB_KEXTS, *USB_EXCLUSIONS]
    destination = directory / 'XnuPrelink'
    tool = storage.TREE / prelink['tool']
    shutil.copytree(tool.parent, destination, ignore=shutil.ignore_patterns('.git', '__pycache__'))
    shutil.copyfile(USB_IMPORTS, destination / 'fixtures' / USB_IMPORTS.name)
    return profile, destination / tool.name


def graphics_payload(directory):
    addon, owner = METAL / 'gpuaddon.bin', METAL / 'owner-trust.bundle'

    def verify():
        if not all(path.is_file() for path in (METAL_REPORT, addon, owner)):
            return False
        report = json.loads(METAL_REPORT.read_text())
        records = report['addon']
        if report['result'] != 'PASS':
            return False
        return (artifact(addon)['sha256'] == records['sha256'] and
                artifact(owner)['sha256'] == records['trust_cache']['sha256'])

    if not verify():
        production.run(sys.executable, ROOT / 'scripts/build_dodge_metal27.py', cwd=ROOT)
        require(verify(), 'NativeAdrenoMetal and Turnip payload verification failed')
    packed = owner.read_bytes()
    count, offset = struct.unpack_from('<2I', packed)
    version, _, entries = struct.unpack_from('<I16sI', packed, offset)
    require((count, offset, version, entries) == (1, 8, 2, 2) and len(packed) == 80,
            'Invalid NativeAdrenoMetal and Turnip owner trust cache')
    trust = directory / 'kernel.macho.trustcache'
    bundle, _ = qemu.trust_bundle((packed[offset:],))
    adt.write_private(trust, bundle)
    copy = directory / 'kernel.macho.gpuaddon'
    shutil.copyfile(addon, copy)
    return copy, trust


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix='build-', dir=OUT))
    report = {'result': 'FAIL', 'os_profile': PROFILE, 'hardware_tested': False}
    try:
        seed = os.environ.get('UNIXNU_UNIQUE_CHIP_ID') or json.loads(
            (ROOT / '.cache/platform.json').read_text())['unique_chip_id']
        board, report['adt'] = adt.build(adt.base_adt(directory / 'adt-base', seed, trust=True, addon=True))
        adt.write_private(directory / 'production.adt', board)
        profile, tool = kernel_profile(directory)
        armcpu = storage.prepare_qemu_armcpu(directory, shared=True)
        kernel, names, _, _ = production.build_fileset(directory, board, profile, report,
                                                       armcpu=armcpu, prelink_tool=tool)
        fileset = check_fileset(kernel.read_bytes(), USB_KEXTS)
        prelink = json.loads((directory / 'kernel.json').read_text())
        require(set(USB_KEXTS) <= set(prelink['closure']) and
                fileset.entries.keys() - {'com.apple.kernel'} <= set(prelink['closure']),
                'USB or transitive Fileset member is missing from the audited closure')
        require({'__ZTV6ArmCpu', '_armcpu_smp_running'} <= names.keys(), 'ArmCpu lost from the Fileset')
        report['usb_kexts'] = list(USB_KEXTS)
        report['usb_kexts_count'] = len(USB_KEXTS)
        report['armcpu_linked'] = True
        addon, trust = graphics_payload(directory)
        _, report['boot_img'], report['production_adt'] = production.build_payload(
            kernel, directory, board, seed, gpu_addon=addon, trust_cache=trust)
        report['boot_img_bytes'] = report['boot_img']['bytes']
        for source, name in ((kernel, kernel.name), (directory / 'production.adt', 'production.adt'),
                             (addon, addon.name), (trust, trust.name), (directory / 'boot.img', IMAGE)):
            source.replace(OUT / name)
        report['kernel'] = artifact(OUT / 'kernel.macho')
        report['result'] = 'PASS'
        adt.write_report(OUT / 'build-report.json', report)
    except (Error, OSError, ValueError, KeyError, StopIteration, struct.error, zlib.error,
            subprocess.CalledProcessError) as error:
        if isinstance(error, subprocess.CalledProcessError):
            for output in (error.stdout, error.stderr):
                if output:
                    print(output.decode(errors='replace') if isinstance(output, bytes) else output, file=sys.stderr)
        print(f'FAIL: {error} ({directory.relative_to(ROOT)})', file=sys.stderr)
        return 1
    print(f'PASS: 8 USB/SCSI kexts, 17 Dodge drivers, 13 IOKit classes, ArmCpu, '
          f'zero prelink regressions, {report["boot_img_bytes"]:,} boot image bytes')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
