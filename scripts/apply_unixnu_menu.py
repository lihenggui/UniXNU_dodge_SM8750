#!/usr/bin/env python3
"""Check or apply the pinned UniXNU menu and DarwinBoot integration."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess

from prepare_sources import patch_state, patch_series_state

ROOT = Path(__file__).resolve().parents[1]


def prepare_darwinboot_entropy(boot_source, lock, apply):
    driver = boot_source / 'DarwinBootPkg/Driver'
    overlay = lock['dodge_boot_entropy_overlay']
    source = ROOT / overlay['header']
    header = driver / source.name
    data = source.read_bytes()
    if hashlib.sha256(data).hexdigest() != overlay['header_sha256']:
        raise SystemExit('Entropy header SHA256 mismatch')
    if header.is_symlink() or (header.exists() and header.read_bytes() != data):
        raise SystemExit(f'Unexpected DarwinBoot header: {header}')
    if apply and not header.exists():
        with header.open('xb') as stream:
            stream.write(data)
    allowed = {header.relative_to(boot_source).as_posix()}
    for name, digest in lock['darwinboot']['fixture_entropy_files'].items():
        path = driver / name
        if hashlib.sha256(path.read_bytes()).hexdigest() == digest:
            allowed.add(path.relative_to(boot_source).as_posix())
    changed = subprocess.check_output(
        ['git', '-C', str(boot_source), 'status', '--porcelain', '--untracked-files=all', '--', 'DarwinBootPkg'],
        text=True)
    if any(line[3:] not in allowed for line in changed.splitlines()):
        raise SystemExit(f'Unexpected local changes in {driver.parent}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, default=ROOT / 'uefi/Mu-Silicium')
    parser.add_argument('--unixnu', type=Path, default=ROOT / 'sources/UniXNU')
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    source, core = args.source.resolve(), args.unixnu.resolve()
    lock = json.loads((ROOT / 'upstream.lock.json').read_text())
    boot_source = core / 'drivers/DarwinBoot'
    for directory, expected in [(source, lock['revision']), (core, lock['unixnu']['revision']),
                                (boot_source, lock['darwinboot']['revision'])]:
        actual = subprocess.check_output(['git', '-C', str(directory), 'rev-parse', 'HEAD'], text=True).strip()
        if actual != expected:
            raise SystemExit(f'Unexpected source revision in {directory}: {actual}')
    for specification in lock['darwinboot']['patches']:
        print('DARWINBOOT_PATCH', patch_state(boot_source, specification, args.apply))
    prepare_darwinboot_entropy(boot_source, lock, args.apply)
    patch = ROOT / lock['menu_patch']['path']
    if hashlib.sha256(patch.read_bytes()).hexdigest() != lock['menu_patch']['sha256']:
        raise SystemExit('Menu patch SHA256 mismatch')
    package = core / 'package/UniXNUPkg'
    if not (package / 'Application/UniXNU/UniXNU.inf').is_file():
        raise SystemExit('The pinned UniXNU package is missing')
    allowed_pkg = {
        'package/UniXNUPkg/UniXNUPkg.dec',
        'package/UniXNUPkg/Driver/UniXNURamDiskDxe/UniXNURamDiskDxe.c',
        'package/UniXNUPkg/Driver/UniXNURamDiskDxe/UniXNURamDiskDxe.inf',
    }
    changed = subprocess.check_output(
        ['git', '-C', str(core), 'status', '--porcelain', '--', 'package/UniXNUPkg'], text=True)
    if any(line[3:] not in allowed_pkg for line in changed.splitlines()):
        raise SystemExit(f'Firmware package has unexpected local changes: {package}')
    if changed:
        handoff_patch = next(
            (spec for spec in lock['unixnu']['patches'] if 'embed-payload-and-ramdisk-handoff' in spec['path']),
            None,
        )
        if not handoff_patch or hashlib.sha256((ROOT / handoff_patch['path']).read_bytes()).hexdigest() != handoff_patch['sha256']:
            raise SystemExit('UniXNUPkg handoff patch hash mismatch')
        subprocess.run(['git', '-C', str(core), 'apply', '--reverse', '--check', str(ROOT / handoff_patch['path'])], check=True)
    packages = {'UniXNUPkg': package,
                'DarwinBootPkg': core / 'drivers/DarwinBoot/DarwinBootPkg'}
    for name, target in packages.items():
        if not target.is_dir():
            raise SystemExit(f'Missing pinned package: {target}')
        link = source / name
        if link.is_symlink():
            if link.resolve() != target:
                raise SystemExit(f'{name} links to a different checkout')
        elif link.exists():
            raise SystemExit(f'Refusing to overwrite an existing {name} directory')
    series = [lock['menu_patch'], lock['firmware_log_patch'], lock['darwinboot_abi_patch'], lock['pure_opensource_dxe_patch']]
    states = patch_series_state(source, series, args.apply)
    for specification, state in zip(series, states):
        print(specification['path'], state)
    if not args.apply:
        for name in packages:
            print(name, 'LINK_PRESENT' if (source / name).is_symlink() else 'LINK_REQUIRED')
        return
    for name, target in packages.items():
        if not (source / name).is_symlink():
            (source / name).symlink_to(target, target_is_directory=True)
    print('FIRMWARE_READY: pinned UniXNU packages and DarwinBoot selected')


if __name__ == '__main__':
    main()
