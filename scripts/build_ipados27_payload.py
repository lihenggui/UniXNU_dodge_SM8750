#!/usr/bin/env python3
"""Pack and verify the local Dodge iPadOS 27 FAT and Android v4 images."""

import argparse
import errno
import json
import os
from pathlib import Path
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib
import zlib

from validate_ipados27_kernel import PROFILE, REPORT as KERNEL_REPORT, ROOT, WORK, artifact, require
from unixnu import ramdisk
from unixnu.util import Error, sha256_file

UEFI = ROOT / 'uefi/Mu-Silicium'
FIRMWARE_REPORT = ROOT / 'reports/ipados27-uefi-build.json'
REPORT = ROOT / 'reports/public/ipados27-uefi-payload.json'
OUTPUT = ROOT / 'build/ipados27-payload'
SLOT_BYTES = 96 * 1024**2
FAT_DIR = '::/EFI/UniXNU/'


def run_unixnu(*args, env=None):
    subprocess.run([ROOT / 'unixnu', *args], env=env, check=True)


def boot_menu(board):
    normal = board['kernel_args']
    diagnostic = board['diagnostics']['kernel_args']

    def entry(id_, title, args):
        line = ' '.join(args)
        require(len(line.encode()) < board['command_line_length'] and
                len({arg.split('=', 1)[0] for arg in args}) == len(args),
                f'Invalid DarwinBoot arguments for {id_}')
        return {'id': id_, 'title': title, 'type': 'xnu', 'path': 'Payloads/kernel.macho', 'args': line}

    entries = [entry('xnu', board['title'], normal)]
    if internal := board.get('internal_ufs'):
        keys = {'dodge-usb-root', 'dodge-ufs-block', 'native-ufs-root'}
        internal_args = [arg for arg in normal if arg.split('=', 1)[0] not in keys]
        entries.append(entry('internal-ufs', internal['title'], internal_args + internal['kernel_args']))
    else:
        keys = {arg.split('=', 1)[0] for arg in diagnostic}
        diagnostic = diagnostic + [arg for arg in normal if arg.split('=', 1)[0] not in keys]
    entries.extend([entry('diagnostics', board['diagnostics']['title'], diagnostic),
                    {'id': 'reset', 'title': board['reset_title'], 'type': 'action', 'action': 'reset'}])
    return entries


def stage_boot_menu(fat, scratch):
    board = tomllib.loads((ROOT / 'board.toml').read_text())['payload']
    if 'internal_ufs' not in board:
        return
    menu = scratch / 'unixnu.toml'
    config = ['version = 1', '[boot]', f'timeout = {board["timeout"]}', 'default = "xnu"',
              '[kits]', 'autoload = false']
    for entry in boot_menu(board):
        config.append('[[entry]]')
        config.extend(f'{key} = {json.dumps(value)}' for key, value in entry.items())
    menu.write_text('\n'.join(config) + '\n')
    os.utime(menu, (315532800, 315532800))
    subprocess.run(['mcopy', '-o', '-m', '-i', fat, menu, FAT_DIR + menu.name],
                   env={**os.environ, 'TZ': 'UTC'}, check=True)


def verify_fat(fat, kernel, payload_manifest, scratch, seed, *, components=None):
    from prepare_device_tree import parse_adt

    stage = scratch / 'readback'
    stage.mkdir()
    components = components or {}
    for relative in ('unixnu.toml', 'Payloads/kernel.macho', 'Payloads/kernel.macho.adt',
                     *(f'Payloads/{name}' for name in components)):
        subprocess.run(['mcopy', '-i', fat, FAT_DIR + relative, stage / Path(relative).name],
                       capture_output=True, text=True, check=True)
    require(sha256_file(stage / 'kernel.macho') == sha256_file(kernel) ==
            payload_manifest['payload_kernel_sha256'], 'FAT kernel differs from its input')
    adt = stage / 'kernel.macho.adt'
    require(sha256_file(adt) == payload_manifest['adt_sha256'], 'FAT ADT differs from its input')
    nodes = parse_adt(adt.read_bytes())
    memory_map = nodes['/chosen/memory-map']
    for name, record in components.items():
        marker = {'kernel.macho.gpuaddon': 'GpuAddon', 'kernel.macho.trustcache': 'TrustCache'}[name]
        require(artifact(stage / name) == record and memory_map.get(marker) == bytes(16),
                f'FAT {name} or its DarwinBoot ADT marker differs from its input')
    root, chosen = nodes['/'], nodes['/chosen']
    require(root['model'] == b'iPad17,3\0' and root['target-type'] == b'J820\0' and
            root['compatible'].split(b'\0')[:3] == [b'J820AP', b'oneplus,dodge', b'qcom,sm8750'],
            'ADT has the wrong iPad17,3 or Dodge identity')
    require(chosen['chip-id'] == struct.pack('<I', 0x8142) and
            chosen['darwinboot-memory-size'] == struct.pack('<Q', int(tomllib.loads((ROOT / 'board.toml').read_text())['payload']['adt']['owned_memory_size'], 0)) and
            chosen['unique-chip-id'] == struct.pack('<Q', int(seed, 16)) and
            len(chosen['random-seed']) == 256,
            'ADT has an invalid chip, memory or seed property')
    require(nodes['/buttons']['home-button-type'] == struct.pack('<I', 2), 'ADT button mapping changed')
    config = tomllib.loads((stage / 'unixnu.toml').read_text())
    board = tomllib.loads((ROOT / 'board.toml').read_text())['payload']
    entries = config['entry']
    require(config['boot']['default'] == 'xnu' and config['boot']['timeout'] == board['timeout'] and
            not config['kits']['autoload'] and not config.get('driver'), 'FAT menu boot defaults changed')
    require(entries == boot_menu(board),
            'FAT menu entries or DarwinBoot arguments differ from the board contract')
    return {'adt': artifact(adt), 'product': 'iPad17,3', 'default': config['boot']['default'],
            'menu': entries, 'reset_action': 'UEFI cold reset to the stock boot chain'}


def verify_android(boot, fd, dtb, fat, scratch):
    from unixnu import bootimg

    require(boot.stat().st_size <= SLOT_BYTES, 'Android image exceeds the 96 MiB boot slot')
    board = tomllib.loads((ROOT / 'board.toml').read_text())
    embed_payload = bool(board.get('bootimg', {}).get('embed_payload', False))
    image = boot.read_bytes()
    kernel_bytes, ramdisk_bytes, ramdisk_at, signature_at, signature_bytes = bootimg.read_modern_header(image, 4)
    require(not any(image[signature_at:]), 'Expected empty signature placeholder')
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    body = decoder.decompress(image[4096:4096 + kernel_bytes])
    fd_bytes = fd.read_bytes()
    require(decoder.eof and decoder.unused_data == dtb.read_bytes(),
            'Android image gzip stream or appended DTB differs from its validated input')
    packed, decoded = scratch / 'packed.fat', scratch / 'decoded.fat'
    if embed_payload:
        require(ramdisk_bytes == 0, 'Expected empty Android ramdisk field when embed_payload=true')
        fd_at = body.find(fd_bytes)
        require(fd_at > 64 and body[56:60] == b'ARM\x64' and
                struct.unpack_from('<QQ', body, 8) == (0xA7100000, len(body)),
                'Embedded-payload BootShim header or FD layout differs from its validated input')
        embedded = body[fd_at + len(fd_bytes):]
        require(len(embedded) > 0, 'Embedded payload is empty')
        packed.write_bytes(embedded)
        embedded_bytes = len(embedded)
    else:
        require(ramdisk_bytes > 0, 'Expected a FAT ramdisk')
        shim = (UEFI / 'BootShim/BootShim.bin').read_bytes()
        require(body == shim + fd_bytes, 'Android image shim or firmware differs from its validated input')
        packed.write_bytes(image[ramdisk_at:ramdisk_at + ramdisk_bytes])
        embedded_bytes = 0
    require(ramdisk.packed(packed), 'Android payload is missing the UEFI chunk header')
    ramdisk.decode(packed, decoded, UEFI / 'Mu_Basecore')
    require(artifact(decoded) == artifact(fat), 'Android payload does not decode to the source FAT')
    return {'header_version': 4, 'signature_placeholder_bytes': signature_bytes,
            'ramdisk_encoding': 'uefi-chunks', 'ramdisk_bytes': ramdisk_bytes,
            'embed_payload': embed_payload, 'embedded_payload_bytes': embedded_bytes,
            'slot_capacity_bytes': SLOT_BYTES, 'slot_headroom_bytes': SLOT_BYTES - len(image), **artifact(boot)}


def assemble(kernel, fd, scratch, seed):
    env = dict(os.environ, UNIXNU_UNIQUE_CHIP_ID=seed)
    env['PATH'] = os.pathsep.join([str(UEFI / 'Mu_Basecore/BaseTools/Source/C/bin'), env.get('PATH', '')])
    out = scratch / 'unixnu'
    run_unixnu('payload', '-j', '4', '--out', str(out), '--kernel', str(kernel), env=env)
    payload_dir = out / WORK.relative_to(ROOT / 'build/unixnu') / 'payload'
    fat = payload_dir / 'payload.img'
    payload_manifest = json.loads((payload_dir / 'payload.json').read_text())
    require(artifact(fat) == {'bytes': payload_manifest['payload_bytes'],
                             'sha256': payload_manifest['payload_sha256']},
            'FAT image differs from its report')
    stage_boot_menu(fat, scratch)
    menu = verify_fat(fat, kernel, payload_manifest, scratch, seed)
    boot = scratch / 'boot.img'
    dtb = UEFI / 'Resources/DTBs/dodge.dtb'
    run_unixnu('bootimg', '-j', '4', '--out', str(out), '--fd', str(fd), '--dtb', str(dtb),
               '--ramdisk', str(fat), '--output', str(boot), env=env)
    android = verify_android(boot, fd, dtb, fat, scratch)
    return {'fat': artifact(fat), 'boot_image': android, **menu}, fat, boot


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--transport-test', action='store_true',
                        help='Round-trip an isolated non-executable fixture and record host transport evidence')
    args = parser.parse_args()
    report = {'result': 'INCOMPLETE', 'os_profile': PROFILE, 'evidence': 'host',
              'hardware_tested': False, 'phone_operations': 'none'}
    try:
        lock = json.loads((ROOT / 'upstream.lock.json').read_text())
        firmware = json.loads(FIRMWARE_REPORT.read_text())
        require(firmware['returncode'] == 0 and firmware['parallel_jobs_confirmed'] and
                firmware['darwinboot_revision'] == lock['darwinboot']['revision'] and
                firmware['firmware_log']['buffer_bytes'] == 2 * 1024**2 and
                firmware['memory_patch_sha256'] == lock['memory_patch']['sha256'],
                'Need a successful iPadOS 27 firmware verification report')
        fd_record, = [entry for entry in firmware['artifacts'] if entry['path'].endswith('.fd')]
        fd = ROOT / fd_record['path']
        require(artifact(fd) == {key: fd_record[key] for key in ('bytes', 'sha256')},
                'Firmware changed after validation')
        report['firmware'] = {key: firmware[key] for key in (
            'target', 'darwinboot_revision', 'unixnu_revision', 'artifacts', 'embedded_modules',
            'efi_images_verified', 'darwinboot_abi', 'firmware_log', 'memory_patch_sha256', 'container_readback')}
        capacities = json.loads((ROOT / 'hardware/dodge-boot-storage.json').read_text())['boot_partitions']
        board = tomllib.loads((ROOT / 'board.toml').read_text())
        require(capacities == {'boot_a': SLOT_BYTES, 'boot_b': SLOT_BYTES} and
                board['bootimg']['max_image_bytes'] == SLOT_BYTES, 'Boot slot limit differs from the capture')
        if not args.transport_test:
            validation = subprocess.run([sys.executable, ROOT / 'scripts/validate_ipados27_kernel.py'])
            kernel_report = json.loads(KERNEL_REPORT.read_text())
            if validation.returncode != 0 or kernel_report['result'] != 'PASS':
                detail = kernel_report.get('error') or 'requires a validated 24A446 Fileset'
                raise ValueError(f'Production kernel validation {kernel_report["result"]}: {detail}')
        with tempfile.TemporaryDirectory(prefix='ipados27-payload-', dir=ROOT / 'build') as temporary:
            scratch = Path(temporary)
            if args.transport_test:
                kernel = scratch / 'transport.fixture'
                with kernel.open('wb') as stream:
                    stream.write(b'NON-EXECUTABLE HOST TRANSPORT FIXTURE\n')
                    stream.write(random.Random(24).randbytes(16 * 1024**2))
                    stream.truncate(80 * 1024**2)
                result, _, _ = assemble(kernel, fd, scratch, '1')
                # This build uses the dummy seed. The production report never includes seed contents.
                report['transport_fixture'] = {'result': 'PASS', 'fixture_bytes': kernel.stat().st_size,
                                               'readback': result}
                report['reason'] = 'Production payload requires a validated source-built 24A446 Fileset.'
            else:
                seed = os.environ.get('UNIXNU_UNIQUE_CHIP_ID')
                if not seed:
                    seed = json.loads((ROOT / '.cache/platform.json').read_text())['unique_chip_id']
                kernel = WORK / 'kernel/kernel.macho'
                validated = kernel_report['artifacts']['prelinked']
                result, fat, boot = assemble(kernel, fd, scratch, seed)
                require(artifact(kernel) == validated and artifact(fd)['sha256'] == fd_record['sha256'],
                        'The kernel or firmware changed during payload assembly')
                destination = OUTPUT / result['boot_image']['sha256']
                destination.parent.mkdir(parents=True, exist_ok=True)
                pending = scratch / 'verified'
                pending.mkdir()
                shutil.move(fat, pending / 'payload.img')
                boot.replace(pending / 'boot.img')
                try:
                    pending.rename(destination)
                except OSError as error:
                    if error.errno not in (errno.EEXIST, errno.ENOTEMPTY) or not destination.is_dir():
                        raise
                require(artifact(destination / 'payload.img') == result['fat'] and
                        sha256_file(destination / 'boot.img') == destination.name,
                        'Published payload differs from the verified build')
                report.update(result='PASS', output=str(destination.relative_to(ROOT)),
                              payload={'kernel': validated, **result})
    except (Error, OSError, ValueError, KeyError, struct.error, zlib.error, subprocess.CalledProcessError) as error:
        report['reason'] = str(error).replace(str(ROOT) + '/', '')
    REPORT.write_text(json.dumps(report, indent=2) + '\n')
    print(f'{report["result"]}: {REPORT.relative_to(ROOT)}')
    if args.transport_test:
        raise SystemExit(report.get('transport_fixture', {}).get('result') != 'PASS')
    raise SystemExit(report['result'] != 'PASS')


if __name__ == '__main__':
    main()
