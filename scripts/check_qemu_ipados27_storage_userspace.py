#!/usr/bin/env python3
"""Build and verify 24A446 QEMU storage, userspace, and Data crash recovery."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import runpy
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import tomllib
import uuid
import zlib

import prepare_data_image
from check_qemu_ipados27_entry import (AAVMF, BOOT_ARGS, CPU, EFI, HANDOFF, IDENTITY, IPSW,
                                       MACHINE, PAC_MASK, PUBLIC, QEMU, RAM_MIB, ROMS, Observer,
                                       connect, encode_tree, parse_adt, prepare_policy, serial_text,
                                       trust_bundle, virtual_tree)
from native_driver_build import pinned_sources
from build_dodge_qemu_storage import build_kernel, compile_storage_object
from qemu_store_image import file_sha, header_and_bitmap, open_regular, persona_identifiers, reconstruct
from validate_ipados27_kernel import CORE, PROFILE, ROOT, Image, artifact, check_fileset, require
from unixnu.devicetree import read_fdt, registers
from unixnu.util import Error

OUT = ROOT / 'build/ipados27-qemu-storage-userspace'
REPORT = PUBLIC / 'ipados27-qemu-storage-userspace.json'
OS_PROFILE = CORE / f'profiles/os/{PROFILE}/profile.toml'
VROOT = CORE / 'kits/VerifiedRoot'
DISKS = {'OS': 'OS', 'SystemOS': 'Cryptex1,SystemOS'}
SIZE = 512 << 20
FIXED_NS = 1735689600000000000
DATA_ID = uuid.uuid5(uuid.NAMESPACE_URL, 'UniXNU.Dodge.QEMU.24A446/Data')
STORE_BYTES = (1 + (SIZE // 4096 + 32767) // 32768 + SIZE // 4096) * 4096
APFS_TOOLS = ROOT / 'build/ipados27-qemu-apfs-tools'
PROCESSES = {'dyld': '/usr/lib/dyld', 'launchd': '/sbin/launchd',
             'keybagd': '/usr/libexec/keybagd', 'usermanagerd': '/usr/libexec/usermanagerd'}
GUEST_SNAPSHOT = {
    'root': ('owner_root_', 'accepted', 'decision', 'readonly'),
    'SystemOS': ('owner_cache_', 'status', 'stage', 'readonly', 'authorized', 'root_recheck', 'native_union'),
    'Data': ('owner_data_', 'status', 'stage', 'readonly'),
    'overlay': ('data_persist_', 'state', 'header'),
    'VirtIO': ('virtio_', 'verified_devices', 'integrity_failures'),
    'root_binding': ('verified_block_', 'root_uuid_match', 'wrong_uuid_refused'),
}


def owner_key():
    directory = ROOT / '.cache/ipados27-qemu-owner'
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    require(directory.is_dir() and not directory.is_symlink() and directory.stat().st_mode & 0o077 == 0,
            'The local owner key directory must have owner-only access')
    key = directory / 'owner.pem'
    if not key.exists():
        with tempfile.TemporaryDirectory(dir=directory) as scratch:
            candidate = Path(scratch) / 'owner.pem'
            candidate.touch(mode=0o600)
            subprocess.run(['openssl', 'genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:3072',
                            '-out', candidate], check=True, capture_output=True)
            try:
                os.link(candidate, key)
            except FileExistsError:
                pass
    with open_regular(key) as stream:
        require(os.fstat(stream.fileno()).st_mode & 0o077 == 0, 'Owner key has group or public permissions')
    return key


def prepare_policies(directory, report):
    build = tomllib.loads(OS_PROFILE.read_text())
    require((build['ipsw']['product'], build['ipsw']['build']) == IDENTITY[:2],
            'Storage profile needs the pinned iPad IPSW')
    make_manifest = runpy.run_path(str(VROOT / 'tools/manifest.py'))['make']
    key = owner_key()
    public = directory / 'owner-public.pem'
    subprocess.run(['openssl', 'pkey', '-in', key, '-pubout', '-out', public], check=True, capture_output=True)
    library = directory / 'verified-root.so'
    subprocess.run(['cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-shared', '-fPIC',
                    '-I', VROOT / 'include', VROOT / 'src/verified_root.c', VROOT / 'tests/openssl_provider.c',
                    '-o', library, '-lcrypto'], check=True, capture_output=True)
    verification = json.loads((IPSW / 'verification.json').read_text())
    require(Path(verification['profile']).parent.name == PROFILE, 'Wrong local IPSW verification record')
    for name, component in DISKS.items():
        root = build['root']
        expected = root[f'{name.lower()}_image_sha256']
        volume = root[f'{name.lower()}_volume_uuid']
        image = IPSW / Path(verification['members'][component]['file']).name.removesuffix('.aea')
        output = directory / name
        with open_regular(image) as stream:
            require(stream.read(36)[32:36] == b'NXSB', f'{name} is missing the raw APFS container header')
            stream.seek(0)
            record = make_manifest(stream, os.fstat(stream.fileno()).st_size, key, public, volume, 1, output)
        require(record['image_sha256'] == expected, f'{name} does not match the profile pin')
        checked = output / 'verification.json'
        command = [sys.executable, VROOT / 'tools/verify_image.py', '--library', library,
                   '--manifest', output / 'manifest.bin', '--trusted-key', output / 'trusted-key.bin',
                   '--image', image, '--volume-uuid', volume, '--minimum-generation', '1', '--output', checked]
        subprocess.run(command, check=True, capture_output=True)
        facts = json.loads(checked.read_text())
        require(facts['blocks_verified'] == record['block_count'] and facts['image_sha256'] == expected and
                facts['real_c_signature_and_block_verification'], f'{name} verification is incomplete')
        report[name] = {key: facts[key] for key in ('image_bytes', 'image_sha256', 'volume_uuid', 'blocks_verified',
                                                   'generation', 'real_c_signature_and_block_verification')}
        wrong = str(uuid.uuid5(uuid.UUID(volume), 'wrong-volume'))
        command[command.index('--volume-uuid') + 1] = wrong
        negative = subprocess.run(command, text=True, capture_output=True)
        require(negative.returncode == 1 and 'authorized volume identity failed' in negative.stderr,
                f'{name} accepted the wrong volume UUID')
        report[name]['host_wrong_uuid_refused'] = True
        command[command.index('--volume-uuid') + 1] = volume
        check_tampered_block(image, facts['image_bytes'], output, command)
        report[name]['host_tampered_block_refused'] = True
        print(f'{name} owner RSA signature and {facts["blocks_verified"]} blocks verified on the host', flush=True)


def check_tampered_block(image, image_bytes, directory, command):
    # The verifier stops on the first bad block. Keep an exact-capacity
    # sparse fixture so the original image can stay open read-only.
    index = 1
    block_bytes = 4096
    with open_regular(image) as stream:
        prefix = bytearray(stream.read((index + 1) * block_bytes))
    require(len(prefix) == (index + 1) * block_bytes, 'Missing blocks for the tamper control')
    prefix[index * block_bytes] ^= 1
    with tempfile.TemporaryDirectory(prefix='tampered-', dir=directory) as scratch:
        altered = Path(scratch) / 'root.apfs'
        with altered.open('xb') as stream:
            stream.write(prefix)
            stream.truncate(image_bytes)
        negative = command.copy()
        negative[negative.index('--image') + 1] = altered
        negative[negative.index('--output') + 1] = Path(scratch) / 'verification.json'
        checked = subprocess.run(negative, text=True, capture_output=True)
        require(checked.returncode == 1 and checked.stderr.strip() ==
                f'Actual image block authentication failed at index {index}',
                f'{directory.name} accepted a modified signed block')


def seed_entries(blobs):
    entries = []
    timestamps = {f'{name}_time_ns': FIXED_NS for name in ('create', 'mod', 'access', 'change')}

    def add(path, mode, owner=0, group=0, content=None):
        inode = len(entries) + 2
        entry = dict(path=path, mode=mode, uid=owner, gid=group, inode=inode, bsd_flags=0,
                     protection_class=0, xattrs_hex={}, **timestamps)
        if content is None:
            entry.update(type='directory')
        else:
            blob = f'inode-{inode}'
            (blobs / blob).write_bytes(content)
            entry.update(type='file', blob=blob, bytes=len(content), decompressed=False,
                         sha256=hashlib.sha256(content).hexdigest())
        entries.append(entry)

    for path in ('', 'db', 'log', 'preferences', 'run', 'containers', 'containers/Shared', 'containers/Bundle',
                 'containers/Data'):
        add(path, 0o40755)
    add('tmp', 0o41777)
    for home, owner in (('mobile', 501), ('root', 0)):
        for suffix in ('', '/Library', '/Library/Preferences'):
            add(home + suffix, 0o40755, owner, 501 if owner else 0)
    add('keybags', 0o40700)
    add('keybags/systembag.kb', 0o100600, content=plistlib.dumps({'KeyBagKeys': b''}))
    return entries


def prepare_seed(directory):
    blobs = directory / 'seed-blobs'
    blobs.mkdir()
    entries = seed_entries(blobs)
    profile = {
        'schema_version': 1, 'product': IDENTITY[0], 'build': IDENTITY[1],
        'container_uuid': str(uuid.uuid5(DATA_ID, 'container')).upper(), 'volume_uuid': str(DATA_ID).upper(),
        'size_bytes': SIZE, 'fixed_time_ns': FIXED_NS,
    }
    specification = directory / 'data-seed.json'
    specification.write_text(json.dumps({**profile, 'entries': entries}, indent=2) + '\n')
    image = directory / 'data-seed.apfs'
    tool_dir = APFS_TOOLS
    tool_dir.mkdir(exist_ok=True)
    pins = json.loads((ROOT / 'upstream.lock.json').read_text())
    sources = pinned_sources(prepare_data_image.REFERENCES[:3])
    tools, _ = prepare_data_image.build_tools(pins, sources, output=tool_dir)
    with (directory / 'seed-build.log').open('w') as log:
        subprocess.run([tools['writer'], specification, blobs, image], check=True, stdout=log, stderr=log)
    check = subprocess.run([tools['checker'], '-cuw', image], capture_output=True, text=True, check=True)
    require(not check.stdout and not check.stderr, 'APFS checker reported a seed error')
    volume, counts = prepare_data_image.readback(tools, image, directory / 'seed-readback', entries, profile)
    require(counts['entries'] == len(entries), 'APFS seed readback lost entries')
    packer, _ = prepare_data_image.load_packer()
    packed = directory / 'scratch-data.img'
    packer.pack(image, packed)
    require(packer.regions(packed.read_bytes())[0] == SIZE, 'Packed seed changed logical capacity')
    result = {'artifact': artifact(image), 'volume_uuid': profile['volume_uuid'],
              'filesystem': 'APFS', 'entries': len(entries), 'independent_apfs_readback': True,
              'apfsck_clean': True, 'fixture': 'unprotected development Data seed'}
    print(f'APFS seed verified on the host with {len(entries)} entries', flush=True)
    return result


def check_foreign_overlay(directory, seed):
    size = seed['artifact']['bytes']
    digest = seed['artifact']['sha256']
    page = 4096
    pages = size // page
    bitmap_pages = (pages + 8 * page - 1) // (8 * page)
    foreign_digest = bytearray.fromhex(digest)
    foreign_digest[0] ^= 1
    header = bytearray(page)
    struct.pack_into('<8sIIQ32sI', header, 0, b'SHNGDATA', 1, 64, pages, foreign_digest, 1)
    struct.pack_into('<I', header, 60, zlib.crc32(header[:60]))
    overlay = directory / 'foreign-overlay.img'
    with overlay.open('xb') as stream:
        stream.write(header)
        stream.truncate((1 + bitmap_pages + pages) * page)
    before = file_sha(overlay)
    with open_regular(overlay) as stream:
        header_and_bitmap(stream, size, foreign_digest.hex())
        try:
            header_and_bitmap(stream, size, digest)
        except ValueError as error:
            require(str(error) == 'Invalid or foreign RamBlock overlay header', str(error))
        else:
            raise ValueError('APFS snapshot reader accepted a foreign Data overlay')
    require(file_sha(overlay) == before, 'Foreign Data overlay changed during host readback')
    return {'result': 'REJECTED', 'unchanged_sha256': before}


def original_images():
    verification = json.loads((IPSW / 'verification.json').read_text())
    return {name: IPSW / Path(verification['members'][member]['file']).name.removesuffix('.aea')
            for name, member in DISKS.items()}


def original_executables(directory, images):
    pin = json.loads((ROOT / 'reports/ios16-display-cache.json').read_text())
    extractor = ROOT / pin['extractor']
    require(file_sha(extractor) == pin['extractor_sha256'], 'Local APFS extractor changed')
    directory.mkdir()
    found = {}
    for name, path in PROCESSES.items():
        local = directory / name
        for image in images.values():
            process = subprocess.run([extractor, image, '0', path, local], capture_output=True)
            if process.returncode == 0:
                break
        require(process.returncode == 0, f'Cannot extract original {path}')
        raw = local.read_bytes()
        magic, cpu, subtype = struct.unpack_from('<3I', raw)
        require((magic, cpu, subtype & 0xffffff) == (0xfeedfacf, 0x100000c, 2), f'{path} is not arm64e')
        image = Image(raw)
        command = image.command(0x1b)
        require(command, f'{path} has no Mach-O UUID')
        found[name] = {'path': path, 'uuid': raw[command[0] + 8:command[0] + 24].hex(),
                       'cpu_subtype': subtype & 0xffffff, **artifact(local)}
        if name == 'dyld':
            at, _ = image.command(5)
            require(struct.unpack_from('<2I', raw, at + 8) == (6, 68), 'Unexpected dyld thread command')
            entry, = struct.unpack_from('<Q', raw, at + 272)
            found[name]['entry'] = entry
            found[name]['entry_sha256'] = hashlib.sha256(image.read(entry, 64)).hexdigest()
        else:
            main, _ = image.command(0x80000028)
            entry, = struct.unpack_from('<Q', raw, main + 8)
            require(0 < entry <= len(raw) - 64, f'{path} entry is outside the original image')
            found[name]['entry_offset'] = entry
            found[name]['entry_sha256'] = hashlib.sha256(raw[entry:entry + 64]).hexdigest()
    return found


def production_inputs(directory):
    production = json.loads((PUBLIC / 'ipados27-uefi-payload.json').read_text())
    require(production['result'] == 'PASS', 'The baseline firmware payload needs validation')
    board = directory / 'production.adt'
    subprocess.run(['mcopy', '-i', ROOT / production['output'] / 'payload.img',
                    '::/EFI/UniXNU/Payloads/kernel.macho.adt', board], check=True, capture_output=True)
    require(artifact(board) == production['payload']['adt'], 'Production ADT differs from its report')
    trust, _ = trust_bundle()
    return board.read_bytes(), trust


def guest_tree(board, fdt, root_uuid, chip_id):
    nodes = virtual_tree(board)
    for path in ('/', '/arm-io'):
        nodes[path]['#address-cells'] = struct.pack('<I', 2)
        nodes[path]['#size-cells'] = struct.pack('<I', 2)
    windows = []
    for entry in read_fdt(fdt).walk():
        if 'virtio,mmio' not in entry.strings('compatible'):
            continue
        (address, size), = registers(entry)
        require(0x08000000 <= address < address + size <= 0x0c000000 and size >= 0x108 and
                'dma-coherent' in entry.properties, 'Invalid QEMU VirtIO MMIO window')
        windows.append((address, size))
    require(len(windows) >= 3 and len(set(windows)) == len(windows), 'Invalid VirtIO transport list')
    # QEMU assigns the attached devices from the highest virtio-mmio bus down.
    for index, (address, size) in enumerate(sorted(windows)[-3:]):
        name = f'virtio-mmio-{index}'
        properties = {'name': name.encode() + b'\0', 'compatible': b'virtio,mmio\0',
                      'reg': struct.pack('<QQ', address - 0x08000000, size), 'dma-coherent': b''}
        if index == 0:
            properties['dodge,qemu-store'] = struct.pack('<I', 1)
            properties['dodge,qemu-store-bytes'] = struct.pack('<Q', STORE_BYTES)
        else:
            properties['dodge,qemu-verified-root'] = struct.pack('<I', 1)
        nodes[f'/arm-io/{name}'] = properties
    chosen = nodes['/chosen']
    chosen['unique-chip-id'] = chip_id
    # XNU's DTrace policy consumes this loader property to forbid text patching.
    # Arm VM lockdown enforces the executable text's read-only mapping in TCG.
    chosen['kernel-ctrr-to-be-enabled'] = struct.pack('<I', 1)
    chosen['root-matching'] = ('<dict><key>IOProviderClass</key><string>IOMedia</string>'
                               '<key>IOPropertyMatch</key><dict><key>UUID</key><string>' + root_uuid +
                               '</string></dict></dict>\0').encode()
    nodes['/chosen/memory-map'].update(PackedRAMDisk=bytes(16), RootPolicies=bytes(16))
    return encode_tree(nodes)


def esp_for_storage(directory, board, kernel, policies, packed, trust, *, fresh):
    esp = directory / 'esp'
    payloads = esp / 'EFI/UniXNU/Payloads'
    drivers = esp / 'EFI/UniXNU/Drivers'
    boot = esp / 'EFI/BOOT'
    for path in (payloads, drivers, boot):
        path.mkdir(parents=True)
    shutil.copyfile(EFI / 'UniXNU.efi', boot / 'BOOTAA64.EFI')
    shutil.copyfile(EFI / 'DarwinBoot.efi', drivers / 'DarwinBoot.efi')
    components = {'kernel.macho': kernel.read_bytes(), 'kernel.macho.trustcache': trust,
                  'scratch-data.img': packed.read_bytes(), 'kernel.macho.vroot': policies.read_bytes()}
    for name, blob in components.items():
        (payloads / name).write_bytes(blob)
    tree, manifest = prepare_policy(board, components, identity=IDENTITY)
    (directory / 'owner-manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    (payloads / 'kernel.macho.adt').write_bytes(tree)
    reset = ' data-reset=1' if fresh else ''
    (esp / 'EFI/UniXNU/unixnu.toml').write_text(
        'version = 1\n[boot]\ntimeout = 0\ndefault = "xnu"\n[kits]\nautoload = false\n'
        '[[driver]]\npath = "Drivers/DarwinBoot.efi"\n[[entry]]\nid = "xnu"\ntype = "xnu"\n'
        'path = "Payloads/kernel.macho"\ninitrd = "Payloads/scratch-data.img"\n'
        f'args = "{BOOT_ARGS} dodge-qemu-root=1 dodge-qemu-store=1 data-fua=1 launchdsuffix=release{reset}"\n')
    return esp


def boot_layout(directory):
    source = directory / 'DodgeQemuProcLayout.c'
    fields = {
        'proc_bytes': 'sizeof(struct proc)',
        'pid': '__builtin_offsetof(struct proc, p_pid)',
        'comm': '__builtin_offsetof(struct proc, p_comm)',
        'comm_bytes': 'sizeof(((struct proc *)0)->p_comm)',
        'uuid': '__builtin_offsetof(struct proc, p_uuid)',
        'state_bytes': 'sizeof(struct arm_saved_state)',
        'user_pc': '__builtin_offsetof(struct arm_saved_state, ss_64.pc)',
        'user_cpsr': '__builtin_offsetof(struct arm_saved_state, ss_64.cpsr)',
        'user_x16': '__builtin_offsetof(struct arm_saved_state, ss_64.x[16])',
        'main_header': '__builtin_offsetof(load_result_t, mach_header)',
        'entry_point': '__builtin_offsetof(load_result_t, entry_point)',
    }
    source.write_text('#include <sys/proc_internal.h>\n#include <kern/thread.h>\n#include <kern/mach_loader.h>\n'
                      'const unsigned dodge_qemu_layout[] = {\n' + ',\n'.join(fields.values()) + '\n};\n')
    obj = compile_storage_object(source, 'bsd/DEVELOPMENT/kern_exec.o.json', [], directory, kernel_source=True)
    raw = obj.read_bytes()
    # The object layout is a single unsigned array. Use the symbol's section
    # and file offset because an MH_OBJECT has no header-backed segment.
    offset = 32
    while struct.unpack_from('<I', raw, offset)[0] != 0x19:
        offset += struct.unpack_from('<I', raw, offset + 4)[0]
    count, = struct.unpack_from('<I', raw, offset + 64)
    sections = [offset + 72 + 80 * index for index in range(count)]
    section, = [at for at in sections if raw[at:at + 16].rstrip(b'\0') == b'__const']
    return dict(zip(fields, struct.unpack_from('<' + 'I' * len(fields), raw,
                                              struct.unpack_from('<I', raw, section + 48)[0])))


def guest_state(remote, symbols):
    state = {}
    for group, (prefix, *fields) in GUEST_SNAPSHOT.items():
        state[group] = {field: int.from_bytes(remote.memory(symbols['_native_' + prefix + field], 4),
                                             'little', signed=True) for field in fields}
    for field in ('loaded', 'writes', 'syncs', 'present', 'errors'):
        state['overlay'][field] = int.from_bytes(remote.memory(symbols['_native_data_persist_' + field], 8), 'little')
    state['boot_manifest_status'] = int.from_bytes(
        remote.memory(symbols['_native_owner_boot_manifest_status'], 4), 'little', signed=True)
    state['platform'] = {field: int.from_bytes(remote.memory(symbols['_armdt_platform_' + field], 4), 'little')
                         for field in ('configured', 'device_count')}
    return state


def observe_storage(remote, symbols, layout, originals, result, expected_overlay):
    remote.packet('qSupported')
    require(remote.packet('?').startswith('T'), 'QEMU did not enter the initial GDB stop')
    remote.discover_registers()
    points = {symbols[name]: name for name in ('_bsd_init', '_dodge_qemu_source_storage_start',
              '_native_owner_root_checkpoint', '_native_owner_cache_checkpoint', '_load_init_program',
              '_native_verified_block_volume_device', '_mount', '_native_owner_publish_boot_manifest',
              '_load_init_program_at_path', '_unix_syscall', '_panic')}
    for address in points:
        require(remote.packet(f'Z1,{address:x},4') == 'OK', 'QEMU refused a checkpoint')
    processes = result['EL0_processes'] = {}
    while True:
        require(remote.packet('c').startswith('T05'), 'QEMU stopped outside an execution checkpoint')
        values = struct.unpack_from('<33QI', bytes.fromhex(remote.packet('g')))
        pc, pstate = values[32:]
        name = points[pc]
        if name == '_panic':
            message = remote.memory(values[0], min(512, 4096 - (values[0] & 4095)))
            result['panic'] = message.split(b'\0')[0].decode(errors='replace').split('\n')[0]
            result['panic_lr'] = hex(values[30])
            arguments = struct.unpack('<4Q', remote.memory(values[31], 32))
            result['panic_arguments'] = [hex(value) for value in arguments]
            if result['panic'].startswith('%s at pc 0x%016llx, lr'):
                fault_pc = arguments[1]
                address, symbol = max((value, name) for name, value in symbols.items() if value <= fault_pc)
                result['fault'] = {'pc': hex(fault_pc), 'nearest_symbol': symbol, 'offset': fault_pc - address}
            if result['panic'].startswith('Dodge QEMU storage: %s failed to start'):
                result['device'] = remote.memory(arguments[0], 32).split(b'\0')[0].decode(errors='replace')
            result['storage'] = guest_state(remote, symbols)
            raise ValueError(result['panic'])
        if name == '_load_init_program_at_path':
            # Wait for exec to return before observing exception returns. A
            # breakpoint on every IRQ return can starve I/O during exec.
            return_pc = values[30]
            points[return_pc] = 'init exec return'
            require(remote.packet(f'Z1,{return_pc:x},4') == 'OK', 'QEMU refused the init exec return checkpoint')
            address = symbols['_load_machfile']
            points[address] = 'load init Mach-O'
            require(remote.packet(f'Z1,{address:x},4') == 'OK', 'Cannot observe the init Mach-O loader')
        if name == 'load init Mach-O':
            result_address = values[4]
            address = values[30]
            points[address] = 'loaded init Mach-O'
            require(remote.packet(f'Z1,{address:x},4') == 'OK', 'Cannot observe the init Mach-O mapping')
        if name == 'loaded init Mach-O' and values[0] == 0:
            header, = struct.unpack('<Q', remote.memory(result_address + layout['main_header'], 8))
            entry, = struct.unpack('<Q', remote.memory(result_address + layout['entry_point'], 8))
            require(0 < header < 1 << 48 and header % 4096 == 0 and 0 < entry < 1 << 48 and
                    (entry - originals['dyld']['entry']) % 4096 == 0, 'Invalid init executable mapping')
            result['launchd_header'] = hex(header)
            result['dyld_entry_from_loader'] = hex(entry)
        if name == 'init exec return':
            result['init_exec_errno'] = values[0]
            if values[0] == 0:
                address = int(result['dyld_entry_from_loader'], 16)
                points[address] = 'dyld entry'
                require(remote.packet(f'Z1,{address:x},4') == 'OK', 'Cannot observe the original dyld entry')
        if name == 'launchd main':
            launchd = originals['launchd']
            require(pstate & 15 == 0 and hashlib.sha256(remote.memory(pc, 64)).hexdigest() == launchd['entry_sha256'],
                    'PID 1 did not reach the original launchd entry point in EL0')
            result['launchd_main'] = {'exception_level': 0, 'pc': hex(pc), 'uuid': launchd['uuid']}
            print(f'{result["case"]} EL0 original launchd entry', flush=True)
        elif name == 'dyld entry':
            dyld = originals['dyld']
            live_digest = hashlib.sha256(remote.memory(pc, 64)).hexdigest()
            result['first_user_stop'] = {'pc': hex(pc), 'pstate': hex(pstate),
                                         'instruction_sha256': live_digest}
            require(pstate & 15 == 0 and (pc - dyld['entry']) % 4096 == 0 and live_digest == dyld['entry_sha256'],
                    'First user PC does not match the original dyld entry')
            # dyld starts with mov x0,sp. Observe the next instruction to
            # allow guest interrupts and page faults during the first step.
            points[pc + 4] = 'dyld instruction retired'
            require(remote.packet(f'Z1,{pc + 4:x},4') == 'OK', 'Cannot observe dyld instruction retirement')
        elif name == 'dyld instruction retired':
            require(pstate & 15 == 0 and values[0] == values[31], 'Original dyld mov x0,sp did not execute')
            dyld = originals['dyld']
            sample = remote.sample(pstate)
            require(sample['pauth_cpu'] and int(sample['pac_enable_bits'], 16) == PAC_MASK and
                    all(sample['pac_keys_nonzero'].values()), 'PAC was not active in original dyld')
            result['dyld'] = {'exception_level': 0, 'entry': hex(pc - 4), 'uuid': dyld['uuid'],
                              'original_entry_sha256': dyld['entry_sha256'], 'pac': sample}
            print(f'{result["case"]} EL0 original dyld', flush=True)
            launchd_main = int(result['launchd_header'], 16) + originals['launchd']['entry_offset']
            points[launchd_main] = 'launchd main'
            require(remote.packet(f'Z1,{launchd_main:x},4') == 'OK', 'Cannot observe launchd entry')
        elif name != '_unix_syscall':
            result['checkpoints'].append(name)
            print(f'{result["case"]} {name}', flush=True)
            if name in ('_load_init_program', '_native_verified_block_volume_device', '_mount',
                        '_native_owner_publish_boot_manifest', '_native_owner_cache_checkpoint',
                        '_load_init_program_at_path', 'init exec return'):
                result['storage'] = guest_state(remote, symbols)
            if name == '_bsd_init':
                result['EL1'] = remote.sample(pstate)
        else:
            saved = remote.memory(values[0], layout['state_bytes'])
            user_pc, = struct.unpack_from('<Q', saved, layout['user_pc'])
            cpsr, = struct.unpack_from('<I', saved, layout['user_cpsr'])
            require(cpsr & 15 == 0 and 0 < user_pc < 1 << 47, 'System call did not arrive from EL0')
            proc = remote.memory(values[2], layout['proc_bytes'])
            pid, = struct.unpack_from('<i', proc, layout['pid'])
            comm = proc[layout['comm']:layout['comm'] + layout['comm_bytes']].split(b'\0')[0].decode(errors='replace')
            if comm in originals and comm != 'dyld':
                identity = proc[layout['uuid']:layout['uuid'] + 16].hex()
                require(identity == originals[comm]['uuid'], f'Unexpected {comm} process UUID')
                if comm not in processes:
                    sample = remote.sample(pstate)
                    require(sample['pauth_cpu'] and int(sample['pac_enable_bits'], 16) == PAC_MASK and
                            all(sample['pac_keys_nonzero'].values()), f'PAC not active while observing {comm}')
                    require(comm != 'launchd' or pid == 1, 'Original launchd must be PID 1')
                    processes[comm] = {'pid': pid, 'uuid': identity, 'user_pc': hex(user_pc),
                                       'exception_level': 0, 'pac': sample, 'syscalls': 0}
                    print(f'{result["case"]} EL0 {comm} pid {pid}', flush=True)
                processes[comm]['syscalls'] += 1
                syscall, = struct.unpack_from('<Q', saved, layout['user_x16'])
                if comm == 'launchd' and syscall & 0xffff == 536 and 'dyld' in result:
                    result['dyld']['shared_region_map_syscall'] = True
            if 'launchd_main' in result and result.get('dyld', {}).get('shared_region_map_syscall') and len(processes) == 3 and min(
                    proc['syscalls'] for proc in processes.values()) >= 10:
                result['storage'] = guest_state(remote, symbols)
                state = result['storage']
                security = ('_native_aes_registered', '_native_aes_kat_status', '_native_aks_calls')
                require(all(name in symbols for name in security), 'The AES and key-store runtime bindings are missing')
                result['security'] = {name.removeprefix('_native_'):
                                      int.from_bytes(remote.memory(symbols[name], 4), 'little') for name in security}
                require(result['security']['aes_registered'] == result['security']['aes_kat_status'] == 1 and
                        result['security']['aks_calls'] > 0, 'SoftwareAES or AppleKeyStoreState did not initialize')
                require(state['root'] == {'accepted': 1, 'decision': 1, 'readonly': 1} and
                        state['SystemOS'] == {'status': 0, 'stage': 6, 'readonly': 1, 'authorized': 1,
                                              'root_recheck': 1, 'native_union': 1} and
                        state['Data'] == {'status': 0, 'stage': 4, 'readonly': 0} and
                        state['VirtIO'] == {'verified_devices': 2, 'integrity_failures': 0} and
                        state['overlay']['state'] == expected_overlay and state['overlay']['errors'] == 0 and
                        state['overlay']['syncs'] > 0 and state['overlay']['present'] > 0,
                        'Guest storage checks did not complete')
                return
        require(remote.packet(f'z1,{pc:x},4') == 'OK', 'QEMU refused to release a checkpoint')
        if name == '_unix_syscall':
            require(remote.packet('s').startswith('T05') and remote.packet(f'Z1,{pc:x},4') == 'OK',
                    'QEMU refused to continue the syscall observer')


def monitor_registers(path):
    with socket.socket(socket.AF_UNIX) as channel:
        channel.settimeout(3)
        channel.connect(str(path))
        with channel.makefile('rwb') as stream:
            require('QMP' in json.loads(stream.readline()), 'Invalid QEMU monitor greeting')
            for request in ({'execute': 'qmp_capabilities'},
                            {'execute': 'human-monitor-command', 'arguments': {'command-line': 'info registers'}}):
                stream.write(json.dumps(request).encode() + b'\n')
                stream.flush()
                while True:
                    response = json.loads(stream.readline())
                    if 'event' not in response:
                        break
                require('return' in response, 'QEMU monitor rejected register capture')
            return response['return']


def run_guest(directory, case, kernel_dir, input_dir, board, trust, images, store, root_uuid,
              chip_id, symbols, layout, originals, timeout, expected_overlay, *, policies=None):
    directory.mkdir()
    base = [QEMU, '-L', ROMS, '-M', MACHINE, '-accel', 'tcg', '-cpu', CPU, '-m', str(RAM_MIB),
            '-smp', '1', '-global', 'virtio-mmio.force-legacy=false']
    disks = []
    for name, path in images.items():
        disks += ['-drive', f'if=none,id={name},format=raw,readonly=on,file={path}',
                  '-device', f'virtio-blk-device,drive={name}']
    disks += ['-drive', f'if=none,id=overlay,format=raw,cache=writeback,file={store}',
              '-device', 'virtio-blk-device,drive=overlay,serial=UNIXNU-DODGE-DATA-1']
    fdt = directory / 'qemu.dtb'
    subprocess.run([*base, '-M', f'{MACHINE},dumpdtb={fdt}', *disks, '-nographic', '-nodefaults'],
                   check=True, capture_output=True, timeout=20)
    tree = guest_tree(board, fdt.read_bytes(), root_uuid, chip_id)
    esp = esp_for_storage(directory, tree, kernel_dir / 'kernel.macho', policies or kernel_dir / 'kernel.macho.vroot',
                          input_dir / 'scratch-data.img', trust, fresh=case == 'fresh')
    variables = directory / 'vars.fd'
    shutil.copyfile(AAVMF / 'AAVMF_VARS.fd', variables)
    result = {'result': 'FAIL', 'case': case, 'checkpoints': []}
    serial = directory / 'serial.log'
    deadline = time.monotonic() + timeout
    with tempfile.TemporaryDirectory(prefix='dodge-storage-') as sockets, (directory / 'qemu.log').open('w') as log:
        gdb = Path(sockets) / 'gdb'
        monitor = Path(sockets) / 'qmp'
        command = [*base, *disks,
                   '-drive', f'if=pflash,format=raw,readonly=on,file={AAVMF / "AAVMF_CODE.fd"}',
                   '-drive', f'if=pflash,format=raw,file={variables}',
                   '-drive', f'if=none,id=esp,format=raw,readonly=on,file=fat:{esp}',
                   '-device', 'virtio-blk-pci,drive=esp,bootindex=0', '-device', 'virtio-rng-pci',
                   '-device', 'ramfb', '-nic', 'none', '-display', 'none', '-monitor', 'none', '-no-reboot',
                   '-qmp', f'unix:{monitor},server=on,wait=off',
                   '-serial', f'file:{serial}', '-gdb', f'unix:{gdb},server=on,wait=off', '-S']
        (directory / 'qemu-command.json').write_text(json.dumps(list(map(str, command)), indent=2) + '\n')
        process = subprocess.Popen(command, stdout=log, stderr=log)
        try:
            def idle():
                require(process.poll() is None, 'QEMU exited before the expected storage checkpoint')
                tail = serial_text(serial)
                if 'DARWINBOOT: boot refused:' in tail:
                    raise ValueError('DarwinBoot refused the storage payload')
            with connect(gdb, process, deadline) as stream:
                remote = Observer(stream, deadline, idle)
                try:
                    observe_storage(remote, symbols, layout, originals, result, expected_overlay)
                except ValueError as error:
                    if str(error) == 'QEMU entry timed out':
                        try:
                            registers = monitor_registers(monitor)
                            (directory / 'timeout-registers.txt').write_text(registers)
                            pc = int(registers.split('PC=', 1)[1].split()[0], 16)
                            at, symbol = max((address, label) for label, address in symbols.items() if address <= pc)
                            result['timeout_stop'] = {'pc': hex(pc), 'nearest_symbol': symbol, 'symbol_offset': pc - at}
                        except (OSError, ValueError, IndexError):
                            pass
                        try:
                            pc, pstate = remote.interrupt()[32:]
                            at, symbol = max((address, name) for name, address in symbols.items() if address <= pc)
                            result['timeout_stop'] = {'pc': hex(pc), 'pstate': hex(pstate),
                                                      'nearest_symbol': symbol, 'symbol_offset': pc - at}
                            result['storage'] = guest_state(remote, symbols)
                        except (OSError, ValueError, struct.error):
                            pass
                    raise
            require(HANDOFF in serial_text(serial), 'DarwinBoot handoff was not observed')
            result['result'] = 'PASS'
        except (OSError, ValueError, KeyError, struct.error) as error:
            result['error'] = str(error)
        finally:
            process.kill()
            process.wait()
            result['qemu_returncode'] = process.returncode
    (directory / 'observation.json').write_text(json.dumps(result, indent=2) + '\n')
    return result


def read_data(directory, overlay, seed_image, seed):
    image = directory / 'snapshot.apfs'
    report = reconstruct(overlay, seed_image, image, seed['bytes'], seed['sha256'])
    blobs = directory / 'readback'
    blobs.mkdir()
    readback = subprocess.run([APFS_TOOLS / 'apfs-data-verify', image, blobs], capture_output=True, text=True)
    (directory / 'apfs-readback.log').write_text(readback.stderr)
    require(readback.returncode == 0, 'Independent APFS readback failed')
    volume, *entries = map(json.loads, readback.stdout.splitlines())
    require(volume['kind'] == 'volume' and volume['volume_uuid_hex'] == DATA_ID.hex,
            'Independent APFS readback found the wrong Data volume')
    report['volume_uuid'] = str(DATA_ID).upper()
    report['entries'] = len(entries)
    identifiers = set()
    for row in entries:
        if row.get('type') != 'file' or 'persona' not in row['path'].lower() or row['path'].endswith('.writing'):
            continue
        require(Path(row['blob']).name == row['blob'], 'Unexpected APFS reader blob path')
        content = (blobs / row['blob']).read_bytes()
        if content.startswith(b'bplist00'):
            identifiers.update(persona_identifiers(plistlib.loads(content)))
    if identifiers:
        report['persona_state_sha256'] = hashlib.sha256('\n'.join(sorted(identifiers)).encode()).hexdigest()
    return report


def wrong_systemos_policy(directory, bundle, systemos_uuid):
    altered = bytearray(bundle.read_bytes())
    offset, size = struct.unpack_from('<QQ', altered, 48)
    require(bytes(altered[offset + 40:offset + 56]) == uuid.UUID(systemos_uuid).bytes and
            size > 544 and offset + size == len(altered), 'Unexpected SystemOS manifest location')
    replacement = uuid.uuid5(uuid.UUID(systemos_uuid), 'wrong-volume')
    altered[offset + 40:offset + 56] = replacement.bytes
    signed_header = directory / 'wrong-uuid-header.bin'
    signed_header.write_bytes(altered[offset:offset + 160])
    signature = subprocess.check_output(['openssl', 'dgst', '-sha256', '-sign', owner_key(), signed_header])
    require(len(signature) == 384, 'Invalid signature for the wrong-UUID control')
    altered[offset + 160:offset + 544] = signature
    output = directory / 'wrong-uuid.vroot'
    output.write_bytes(altered)
    return output


def tampered_os(directory, original):
    output = directory / 'tampered-os.apfs'
    with open_regular(original) as stream:
        block = bytearray(stream.read(4096))
        size = os.fstat(stream.fileno()).st_size
    require(len(block) == 4096, 'Cannot make the tampered-block control')
    block[-1] ^= 1
    with output.open('xb') as stream:
        stream.write(block)
        stream.truncate(size)
    return output


def full_suite(directory, kernel_dir, report, timeout):
    version = subprocess.check_output([QEMU, '--version'], text=True).splitlines()[0]
    require(version.split()[:4] == ['QEMU', 'emulator', 'version', '9.2.2'], 'Expected QEMU 9.2.2')
    suite = report['qemu'] = {'version': version, 'cpu': CPU, 'machine': MACHINE, 'timeout_seconds': timeout,
                             'emulator': artifact(QEMU), 'cases': {}}
    board, trust = production_inputs(directory)
    layout = boot_layout(directory)
    images = original_images()
    originals = suite['original_executables'] = original_executables(directory / 'originals', images)
    kernel = (kernel_dir / 'kernel.macho').read_bytes()
    fileset = check_fileset(kernel)
    image = Image(kernel, fileset.entries['com.apple.kernel'][1])
    symbols = {name: va for va, names in image.symbols().items() for name in names}
    suite['provider_bindings'] = {
        'SoftwareAES': {'_native_aes_registered', '_native_aes_kat_status'} <= symbols.keys(),
        'AppleKeyStoreState': '_native_aks_calls' in symbols,
    }
    roots = tomllib.loads(OS_PROFILE.read_text())['root']
    root_uuid = roots['os_volume_uuid']
    chip_id = os.urandom(8)
    require(any(chip_id), 'The QEMU storage fixture needs a nonzero local chip identity')
    store = directory / 'persistent-overlay.img'
    with store.open('xb') as stream:
        stream.truncate(STORE_BYTES)
    stat = store.stat()
    seed = report['host_inputs']['data_seed']['artifact']

    def run(case, input_images, overlay, uuid, expected, *, policies=None):
        facts = run_guest(directory / case, case, kernel_dir, directory, board, trust, input_images,
                          overlay, uuid, chip_id, symbols, layout, originals, timeout, expected, policies=policies)
        suite['cases'][case] = facts
        return facts

    fresh = run('fresh', images, store, root_uuid, 3)
    resumed = None
    fresh_data = fresh.get('storage', {}).get('Data', {})
    if fresh_data == {'status': 0, 'stage': 4, 'readonly': 0}:
        require(fresh['qemu_returncode'] == -9, 'The first VM did not stop by SIGKILL')
        fresh['APFS_readback'] = read_data(directory / 'fresh', store, directory / 'data-seed.apfs', seed)
        require(store.stat().st_ino == stat.st_ino and store.stat().st_dev == stat.st_dev,
                'Cold boot must use VM #1’s exact overlay file')
        resumed = run('resumed', images, store, root_uuid, 2)
        if resumed.get('storage', {}).get('overlay', {}).get('state') == 2:
            resumed['APFS_readback'] = read_data(directory / 'resumed', store, directory / 'data-seed.apfs', seed)
            first = fresh['APFS_readback']
            second = resumed['APFS_readback']
            suite['crash_recovery'] = {
                'same_overlay': True, 'first_vm_sigkill': True,
                'same_generation': first['generation'] == second['generation'],
                'guest_pages_saved': first['saved_pages'],
                'persona_state_preserved': bool(first.get('persona_state_sha256')) and
                                           first.get('persona_state_sha256') == second.get('persona_state_sha256'),
            }
    foreign = directory / 'foreign-overlay.img'
    before = file_sha(foreign)
    rejected = run('foreign-overlay', images, foreign, root_uuid, None)
    rejected['unchanged'] = file_sha(foreign) == before
    if (rejected.get('storage', {}).get('overlay', {}).get('header') == 3 and
            rejected['storage']['Data']['stage'] == 0 and rejected['unchanged']):
        rejected['result'] = 'REJECTED'

    wrong = wrong_systemos_policy(directory, kernel_dir / 'kernel.macho.vroot', roots['systemos_volume_uuid'])
    rejected = run('wrong-uuid', images, foreign, root_uuid, None, policies=wrong)
    state = rejected.get('storage', {})
    if (state.get('root', {}).get('accepted') == 1 and state.get('SystemOS', {}).get('stage') == 1 and
            rejected.get('panic', '').startswith('offline owner SystemOS mount failed:')):
        rejected['result'] = 'REJECTED'

    altered = tampered_os(directory, images['OS'])
    rejected = run('tampered-block', {**images, 'OS': altered}, foreign, root_uuid, None)
    if (rejected.get('storage', {}).get('VirtIO', {}).get('integrity_failures', 0) > 0 and
            rejected.get('device') == 'NativeVirtioBlock'):
        rejected['result'] = 'REJECTED'

    require(file_sha(foreign) == before, 'A negative control modified the foreign overlay')
    require(fresh['result'] == 'PASS', fresh.get('error', 'Fresh guest did not reach the requested checkpoints'))
    require(resumed and resumed['result'] == 'PASS' and resumed['storage']['overlay']['loaded'] > 1,
            'The second VM did not resume init from saved Data pages')
    recovery = suite.get('crash_recovery', {})
    require(recovery.get('same_generation') and recovery.get('persona_state_preserved'),
            'Independent APFS readback did not confirm persisted guest state')
    require(all(suite['cases'][case]['result'] == 'REJECTED'
                for case in ('foreign-overlay', 'wrong-uuid', 'tampered-block')),
            'Guest negative controls are incomplete')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepare-only', action='store_true', help='Verify and report the storage inputs on the host')
    parser.add_argument('--timeout', type=int, default=180, help='Seconds allowed per QEMU instance')
    args = parser.parse_args()
    require(args.timeout > 0, 'Timeout must be positive')
    OUT.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix='run-', dir=OUT))
    report = {'result': 'FAIL', 'os_profile': PROFILE, 'product': IDENTITY[0], 'hardware_tested': False,
              'host_inputs': {'owner_root': {}}, 'qemu_storage_userspace_result': 'NOT_RUN'}
    try:
        prepare_policies(directory, report['host_inputs']['owner_root'])
        report['host_inputs']['data_seed'] = prepare_seed(directory)
        report['host_inputs']['foreign_overlay_readback'] = check_foreign_overlay(
            directory, report['host_inputs']['data_seed'])
        report['host_inputs']['result'] = 'PASS'
        report['result'] = 'INCOMPLETE'
        if not args.prepare_only:
            kernel_dir = directory / 'kernel'
            report['host_transport_build'] = build_kernel(kernel_dir, directory, str(DATA_ID))
            report['qemu_storage_userspace_result'] = 'FAIL'
            full_suite(directory, kernel_dir, report, args.timeout)
            report['result'] = report['qemu_storage_userspace_result'] = 'PASS'
    except (Error, OSError, ValueError, KeyError, StopIteration, struct.error, subprocess.CalledProcessError) as error:
        report['error'] = (str(error) if not isinstance(error, subprocess.CalledProcessError)
                           else f'{Path(error.cmd[0]).name} exited {error.returncode}').replace(str(ROOT) + '/', '')
        log = directory / 'kernel/build-report.json'
        if 'host_transport_build' not in report and log.is_file():
            report['host_transport_build'] = json.loads(log.read_text())
        if isinstance(error, subprocess.CalledProcessError) and error.stderr:
            (directory / 'host-error.log').write_text(error.stderr.decode() if isinstance(error.stderr, bytes) else error.stderr)
    serialized = json.dumps(report, indent=2) + '\n'
    (directory / 'report.json').write_text(serialized)
    if not args.prepare_only:
        REPORT.write_text(serialized)
    print(f'{report["result"]} {directory.relative_to(ROOT)}/report.json', flush=True)
    raise SystemExit(not (report['result'] == 'PASS' or
                          args.prepare_only and report['host_inputs'].get('result') == 'PASS'))


if __name__ == '__main__':
    main()
