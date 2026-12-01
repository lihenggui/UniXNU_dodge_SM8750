#!/usr/bin/env python3
"""Prepare and independently verify the local 24A446 QEMU storage inputs."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib
import uuid
import zlib

import prepare_data_image
from check_qemu_ipados27_entry import IDENTITY, IPSW, PUBLIC
from native_driver_build import pinned_sources
from qemu_store_image import file_sha, header_and_bitmap, open_regular
from validate_ipados27_kernel import CORE, PROFILE, ROOT, WORK, Image, artifact, require
from kc_image import scan

OUT = ROOT / 'build/ipados27-qemu-storage-userspace'
REPORT = PUBLIC / 'ipados27-qemu-storage-userspace.json'
OS_PROFILE = CORE / f'profiles/os/{PROFILE}/profile.toml'
VROOT = CORE / 'kits/VerifiedRoot'
TREE = WORK / 'tree'
OBJECTS = TREE / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837'
TRANSPORT_PATCH = ROOT / 'patches/virtio-mmio-block/0001-use-xnu-12377-verified-storage-vm-apis.patch'
DISKS = {'OS': 'OS', 'SystemOS': 'Cryptex1,SystemOS'}
SIZE = 512 << 20
FIXED_NS = 1735689600000000000
DATA_ID = uuid.uuid5(uuid.NAMESPACE_URL, 'UniXNU.Dodge.QEMU.24A446/Data')
BLOCK_STORAGE_CLASS = 'IOBlockStorageDevice'
BLOCK_STORAGE_SLOTS = 190
BLOCK_STORAGE_BYTES = 144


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
    tool_dir = ROOT / 'build/ipados27-qemu-apfs-tools'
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


def compile_storage_object(source, recipe, flags, directory):
    record, _ = json.JSONDecoder().raw_decode((OBJECTS / recipe).read_text())
    arguments = iter(record['arguments'])
    command = []
    for value in arguments:
        if value in ('-o', '-MF', '-MJ'):
            next(arguments)
        elif value == '-Xclang':
            option = next(arguments)
            if not option.startswith('-W'):
                command.extend([value, option])
        elif value not in ('-MD', '-MP') and not value.startswith('-W'):
            command.append(str(source) if value == record['file'] else value)
    output = directory / (source.stem + '.o')
    command += ['-Wall', '-Wextra', '-Werror', '-Wno-unused-parameter',
                '-Wno-missing-designated-field-initializers', '-I', str(VROOT / 'include'),
                *flags, '-o', str(output)]
    log = output.with_suffix('.log')
    with log.open('w') as stream:
        subprocess.run(command, cwd=record['directory'], stdout=stream, stderr=stream, check=True)
    data = output.read_bytes()
    magic, cpu, subtype, kind, count = struct.unpack_from('<5I', data)
    require((magic, cpu, subtype & 0xffffff, kind) == (0xfeedfacf, 0x100000c, 2, 1),
            f'{source.name} did not compile to an arm64e object')
    offset = 32
    deployment = None
    for _ in range(count):
        command, length = struct.unpack_from('<II', data, offset)
        if command == 0x32:
            deployment = struct.unpack_from('<II', data, offset + 8)
        offset += length
    require(deployment == (2, 27 << 16), f'{source.name} did not compile for iOS 27.0')
    return output


def compare_storage_vtable(object_file, nm):
    # These anchors identify the class and its getMetaClass slot in the exact
    # 24A446 donor. Compare the compiler's authenticated pointer relocations
    # with the donor's decoded chained fixups.
    profile = tomllib.loads(OS_PROFILE.read_text())
    kernelcache = IPSW / 'kernelcache.decompressed'
    data = kernelcache.read_bytes()
    require(hashlib.sha256(data).hexdigest() == profile['kernel']['prelink']['kernelcache_sha256'],
            'Storage ABI check needs the pinned 24A446 Fileset')
    donor = Image(data)
    module = Image(data, donor.entries['com.apple.iokit.IOStorageFamily'][1])
    ctor = 0xfffffe000a409ca8
    get_meta_class = 0xfffffe000a409888
    meta_class = 0xfffffe000bb65290
    class_label = 0xfffffe0007a15383
    original_vtable = 0xfffffe00083a9900
    functions = set(module.function_starts())
    require({ctor, get_meta_class} <= functions, 'IOBlockStorageDevice functions are outside their donor module')
    _, references, _ = scan(donor.read(ctor, 0x54), ctor)
    label = BLOCK_STORAGE_CLASS.encode() + b'\0'
    require({meta_class, class_label} <= {target for _, target, kind in references if kind == 'add'} and
            donor.read(class_label, len(label)) == label,
            'Original IOBlockStorageDevice metaclass constructor changed')
    size_word, = struct.unpack('<I', donor.read(ctor + 0x28, 4))
    require(size_word == (0x52800003 | (BLOCK_STORAGE_BYTES << 5)), 'Original IOBlockStorageDevice instance size changed')
    chain = donor.fixups()
    original = [chain.get(original_vtable + 8 * index) for index in range(BLOCK_STORAGE_SLOTS)]
    require(all(original) and original[7][0] == get_meta_class and
            original_vtable + 8 * BLOCK_STORAGE_SLOTS not in chain,
            'Original IOBlockStorageDevice vtable bounds or class identity changed')

    output = subprocess.check_output([nm, '--defined-only', object_file], text=True)
    table, = [int(line.split()[0], 16) for line in output.splitlines()
              if line.split() and line.split()[-1] == '__ZTV17NativeVirtioBlock']
    native = object_file.read_bytes()
    count, = struct.unpack_from('<I', native, 16)
    command_offset = 32
    sections = []
    for _ in range(count):
        command, length = struct.unpack_from('<II', native, command_offset)
        if command == 0x19:
            section_count, = struct.unpack_from('<I', native, command_offset + 64)
            sections += [struct.unpack_from('<2Q4I', native, command_offset + 104 + 80 * index)
                         for index in range(section_count)]
        command_offset += length
    (address, _, file_offset, _, relocations, entries), = [
        section for section in sections if section[0] <= table < section[0] + section[1]]
    slots = {}
    for index in range(entries):
        offset, info = struct.unpack_from('<2I', native, relocations + 8 * index)
        slot_offset = address + offset - table - 16
        if 0 <= slot_offset < 8 * BLOCK_STORAGE_SLOTS:
            slot = slot_offset // 8
            require(info >> 28 == 11 and slot_offset % 8 == 0 and slot not in slots,
                    'Expected a unique ARM64e authenticated vtable relocation')
            encoded, = struct.unpack_from('<Q', native, file_offset + offset)
            authenticated = encoded >> 63
            key = (encoded >> 49) & 3
            discriminator = (encoded >> 32) & 0xffff
            address_diversity = (encoded >> 48) & 1
            slots[slot] = (authenticated, key, discriminator, address_diversity)
    require(len(slots) == BLOCK_STORAGE_SLOTS and
            all(slots[index] == source[1:] for index, source in enumerate(original)),
            'NativeVirtioBlock vtable authentication differs from the original class')
    return {'instance_bytes': BLOCK_STORAGE_BYTES, 'vtable_slots': BLOCK_STORAGE_SLOTS, 'pac_slots_matched': len(slots)}


def prepare_verified_transport(directory):
    directory.mkdir()
    refs = pinned_sources(('virtio_block_reference', 'verified_root_reference'))
    driver = refs['virtio_block_reference']
    source = directory / 'NativeVirtioBlock.cpp'
    shutil.copyfile(driver / source.name, source)
    subprocess.run(['patch', '--batch', '--forward', '--fuzz=0', '-p1', '-i', TRANSPORT_PATCH],
                   cwd=directory, check=True, capture_output=True)
    size_check = directory / 'StorageInstanceSize.h'
    size_check.write_text('#include <IOKit/storage/IOBlockStorageDevice.h>\n'
                          f'static_assert(sizeof(IOBlockStorageDevice) == {BLOCK_STORAGE_BYTES});\n')
    cpp_flags = ['-I', str(driver), '-I', str(TREE / 'build/storage-abi/include'),
                 '-I', str(TREE / '.cache/xnu-work/osfmk'), '-DNATIVE_VERIFIED_BLOCK=1',
                 '-DNATIVE_VERIFIED_BLOCK_MULTI_POLICY=1', '-DNATIVE_VERIFIED_BLOCK_VIRTIO_ONLY=1', '-Wno-c99-designator',
                 '-Wno-reorder-init-list', '-Wno-deprecated-enum-enum-conversion',
                 '-Wno-unnecessary-virtual-specifier', '-include', str(size_check)]
    transport = compile_storage_object(source, 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json', cpp_flags, directory)
    objects = [transport]
    for relative in ('src/verified_root.c', 'adapters/xnu_crypto.c'):
        objects.append(compile_storage_object(refs['verified_root_reference'] / relative,
                                              'security/DEVELOPMENT/mac_base.o.json', [], directory))
    nm = shutil.which('llvm-nm') or '/usr/lib/llvm-14/bin/llvm-nm'
    imports = set(subprocess.check_output([nm, '--undefined-only', '--just-symbol-name', transport],
                                          text=True).splitlines())
    original_imports = sorted(name for name in imports if name.startswith(
        ('__ZN20IOBlockStorageDevice', '__ZNK20IOBlockStorageDevice', '__ZTV20IOBlockStorageDevice')))
    require(original_imports and '_native_ufs_block_authenticates' not in imports and
            {'_vr_open', '_vr_verify_block', '_vr_xnu_crypto'} <= imports,
            'Expected original IOStorageFamily and real VerifiedRoot bindings')
    return {'result': 'PASS', 'target': 'arm64e-apple-ios27.0', 'compiled_objects': [p.name for p in objects],
            'original_iostoragefamily_imports': original_imports, 'original_abi': compare_storage_vtable(transport, nm),
            'linked': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepare-only', action='store_true', help='Verify and report the storage inputs on the host')
    args = parser.parse_args()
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
            report['host_transport_build'] = prepare_verified_transport(directory / 'transport')
        report['blocker'] = ('The checked transport still needs link bindings to 24A446 IOStorageFamily '
                             'and a persistent Data mount path before the QEMU userspace run.')
    except (OSError, ValueError, KeyError, StopIteration, struct.error, subprocess.CalledProcessError) as error:
        report['error'] = (str(error) if not isinstance(error, subprocess.CalledProcessError)
                           else f'{Path(error.cmd[0]).name} exited {error.returncode}').replace(str(ROOT) + '/', '')
        if isinstance(error, subprocess.CalledProcessError) and error.stderr:
            (directory / 'host-error.log').write_text(error.stderr.decode() if isinstance(error.stderr, bytes) else error.stderr)
    serialized = json.dumps(report, indent=2) + '\n'
    (directory / 'report.json').write_text(serialized)
    REPORT.write_text(serialized)
    print(f'{report["result"]} {directory.relative_to(ROOT)}/report.json', flush=True)
    raise SystemExit(not (args.prepare_only and report['host_inputs'].get('result') == 'PASS'))


if __name__ == '__main__':
    main()
