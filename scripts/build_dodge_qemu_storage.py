#!/usr/bin/env python3
"""Build the source-backed storage archive and separate Dodge QEMU kernel."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib
import uuid

from check_qemu_ipados27_entry import IPSW
from native_driver_build import pinned_sources
from validate_ipados27_kernel import (CORE, PROFILE, ROOT, WORK, Image, artifact, check_fileset,
                                     check_prelink_regressions, require, site_counts)
from kc_image import scan
from unixnu.util import sha256_file

TREE = WORK / 'tree'
OBJECTS = TREE / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837'
OS_PROFILE = CORE / f'profiles/os/{PROFILE}/profile.toml'
VROOT = CORE / 'kits/VerifiedRoot'
TRANSPORT_PATCH = ROOT / 'patches/virtio-mmio-block/0001-use-xnu-12377-verified-storage-vm-apis.patch'
BLOCK_STORAGE_CLASS = 'IOBlockStorageDevice'
BLOCK_STORAGE_SLOTS = 190
BLOCK_STORAGE_BYTES = 144
CPP_RECIPE = 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
C_RECIPE = 'security/DEVELOPMENT/mac_base.o.json'
DRIVER = ROOT / 'drivers/DodgeStorage'
TRIPLE = 'arm64e-apple-ios27.0'
CS_PATCHES = CORE / 'profiles/os/macos-27.3-26C5035r/patches/xnu-12377'
CS_SERIES = ('cshash-native4k-stats', 'cshash-native4k-parallel',
             'cshash-native4k-lazy', 'memwired-cs-lazy-page-chunks')
SECURITY_REVISIONS = {'SoftwareAES': 'e060206f', 'AppleKeyStoreState': '309cf585'}


def compile_storage_object(source, recipe, flags, directory, *, kernel_source=False, headers=()):
    record, _ = json.JSONDecoder().raw_decode((OBJECTS / recipe).read_text())
    arguments = iter(record['arguments'])
    command = []
    for value in arguments:
        if value in ('-o', '-MF', '-MJ', '-MT', '-MQ'):
            next(arguments)
        elif value == '-Xclang':
            option = next(arguments)
            if kernel_source or not option.startswith('-W'):
                command.extend([value, option])
        elif value not in ('-MD', '-MMD', '-MP') and (kernel_source or not value.startswith('-W')):
            command.append(str(source) if value == record['file'] else value)
    output = directory / (source.stem + '.o')
    if not kernel_source:
        command += ['-Wall', '-Wextra', '-Werror', '-Wno-unused-parameter',
                    '-Wno-missing-designated-field-initializers', '-I', str(VROOT / 'include')]
    command[1:1] = [flag for header in headers for flag in ('-I', str(header))]
    command += [*flags, '-o', str(output)]
    log = output.with_suffix('.log')
    output.with_suffix('.command.json').write_text(json.dumps(command, indent=2) + '\n')
    with log.open('w') as stream:
        result = subprocess.run(command, cwd=record['directory'], stdout=stream, stderr=stream)
    require(result.returncode == 0, log.read_text(errors='replace')[-6000:])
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

    slots = authenticated_vtable(object_file, nm, '__ZTV17NativeVirtioBlock', original)
    return {'instance_bytes': BLOCK_STORAGE_BYTES, 'vtable_slots': BLOCK_STORAGE_SLOTS, 'pac_slots_matched': len(slots)}


def authenticated_vtable(object_file, nm, symbol, original):
    output = subprocess.check_output([nm, '--defined-only', object_file], text=True)
    table, = [int(line.split()[0], 16) for line in output.splitlines()
              if line.split() and line.split()[-1] == symbol]
    native = object_file.read_bytes()
    count, = struct.unpack_from('<I', native, 16)
    command_offset = 32
    sections = []
    symtab = None
    for _ in range(count):
        command, length = struct.unpack_from('<II', native, command_offset)
        if command == 0x19:
            section_count, = struct.unpack_from('<I', native, command_offset + 64)
            sections += [struct.unpack_from('<2Q4I', native, command_offset + 104 + 80 * index)
                         for index in range(section_count)]
        if command == 2:
            symtab = struct.unpack_from('<4I', native, command_offset + 8)
        command_offset += length
    require(symtab is not None, f'Missing symbol table in {object_file.name}')
    symbol_offset, symbol_count, strings, strings_size = symtab
    (address, _, file_offset, _, relocations, entries), = [
        section for section in sections if section[0] <= table < section[0] + section[1]]
    slots = {}
    for index in range(entries):
        offset, info = struct.unpack_from('<2I', native, relocations + 8 * index)
        slot_offset = address + offset - table - 16
        if 0 <= slot_offset < 8 * len(original):
            slot = slot_offset // 8
            require(info >> 24 == 0xbe and slot_offset % 8 == 0 and slot not in slots,
                    'Expected a unique ARM64e authenticated vtable relocation')
            encoded, = struct.unpack_from('<Q', native, file_offset + offset)
            authenticated = encoded >> 63
            key = (encoded >> 49) & 3
            discriminator = (encoded >> 32) & 0xffff
            address_diversity = (encoded >> 48) & 1
            index = info & 0xffffff
            require(index < symbol_count, f'Invalid symbol reference in {symbol}')
            string, = struct.unpack_from('<I', native, symbol_offset + 16 * index)
            require(string < strings_size, f'Invalid string offset in {symbol}')
            name = native[strings + string:native.index(b'\0', strings + string, strings + strings_size)].decode()
            slots[slot] = (name, (authenticated, key, discriminator, address_diversity))
        elif slot_offset == 8 * len(original):
            require(info >> 28 != 11, f'{symbol} exceeds the original vtable extent')
    require(len(slots) == len(original) and
            all(slots[index][1] == source[1:] for index, source in enumerate(original)),
            f'{symbol} authentication differs from the original class')
    return [slots[index][0] for index in range(len(original))]


def deferred_initializer(obj, source, nm, objcopy):
    late = obj.with_suffix('.late.o')
    init = f'__GLOBAL__sub_I_{source.name}'
    subprocess.run([objcopy, '--remove-section=__DATA,__mod_init_func',
                    f'--globalize-symbol={init}', obj, late], check=True)
    require(init in symbols(nm, late, '--extern-only'), f'Missing deferred initializer for {source.name}')
    return late


def adopt_source_base(source, directory):
    original = source.read_text()
    macro = 'OSDefineMetaClassAndAbstractStructors(IOBlockStorageDevice,IOService)'
    require(original.count(macro) == 1, 'Pinned IOBlockStorageDevice registration macro changed')
    # Keep the C++ class name and its PAC discriminators. The runtime class
    # name is distinct and its parent is the original storage kext's metaclass.
    replacement = '''
extern "C" const OSMetaClass *native_source_storage_parent(void);
OSDefineMetaClassWithInit(IOBlockStorageDevice, IOService, )
IOBlockStorageDevice::MetaClass::MetaClass()
    : OSMetaClass("UniXNUBlockStorageDevice", native_source_storage_parent(), sizeof(IOBlockStorageDevice)) {}
OSDefineAbstractStructors(IOBlockStorageDevice, IOService)
OSDefineOperatorMethods(IOBlockStorageDevice)
'''
    output = directory / source.name
    output.write_text(original.replace(macro, replacement))
    return output


def llvm_tool(name, *fallbacks):
    for candidate in (name, *fallbacks):
        if path := shutil.which(candidate):
            return path
    raise ValueError(f'{name} is required by the QEMU storage build')


def symbols(nm, obj, mode):
    return set(subprocess.check_output([nm, mode, '--just-symbol-name', obj], text=True).splitlines())


def bundle_policies(directory, policy_dir, profile):
    manifests = []
    key = (policy_dir / 'OS/trusted-key.bin').read_bytes()
    require(len(key) == 395, 'Expected the full RSA-3072 owner trust anchor')
    for name in ('OS', 'SystemOS'):
        root = policy_dir / name
        verification = json.loads((root / 'verification.json').read_text())
        manifest = (root / 'manifest.bin').read_bytes()
        expected = profile['root'][f'{name.lower()}_image_sha256']
        require(verification['real_c_signature_and_block_verification'] and
                verification['image_sha256'] == expected == manifest[56:88].hex() and
                verification['volume_uuid'] == profile['root'][f'{name.lower()}_volume_uuid'] and
                verification['trusted_key_sha256'] == hashlib.sha256(key).hexdigest() and
                (root / 'trusted-key.bin').read_bytes() == key,
                f'{name} does not match the verified owner policy for {PROFILE}')
        manifests.append(manifest)
    cursor = 32 + 16 * len(manifests)
    table = bytearray()
    for manifest in manifests:
        table += struct.pack('<QQ', cursor, len(manifest))
        cursor += len(manifest)
    (directory / 'kernel.macho.vroot').write_bytes(
        struct.pack('<8sQQQ', b'VROOTB01', 1, len(manifests), cursor) + table + b''.join(manifests))
    root_digest = hashlib.sha384(b'VerifiedRoot.OwnerBootSet.v1\0' +
                                 b'\1' + hashlib.sha384(manifests[0]).digest() +
                                 b'\2' + hashlib.sha384(manifests[1]).digest()).digest()
    anchor = directory / 'DodgeQemuRootAnchor.c'
    anchor.write_text('#include <stdint.h>\nconst uint8_t verified_root_key[395] = {' +
                      ','.join(map(str, key)) + '};\nconst uint8_t dodge_qemu_owner_root_digest[48] = {' +
                      ','.join(map(str, root_digest)) + '};\n')
    return anchor


def component(name, revision):
    directory = CORE / 'drivers' / name
    head = subprocess.check_output(['git', '-C', directory, 'rev-parse', 'HEAD'], text=True).strip()
    require(head.startswith(revision) and not subprocess.check_output(
        ['git', '-C', directory, 'status', '--porcelain', '--untracked-files=no'], text=True),
        f'{name} must use the pinned source {revision}')
    return directory, head


def prepare_aes_bindings(directory, obj, nm, profile):
    plan = profile['kernel']['prelink']
    raw = (IPSW / 'kernelcache.decompressed').read_bytes()
    require(hashlib.sha256(raw).hexdigest() == plan['kernelcache_sha256'], 'Wrong AES ABI donor')
    donor = Image(raw)
    owner = 'com.apple.iokit.IOCryptoAcceleratorFamily'
    module = Image(raw, donor.entries[owner][1])
    functions = set(module.function_starts())
    # Exact 24A446 anchors, qualified against the class registration,
    # getMetaClass method and original authenticated virtual table.
    setup = 0xfffffe000a0aabac
    meta = 0xfffffe000bb3ddf0
    label = 0xfffffe000797f660
    ctor = 0xfffffe000a0a7e14
    dtor = 0xfffffe000a0a7e84
    table = 0xfffffe0008312678
    require({setup, ctor, dtor} <= functions and donor.read(label, 17) == b'IOAESAccelerator\0',
            'The original AES class identity changed')
    require({meta, label} <= {target for _, target, kind in scan(donor.read(setup, 48), setup)[1] if kind == 'add'}
            and int.from_bytes(donor.read(setup + 40, 4), 'little') == (0x52800003 | (0x120 << 5)),
            'The original AES class registration changed')
    fixups = donor.fixups()
    original = [fixups.get(table + index * 8) for index in range(181)]
    require(all(original) and table + 8 * len(original) not in fixups, 'The original AES table changed')
    get_meta = original[7][0]
    require(meta in {target for _, target, kind in scan(donor.read(get_meta, 16), get_meta)[1] if kind == 'add'}
            and table - 16 in {target for _, target, kind in scan(donor.read(ctor, 56), ctor)[1] if kind == 'add'}
            and scan(donor.read(dtor, 8), dtor)[0][0][1] ==
                scan(donor.read(original[0][0], 8), original[0][0])[0][0][1],
            'Original AES structors or virtual class metadata changed')
    names = authenticated_vtable(obj, nm, '__ZTV9NativeAES', original)
    bindings = {'__ZN16IOAESAcceleratorC2EPK11OSMetaClass': ctor, '__ZN16IOAESAcceleratorD2Ev': dtor}
    for name, entry in zip(names, original):
        if name.startswith(('__ZN16IOAESAccelerator', '__ZNK16IOAESAccelerator')):
            require(entry[0] in functions and bindings.setdefault(name, entry[0]) == entry[0],
                    f'Unexpected AES dispatch binding for {name}')
    parent = '__ZN16IOAESAccelerator10gMetaClassE'
    imports = {name for name in symbols(nm, obj, '--undefined-only') if 'Accelerator' in name}
    require(imports == set(bindings) | {parent}, 'Unresolved or unqualified AES imports')
    board_prelink = tomllib.loads((ROOT / 'board.toml').read_text())['kernel']['prelink']
    native = Image((TREE / board_prelink.get('kernel', plan['kernel'])).read_bytes())
    slide = native.base - donor.base
    stubs = '.text\n.p2align 2\n'
    addresses = f'.globl {parent}\n.set {parent}, {meta + slide:#x}\n'
    for name, address in sorted(bindings.items()):
        stubs += f'.globl {name}\n{name}:\n bti c\n b {name}.original\n'
        addresses += f'.globl {name}.original\n.set {name}.original, {address + slide:#x}\n'
    toolchain = Path(os.environ.get('UNIXNU_TOOLCHAIN', ROOT / '.toolchains/xnu-linux'))
    clang = Path(os.environ.get('UNIXNU_CROSS_CLANG', toolchain / 'llvm/bin/clang'))
    objects = []
    for stem, code in (('aes-bindings', stubs), ('aes-addresses', addresses)):
        source, output = directory / f'{stem}.S', directory / f'{stem}.o'
        source.write_text(code)
        subprocess.run([clang, '-target', TRIPLE, '-c', source, '-o', output], check=True)
        objects.append(output)
    return objects, {'vtable_slots': len(names), 'instance_bytes': 0x120, 'original_calls': len(bindings)}


def prepare_archive(directory, policy_dir, profile):
    storage = TREE / 'refer/IOStorageFamily'
    storage_pin, = [source['commit'] for source in profile['source'] if source['name'] == 'IOStorageFamily']
    require(subprocess.check_output(['git', '-C', storage, 'rev-parse', 'HEAD'], text=True).strip() == storage_pin and
            not subprocess.check_output(['git', '-C', storage, 'status', '--porcelain', '--untracked-files=all']),
            'The iPadOS 27 build must use the clean, pinned IOStorageFamily source')
    headers = TREE / 'build/storage-abi'
    require(json.loads((headers / 'headers.json').read_text())['source_revision'] == storage_pin,
            'Regenerate XNU storage headers for the iPadOS 27 profile')
    refs = pinned_sources(('virtio_block_reference', 'verified_root_reference'))
    driver = refs['virtio_block_reference']
    virtio = directory / 'NativeVirtioBlock.cpp'
    shutil.copyfile(driver / virtio.name, virtio)
    subprocess.run(['patch', '--batch', '--forward', '--fuzz=0', '-p1', '-i', TRANSPORT_PATCH],
                   cwd=directory, check=True, capture_output=True)
    base = adopt_source_base(storage / 'IOBlockStorageDevice.cpp', directory)
    ram_source = CORE / 'drivers/RamBlock/NativeRamBlock.cpp'
    ram = directory / ram_source.name
    ram_text = ram_source.read_text()
    # This kernel keeps the loader's packed input reserved. The optional
    # board-specific page-release hook is unavailable in the Dodge profile.
    first = ram_text.index('  uint32_t release = 0;')
    last = ram_text.index('  memcpy(native_ram_block_seed_sha256', first)
    require('ml_static_mfree_prepare(' in ram_text[first:last], 'RamBlock release hook changed')
    ram.write_text(ram_text[:first] + ram_text[last:])
    include = directory / 'StorageInstanceSize.h'
    include.write_text('#include <IOKit/storage/IOBlockStorageDevice.h>\n'
                       f'static_assert(sizeof(IOBlockStorageDevice) == {BLOCK_STORAGE_BYTES});\n')
    cpp_flags = ['-I', str(driver), '-I', str(headers / 'include'), '-I', str(ram_source.parent), '-I', str(TREE / '.cache/xnu-work/osfmk'),
                 '-Wno-c99-designator', '-Wno-reorder-init-list', '-Wno-deprecated-enum-enum-conversion',
                 '-Wno-unnecessary-virtual-specifier', '-include', str(include)]
    policy_flags = ['-DNATIVE_VERIFIED_BLOCK=1', '-DNATIVE_VERIFIED_BLOCK_MULTI_POLICY=1',
                    '-DNATIVE_VERIFIED_BLOCK_VIRTIO_ONLY=1', '-DNATIVE_VERIFIED_POLICY_HANDOFF=1']
    anchor = bundle_policies(directory, policy_dir, profile)
    components = {name: component(name, revision) for name, revision in SECURITY_REVISIONS.items()}
    components['GopFramebuffer'] = component('GopFramebuffer', '2bb3503f')
    aes = components['SoftwareAES'][0] / 'NativeAES.cpp'
    key_store = components['AppleKeyStoreState'][0] / 'NativeKeyStoreEvents.cpp'
    gop_source = components['GopFramebuffer'][0] / 'NativeGOPPresenter.cpp'
    gop = directory / gop_source.name
    gop_text = gop_source.read_text()
    # The ramfb path owns GOP scanout directly. The Legacy GPU completion
    # hook and its enable switch belong to the original board's GPU adapter.
    gpu_mode = '    {unsigned v=0;PE_parse_boot_argn("fb-gpu",&v,sizeof v);gpuMode=(v==1);}'
    complete = 'native_legacy_gpu_complete(done.display,status);'
    abandon = 'native_legacy_gpu_complete(done.display,kIOReturnAborted);'
    require(all(gop_text.count(marker) == 1 for marker in (gpu_mode, complete, abandon)),
            'The upstream GOP GPU handoff hooks changed')
    gop.write_text(gop_text.replace(gpu_mode, '').replace(complete, '').replace(abandon, ''))
    component_flags = ['-I', str(TREE / '.cache/xnu-work/osfmk'),
                       '-Wno-c99-designator', '-Wno-reorder-init-list',
                       '-Wno-unnecessary-virtual-specifier', '-Wno-deprecated-enum-enum-conversion']
    jobs = [
        (base, CPP_RECIPE, cpp_flags + ['-Wno-deprecated-declarations']),
        (virtio, CPP_RECIPE, cpp_flags + policy_flags),
        (ram, CPP_RECIPE, cpp_flags +
         [f'-Dnative_ufs_store_{name}=dodge_qemu_store_{name}'
          for name in ('mode', 'open', 'read', 'write', 'write_cached', 'sync', 'gpt_check')]),
        (DRIVER / 'DodgeQemuRootPolicies.cpp', CPP_RECIPE, cpp_flags + policy_flags),
        (DRIVER / 'DodgeQemuSourceStorage.cpp', CPP_RECIPE, cpp_flags),
        (DRIVER / 'DodgeQemuStore.cpp', CPP_RECIPE, cpp_flags + ['-DDODGE_QEMU_STORE_SEED_BYTES=536870912']),
        (refs['verified_root_reference'] / 'src/verified_root.c', C_RECIPE, []),
        (refs['verified_root_reference'] / 'adapters/xnu_crypto.c', C_RECIPE, []),
        (anchor, C_RECIPE, []),
        (DRIVER / 'DodgeQemuServices.cpp', CPP_RECIPE, component_flags +
         ['-I', str(aes.parent), '-DNATIVE_AES_DARWIN26=1']),
        (aes, CPP_RECIPE, component_flags + ['-DNATIVE_AES_DARWIN26=1']),
        (key_store, CPP_RECIPE, component_flags),
        (gop, CPP_RECIPE, component_flags + ['-I', str(gop_source.parent)]),
        (ROOT / 'drivers/DodgeDisplay/DodgeQemuDesktop.cpp', CPP_RECIPE, component_flags),
        (DRIVER / 'DodgeQemuDataProbe.c', 'bsd/DEVELOPMENT/kern_exec.o.json', []),
    ]
    with ThreadPoolExecutor(max_workers=4) as compiler:
        objects = list(compiler.map(lambda job: compile_storage_object(*job, directory), jobs))

    base_object, transport = objects[:2]
    nm = llvm_tool('llvm-nm', 'llvm-nm-18', 'llvm-nm-14')
    imports = symbols(nm, transport, '--undefined-only')
    bindings = sorted(name for name in imports if name.startswith(
        ('__ZN20IOBlockStorageDevice', '__ZNK20IOBlockStorageDevice', '__ZTV20IOBlockStorageDevice')))
    require(len(bindings) == 11 and set(bindings) <= symbols(nm, base_object, '--defined-only') and
            '_native_ufs_block_authenticates' not in imports and
            {'_vr_open', '_vr_verify_block', '_vr_xnu_crypto'} <= imports,
            'The source base must define all 11 transport imports and retain VerifiedRoot')
    abi = compare_storage_vtable(transport, nm)
    objcopy = llvm_tool('llvm-objcopy', str(
        ROOT / '.toolchains/rust-gpu/lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-objcopy'))
    aes_object, = [obj for obj in objects if obj.stem == aes.stem]
    aes_objects, aes_abi = prepare_aes_bindings(directory, aes_object, nm, profile)
    for index, (source, _, _) in enumerate(jobs):
        if source in (base, virtio, ram, aes, key_store, gop):
            objects[index] = deferred_initializer(objects[index], source, nm, objcopy)
    objects.extend(aes_objects)
    archive = directory / 'libDodgeQemuStorage.a'
    subprocess.run([llvm_tool('llvm-ar', 'llvm-ar-18', 'llvm-ar-14'), 'rcsD', archive, *objects], check=True)
    return archive, {'result': 'PASS', 'target': TRIPLE, 'storage_source_revision': storage_pin,
                     'compiled_objects': [path.name for path in objects], 'archive': artifact(archive),
                     'original_iostoragefamily_imports': bindings, 'source_definitions_verified': len(bindings),
                     'original_abi': abi, 'aes_original_abi': aes_abi,
                     'component_sources': {name: head for name, (_, head) in components.items()},
                     'linked': False}


def rebuild_signature_objects(directory):
    xnu = TREE / '.cache/xnu-work'
    staged = directory / 'cs-lazy'
    patches = {name: (CS_PATCHES / f'{name}.patch').read_text() for name in CS_SERIES}
    files = {name for patch in patches.values() for name in re.findall(r'^--- a/(\S+)$', patch, re.M)}
    for name in files:
        target = staged / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(xnu / name, target)
    # The macOS hunk uses the preceding, macOS-only NX tail check as
    # context. Keep the iPadOS tail policy and apply the same hash lookup.
    lazy = patches['cshash-native4k-lazy']
    tail = ('@@ -6338,7 +6786,16 @@\n'
            ' \t\t\t\t\t*tainted = CS_VALIDATE_NX;\n'
            ' \t\t\t\t\treturn TRUE;\n'
            ' \t\t\t\t}\n')
    require(lazy.count(tail) == 1, 'The upstream lazy hash context changed')
    patches['cshash-native4k-lazy'] = lazy.replace(tail, '@@ -6341,4 +6789,13 @@\n')
    for name, patch in patches.items():
        result = subprocess.run(['patch', '--batch', '--forward', '--fuzz=0', '-p1'],
                                cwd=staged, input=patch, capture_output=True, text=True)
        require(result.returncode == 0, f'{name}: {result.stdout}{result.stderr}')
    sources = {
        'bsd/kern/ubc_subr.c': 'bsd/DEVELOPMENT/ubc_subr.o',
        'bsd/kern/mach_loader.c': 'bsd/DEVELOPMENT/mach_loader.o',
        'osfmk/vm/vm_fault.c': 'osfmk/DEVELOPMENT/vm_fault.o',
    }

    def compile_one(item):
        source, obj = item
        path = compile_storage_object(staged / source, obj + '.json',
                                      ['-iquote', str((xnu / source).parent)], directory,
                                      kernel_source=True, headers=(staged / 'bsd', staged / 'osfmk'))
        return str(OBJECTS / obj), str(path)

    with ThreadPoolExecutor(max_workers=4) as compiler:
        return dict(compiler.map(compile_one, sources.items()))


def rebuild_boot_objects(directory, profile, data_uuid):
    xnu = TREE / '.cache/xnu-work'
    root = profile['root']
    sources = [
        ('bsd/kern/bsd_init.c', 'bsd/DEVELOPMENT/bsd_init.o', {
            'XNU_OWNER_ROOT_AUDIT': 1, 'XNU_OWNER_ROOT_TRUST': 1,
        }),
        ('bsd/kern/kern_exec.c', 'bsd/DEVELOPMENT/kern_exec.o', {
            'XNU_OWNER_CACHE_MOUNT': 1, 'XNU_OWNER_CACHE_STARTUP': 1, 'XNU_OWNER_BOOT_MANIFEST': 1,
            'XNU_OWNER_DATA_MOUNT': 1, 'XNU_NATIVE_RAM_BLOCK': 1, 'XNU_OWNER_UNION_SYSTEMOS': 1,
            'XNU_OWNER_ROOT_VOLUME_UUID': json.dumps(root['os_volume_uuid']),
            'XNU_OWNER_CACHE_VOLUME_UUID': json.dumps(root['systemos_volume_uuid']),
            'XNU_OWNER_DATA_VOLUME_UUID': json.dumps(data_uuid.upper()),
            'native_ram_block_volume_seed': 'dodge_qemu_persistent_volume_seed',
        }),
        ('iokit/bsddev/IOKitBSDInit.cpp', 'iokit/DEVELOPMENT/IOKitBSDInit.cpo', {
            'XNU_OWNER_BOOT_MANIFEST': 1,
        }),
    ]
    replacements = {}
    for relative, obj, macros in sources:
        original = xnu / relative
        local = directory / original.name
        source = original.read_text()
        if original.name == 'bsd_init.c':
            hook = '\tvfsinit();\n'
            require(source.count(hook) == 1, 'The upstream source storage startup site changed')
            source = source.replace(hook, hook + '\textern void dodge_qemu_source_storage_start(void);\n'
                                    '\tdodge_qemu_source_storage_start();\n')
        if original.name == 'kern_exec.c':
            hook = '\tif (!error) native_owner_data_stage = 4;\n'
            require(source.count(hook) == 1, 'The upstream Data mount checkpoint changed')
            source = source.replace(hook, hook + '\textern int dodge_qemu_data_probe(vnode_t);\n'
                                    '\tif (!error) error = dodge_qemu_data_probe(data_root);\n')
        if original.name == 'IOKitBSDInit.cpp':
            collision = '\t\tchosen->release();\n\t\tnative_owner_boot_manifest_status = 3;'
            require(source.count(collision) == 1, 'The upstream manifest collision check changed')
            source = source.replace(collision, '\t\tuint8_t actual[48];\n'
                                    '\t\textern bool dodge_qemu_record_owner_root_boot_set(IORegistryEntry *, '
                                    'const uint8_t *, uint8_t *);\n'
                                    '\t\tconst bool verified = dodge_qemu_record_owner_root_boot_set(chosen, digest, actual);\n'
                                    '\t\tchosen->release();\n'
                                    '\t\tif (verified) {\n'
                                    '\t\t\tmemcpy(native_owner_boot_manifest_hash, actual, sizeof(actual));\n'
                                    '\t\t\tnative_owner_boot_manifest_status = 0;\n'
                                    '\t\t\treturn 1;\n'
                                    '\t\t}\n'
                                    '\t\tnative_owner_boot_manifest_status = 3;')
        local.write_text(source)
        # Replace the compile record's definitions in place. The generated
        # baseline header has no Data UUID because this is a separate kernel.
        flags = ['-iquote', str(original.parent)]
        for name, value in macros.items():
            flags.extend([f'-U{name}', f'-D{name}={value}'])
        replacements[str(OBJECTS / obj)] = str(compile_storage_object(local, obj + '.json', flags, directory, kernel_source=True))
    return replacements


def link_native(directory, archive, replacements, armcpu):
    toolchain = Path(os.environ.get('UNIXNU_TOOLCHAIN', ROOT / '.toolchains/xnu-linux'))
    compiler = Path(os.environ.get('UNIXNU_CROSS_CLANG', toolchain / 'llvm/bin/clang'))
    linker = toolchain / 'CommandLineTools/usr/bin/ld'
    kernel = 'mach.development.bcm2837'
    records = OBJECTS / f'{kernel}.link'
    arguments = shlex.split((records / f'{kernel}.linkarguments').read_text())
    # This argument belongs to the optional static kernel-collection link.
    arguments.remove('-Wl,-rename_segment,__LASTDATA_CONST,__LAST')
    archives = shlex.split((records / f'{kernel}.linkarchives').read_text())
    armcpu_argument = f'-Wl,-force_load,{TREE / "build/armcpu/libArmCpu.a"}'
    require(archives.count(armcpu_argument) == 1, 'Expected one baseline ArmCpu archive')
    archives[archives.index(armcpu_argument)] = f'-Wl,-force_load,{armcpu}'
    filelist = directory / 'link.filelist'
    baseline = (OBJECTS / 'link.filelist').read_text().splitlines()
    require(all(baseline.count(source) == 1 for source in replacements), 'Cannot replace a unique XNU object')
    filelist.write_text('\n'.join(replacements.get(line, line) for line in baseline) + '\n')
    output = directory / 'mach.qemu-storage'
    command = [compiler, '-target', TRIPLE, f'--ld-path={linker}', *arguments,
               '-Wl,-add_split_seg_info', '-Wl,-kernel',
               f'-Wl,-alias_list,{OBJECTS / "all-alias.exp"}',
               f'-Wl,-sectcreate,__LINKINFO,__symbolsets,{OBJECTS / "symbolsets.plist"}',
               '-Wl,-segprot,__LINKINFO,r--,r--',
               '-filelist', filelist, 'lastkerneldataconst.o', 'lastkernelconstructor.o', 'nonlto.o', 'version.o',
               *archives, f'-Wl,-force_load,{archive}', '-o', output]
    (directory / 'link.command.json').write_text(json.dumps(list(map(str, command)), indent=2) + '\n')
    log = directory / 'link.log'
    with log.open('w') as stream:
        result = subprocess.run(command, cwd=OBJECTS, stdout=stream, stderr=stream)
    require(result.returncode == 0, log.read_text(errors='replace')[-8000:])
    subprocess.run([sys.executable, CORE / 'scripts/seal-source-crypto-kernel.py', output],
                   env={**os.environ, 'UNIXNU_XNU_ARCH': 'arm64e', 'UNIXNU_IOS_VERSION': '27.0'}, check=True)
    return output


def prelink(directory, native, profile, *, tool=None):
    plan = profile['kernel']['prelink']
    policy = json.loads((CORE / plan['regression_policy']).read_text())
    donor = IPSW / 'kernelcache.decompressed'
    require(sha256_file(donor) == plan['kernelcache_sha256'] == policy['kernelcache_sha256'],
            'Prelink donor does not match the iPadOS 27 policy')
    inactive = tomllib.loads((ROOT / 'board.toml').read_text())['kernel']['prelink']['inactive_original_branches']
    kernel = directory / 'kernel.macho'
    with tempfile.TemporaryDirectory(dir=directory, prefix='prelink-') as staging:
        candidate = Path(staging) / kernel.name
        args = [sys.executable, tool or TREE / plan['tool'], '--kernel', native, '--prelinked', donor,
                f'--slide={plan["slide"]}', '--early-security-init', plan['early_security_init'],
                *plan['extra_args'], '--output', candidate]
        for root in plan['roots']:
            args += ['--root', root]
        log = directory / 'prelink.log'
        with log.open('w') as stream:
            result = subprocess.run(args, cwd=TREE, stdout=stream, stderr=stream)
        require(result.returncode == 0, log.read_text(errors='replace')[-6000:])
        record = json.loads(candidate.with_suffix('.json').read_text())
        (directory / 'prelink-audit.json').write_text(json.dumps(record, indent=2) + '\n')
        check_prelink_regressions(record, policy, inactive)
        image = check_fileset(candidate.read_bytes())
        require({'com.apple.iokit.IOStorageFamily', 'com.apple.filesystems.apfs'} <= image.entries.keys(),
                'Original IOStorageFamily or APFS missing from the emitted Fileset')
        record.update(output=str(kernel), map=str(kernel.with_suffix('.map.json')))
        (directory / 'kernel.json').write_text(json.dumps(record, indent=2) + '\n')
        candidate.with_suffix('.map.json').replace(kernel.with_suffix('.map.json'))
        candidate.replace(kernel)
    return kernel, site_counts(record, policy)


def prepare_qemu_armcpu(directory, *, shared=False):
    # The architectural CPU controller services the boot CPU's IOCPU vector.
    # ArmCpu installs the other vectors directly on their PSCI-started cores.
    # Waiting for those cores in registerInterrupt deadlocks before CPU_ON.
    source = TREE / 'drivers/ArmCpu/ArmCpu.cpp'
    local = directory / source.name
    text = source.read_text()
    count = 'unsigned cpuCount = static_cast<unsigned> (ml_get_max_cpu_number ()) + 1;'
    base = 'static const uint32_t kIpiSpiBase = 1008;'
    gic = '  gGicShared = 1;'
    publication = '  registerService ();\n  startSecondary ();'
    started = '  processor_start (self->machProcessor);'
    unused = ('static IOCPUInterruptController *gController = nullptr;\n', '  gController = controller;\n')
    require(all(text.count(site) == 1 for site in (count, base, gic, publication, started, *unused)),
            'Pinned ArmCpu initialization changed')
    for site in unused:
        text = text.replace(site, '')
    # QEMU virt uses INTIDs 272–279, above its assigned board interrupts.
    # A shared kernel selects the range from the GIC distributor address.
    if shared:
        physical = '  OSSharedPtr<IOMemoryDescriptor> distMemory (IOMemoryDescriptor::withPhysicalAddress ('
        register = ('  setCPUNumber (info.log_id);\n'
                    '  armcpu_smp_step[logicalId] = 2;\n'
                    '  setCPUState (kIOCPUStateUninitalized);\n')
        finish = ('  __atomic_fetch_or (&gCoreSeen, 1U << (logicalId & 7), __ATOMIC_RELEASE);\n'
                  '  perfmon_interrupt_handler_func pmi = nullptr;\n'
                  '  kern_return_t status = ml_processor_register (&info, &machProcessor, &ipi_handler, &pmi);\n'
                  '  if (status != KERN_SUCCESS) { armcpu_smp_fail[logicalId] = 4; return false; }\n')
        start_step = '  armcpu_smp_step[self->logicalId] = 3;'
        require(all(text.count(site) == 1 for site in (physical, register, finish, start_step)),
                'Pinned ArmCpu GIC or secondary registration changed')
        text = text.replace(physical, '  if (bus[1] + regions[0] - bus[0] == 0x08000000) { kIpiSpiBase = 272; }\n'
                            + physical)
        # XNU may start the CPU during registration. Publish the initial CPU
        # state before that call and never overwrite the new core's progress.
        text = text.replace(register, '').replace(finish, register + finish)
        text = text.replace(start_step, '  uint32_t registered = 2;\n'
                            '  __atomic_compare_exchange_n (&armcpu_smp_step[self->logicalId], &registered, 3,\n'
                            '                               false, __ATOMIC_RELAXED, __ATOMIC_RELAXED);')
        started_replacement = ('  if (self->getCPUState () != kIOCPUStateRunning) {\n'
                               '    processor_start (self->machProcessor);\n'
                               '  }')
    else:
        started_replacement = started
    local.write_text(text.replace(count, 'unsigned cpuCount = 1;')
                     .replace(base, 'static uint32_t kIpiSpiBase = 1008;' if shared else
                              'static const uint32_t kIpiSpiBase = 272;')
                     .replace(publication, '  startSecondary ();')
                     .replace(started, started_replacement +
                              '\n  if (self->getCPUState () == kIOCPUStateRunning) { self->registerService (); }')
                     .replace('armcpu_smp_running = armcpu_smp_running + 1;',
                              '__atomic_add_fetch (&armcpu_smp_running, 1, __ATOMIC_RELEASE);')
                     .replace('(mpidr & 0xffff) != (affinity & 0xffff)',
                              '(mpidr & 0xff00ffffffULL) != (affinity & 0xff00ffffffULL)')
                     .replace(gic, '  if (gSpiIpi && ((read32 (dist, 4) & 31) + 1) * 32 < kIpiSpiBase + 8) {\n'
                              '    panic ("ArmCpu: GIC does not implement the reserved IPI interrupts");\n'
                              '  }\n' + gic))
    flags = ['-I', str(source.parent), '-I', str(TREE / '.cache/xnu-work/osfmk'), '-DARMCPU_PLATFORM_SLEEP=0',
             '-Wno-c99-designator', '-Wno-reorder-init-list',
             '-Wno-deprecated-enum-enum-conversion', '-Wno-unnecessary-virtual-specifier']
    obj = compile_storage_object(local, CPP_RECIPE, flags, directory)
    archive = directory / 'libArmCpuQemu.a'
    subprocess.run([llvm_tool('llvm-ar', 'llvm-ar-18', 'llvm-ar-14'), 'rcsD', archive, obj], check=True)
    return archive


def build_kernel(directory, policy_dir, data_uuid):
    directory.mkdir(parents=True, exist_ok=True)
    profile = tomllib.loads(OS_PROFILE.read_text())
    archive, report = prepare_archive(directory, policy_dir, profile)
    (directory / 'build-report.json').write_text(json.dumps(report, indent=2) + '\n')
    replacements = rebuild_boot_objects(directory, profile, data_uuid)
    replacements.update(rebuild_signature_objects(directory))
    native = link_native(directory, archive, replacements, prepare_qemu_armcpu(directory))
    report.update(linked=True, native_kernel=artifact(native))
    (directory / 'build-report.json').write_text(json.dumps(report, indent=2) + '\n')
    kernel, counts = prelink(directory, native, profile)
    report.update(kernel=artifact(kernel), **counts)
    (directory / 'build-report.json').write_text(json.dumps(report, indent=2) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--policy-dir', type=Path, required=True)
    parser.add_argument('--data-uuid', type=uuid.UUID, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = build_kernel(args.output.resolve(), args.policy_dir.resolve(), str(args.data_uuid))
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
