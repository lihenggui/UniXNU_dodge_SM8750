#!/usr/bin/env python3
"""Build and verify the Dodge iPadOS 27 kernel with all 17 driver archives."""

import argparse
from collections import Counter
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
import time
import tomllib

import build_dodge_power as power
import build_dodge_adt27 as adt
import build_dodge_qemu_storage as storage
import build_ipados27_payload as payload
import check_qemu_ipados27_entry as qemu
from check_qemu_ipados27_storage_userspace import prepare_policies
from image4_boot_policy import encode_tree, prepare_policy
from prepare_device_tree import parse_adt
from qemu_entry_observer import registered_policies
from unixnu.util import Error, sha256_file
from validate_ipados27_kernel import (CORE, PROFILE, ROOT, Image, artifact, check_fileset,
                                     read_image, require)

OUT = ROOT / 'build/ipados27-production-kernel'
REPORT = ROOT / 'reports/public/ipados27-production-kernel-integration.json'
GLUE = ROOT / 'drivers/DodgeBoardGlue27'
DRIVERS = (
    ('Sm8750Platform', 'sm8750-platform', 'sm8750_platform'),
    ('Ufs', 'dodge-ufs', 'dodge_ufs'),
    ('Power', 'dodge-power', 'dodge_power'),
    *((name, f'dodge-{slug}', 'dodge_' + slug.replace('-', '_') + '27') for name, slug in (
        ('Security27', 'security'), ('Display27', 'display'), ('Gpu27', 'gpu'),
        ('Video27', 'video'), ('Input27', 'input'), ('HapticsIr27', 'haptics-ir'),
        ('Usb27', 'usb'), ('Wifi27', 'wifi'), ('Bluetooth27', 'bluetooth'),
        ('Baseband27', 'baseband'), ('Audio27', 'audio'), ('Sensors27', 'sensors'),
        ('Camera27', 'camera'), ('NfcFp27', 'nfc-fp'),
    )),
)
JOB_COUNT = 4
COUNT = 17
ALL_SUBSYSTEMS = (1 << COUNT) - 1
INIT = '_dodge_board_glue27_init'
PROOF = '_dodge_board_glue27_boot_proof'
WIFI_CHECKPOINT = '_dodge_wifi_control27_checkpoint'
WIFI_RESULT = '_dodge_wifi_control27_result'
SUMMARY = 'DodgeBoardGlue27: 17/17 subsystems registered; hardware=absent (QEMU/virt graceful skip)'
DISABLED = 'DodgeBoardGlue27: 17/17 subsystems registered; probes disabled'
UFS_BLOCKED = 'DodgeBoardGlue27: internal UFS probe blocked by dodge-ufs-block=1'
PRELINK = 'mach.development.bcm2837'
HEADERS = storage.OBJECTS.parent / 'EXPORT_HDRS'
GPU_ABI = CORE / 'drivers/Adreno740'
WIFI_ABI = ROOT / 'sources/refs/Ath12kWifi'
SERVICES = ('Audio', 'Wifi', 'Bluetooth', 'Gpu', 'Security', 'NfcFp')
USER_CLIENT_CLASSES = tuple(
    [f'Dodge{name}Service27' for name in SERVICES] +
    [f'Dodge{name}UserClient27' for name in SERVICES[:4]] +
    ['DodgeAudio27', 'DodgeBluetooth27', 'NativeAdrenoGpuPublished'])


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2) + '\n')


def archive_records():
    records = {}
    for name, slug, script in DRIVERS:
        path = ROOT / f'build/ipados27-{slug}/libDodge{name}.a'
        verification = ROOT / f'reports/public/ipados27-{slug}.json'

        def verified():
            if not path.is_file() or not verification.is_file():
                return False
            record = json.loads(verification.read_text())
            info = record['archive']
            digest = info['sha256'] if isinstance(info, dict) else record['archive_sha256']
            if record.get('result', record.get('status')) != 'PASS' or sha256_file(path) != digest:
                return False
            for relative, expected in record.get('source_sha256', {}).items():
                source = ROOT / relative
                if not source.is_file() or sha256_file(source) != expected:
                    return False
            return True

        if not verified():
            executable = ROOT / f'scripts/build_{script}.py'
            if not executable.is_file():
                executable = ROOT / f'scripts/build_{script.removesuffix("27")}.py'
            run(sys.executable, executable, cwd=ROOT)
            require(verified(), f'{path.name} failed its build report digest check')
        records[name] = path
    require(len(records) == COUNT, 'Expected 17 Dodge hardware archives')
    return records


def verify_archive(ar, archive):
    members = run(ar, 't', archive, capture_output=True, text=True).stdout.splitlines()
    require(members and len(members) == len(set(members)), f'Invalid members in {archive.name}')
    for member in members:
        data = run(ar, 'p', archive, member, capture_output=True).stdout
        power.verify_macho(data)
    return members


def compile_glue(directory, ar, board):
    require((HEADERS / 'iokit/IOKit/IOService.h').is_file(), 'XNU EXPORT_HDRS are required')
    # The HAL wire header only uses stdint's global types. XNU's freestanding
    # C++ build has no libc++ headers in its include path.
    headers = directory / 'glue-headers'
    headers.mkdir()
    (headers / 'cstdint').write_text('#include <stdint.h>\n')
    nodes = adt.parse_adt(board)
    layout = [nodes[f'/{adt.CONTAINER}/{name}'].properties for name, _, _ in DRIVERS]

    def digest(data):
        return '{' + ', '.join(map(str, hashlib.sha256(data).digest())) + '}'

    def resource_record(properties):
        resources = [properties.get(key, b'') for key in ('reg', 'interrupts', 'smmu-stream')]
        return '    {' + ', '.join([*(str(len(value)) for value in resources), digest(b''.join(resources))]) + '}'

    sizes = ',\n'.join(map(resource_record, layout))
    cpus = [struct.unpack('<I', nodes[f'/cpus/cpu{index}'].properties['reg'])[0] for index in range(8)]
    (headers / 'DodgeAdtAuditInput27.h').write_text(
        f'constexpr unsigned DodgeAdtAuditBytes = {len(board)};\n'
        f'constexpr unsigned char DodgeAdtAuditSha256[] = {digest(board)};\n'
        'constexpr uint32_t DodgeAdtAuditCpuAffinities[] = {' + ', '.join(map(hex, cpus)) + '};\n'
        'constexpr struct { unsigned reg, interrupts, streams; unsigned char sha256[32]; } '
        'DodgeAdtAuditLayout[] = {\n'
        f'{sizes}\n}};\n')
    wifi_include = WIFI_ABI / 'include'
    wifi_codec = WIFI_ABI / 'src/nw_control_wire.c'
    wifi_report = json.loads((ROOT / 'reports/public/ipados27-dodge-wifi.json').read_text())
    expected = wifi_report['references']['sources_sha256']
    for path in (wifi_include / 'nw_control.h', wifi_codec):
        require(sha256_file(path) == expected[f'Ath12kWifi/{path.name}'], 'Pinned Wi-Fi wire source changed')
    flags = ['-std=c++17', '-mgeneral-regs-only', '-Wframe-larger-than=3072',
             '-Wno-unnecessary-virtual-specifier', '-Wno-c99-designator', '-Wno-reorder-init-list',
             '-I', str(CORE / 'drivers/QcomGeniSpi'),
             '-I', str(headers), '-I', str(wifi_include), '-I', str(GPU_ABI)]
    sources = sorted(GLUE.glob('*.cpp'))
    with ThreadPoolExecutor(max_workers=JOB_COUNT) as jobs:
        objects = list(jobs.map(lambda source: storage.compile_storage_object(
            source, storage.CPP_RECIPE, flags, directory), sources))
    archive = directory / 'libDodgeBoardGlue27.a'
    run(ar, 'rcsD', archive, *objects)
    verify_archive(ar, archive)

    host_flags = ['-Wall', '-Wextra', '-Werror', '-O1', '-g', '-fno-omit-frame-pointer', '-fno-pie',
                  '-fno-sanitize-recover=all', '-fsanitize=address,undefined']
    codec = directory / 'host-nw-control.o'
    run('clang-14', '-std=c11', *host_flags, '-I', wifi_include, '-c', wifi_codec, '-o', codec)
    cases = (
        ('DodgeBoardGlue27Test', 'DodgeBoardRegistry27', 'board registry', []),
        ('DodgeUserClients27Test', 'DodgeUserClients27', 'Dodge user-client', [codec]),
    )
    for test_name, source, label, extras in cases:
        host = directory / test_name
        run('clang++-14', '-std=c++17', *host_flags, '-no-pie', '-I', wifi_include, '-I', GPU_ABI,
            ROOT / f'tests/{test_name}.cpp', GLUE / f'{source}.cpp', *extras, '-o', host)
        test = run(host, capture_output=True, text=True, env={**os.environ,
                   'ASAN_OPTIONS': 'halt_on_error=1:detect_leaks=1', 'UBSAN_OPTIONS': 'halt_on_error=1'})
        suites = 6 if source == 'DodgeBoardRegistry27' else 5
        require(test.stdout.strip() == f'PASS {suites} {label} suites' and not test.stderr,
                f'{test_name} did not complete cleanly')
    return archive, {'result': 'PASS', 'board_registry_suites': 6, 'user_client_suites': 5,
                     'sanitizers': ['address', 'undefined', 'leak'], 'model_virtual_mmio_touches': 0}


def stage_power(directory, ar, nm, archive, members):
    if '___cxa_atexit' not in storage.symbols(nm, archive, '--undefined-only'):
        return archive
    # Keep the battery IOService metaclass initializer. The standalone member's
    # userspace atexit registration has no XNU counterpart for static classes.
    driver = ROOT / 'drivers/DodgePower'
    recipe_cwd, flags, native = power.recipe_flags()
    member = 'DodgeBatteryCharger.o'
    require(member in members, f'Missing {member} in the verified power archive')
    staged = directory / 'power'
    staged.mkdir()
    obj = staged / member
    run(ROOT / '.toolchains/xnu-linux/llvm/bin/clang', '-target', storage.TRIPLE,
        '-std=c++17', '-ffreestanding', '-mkernel', '-fapple-kext',
        '-fptrauth-function-pointer-type-discrimination', '-nostdlibinc',
        '-fc++-static-destructors=none', '-mgeneral-regs-only', '-O2', '-Wall', '-Wextra', '-Werror',
        '-DDODGE_POWER_XNU', '-I', driver, '-I', power.ARMCPU, *flags, '-isystem',
        native / '.cache/fakeroot/System/Library/Frameworks/Kernel.framework/Versions/A/PrivateHeaders',
        '-c', driver / 'DodgeBatteryCharger.cpp', '-o', obj, cwd=recipe_cwd)
    require('___cxa_atexit' not in storage.symbols(nm, obj, '--undefined-only'),
            'Power metaclass still depends on userspace atexit')
    original = staged / 'original.o'
    original.write_bytes(run(ar, 'p', archive, member, capture_output=True).stdout)

    def exports(path):
        listing = run(nm, '--extern-only', '--defined-only', '--just-symbol-name',
                      path, capture_output=True, text=True).stdout
        return set(listing.splitlines())

    require(exports(obj) == exports(original), 'Power member changed its externally visible definitions')
    link_archive = staged / archive.name
    shutil.copyfile(archive, link_archive)
    run(ar, 'rD', link_archive, obj)
    require(verify_archive(ar, link_archive) == members, 'Power archive membership changed')
    return link_archive


def compile_boot_hook(directory):
    original = storage.TREE / '.cache/xnu-work/iokit/Kernel/IOStartIOKit.cpp'
    text = original.read_text()
    # Run after the stock prelink/security startup and before BSD bootstrap.
    site = ('\t\tIOService::getServiceRoot()->adjustBusy(1);\n'
            '\t}\n#endif\n}')
    require(text.count(site) == 1, 'XNU StartIOKitMatching hook site changed')
    source = directory / original.name
    source.write_text(text.replace(site, site[:-1] + '\tdodge_board_glue27_init();\n}')
                      .replace('extern "C" {\nvoid InitIOKit',
                               'extern "C" {\nvoid dodge_board_glue27_init(void);\nvoid InitIOKit', 1))
    return storage.compile_storage_object(source, 'iokit/DEVELOPMENT/IOStartIOKit.cpo.json',
                                          ['-iquote', str(original.parent)], directory, kernel_source=True)


def compile_wifi_hook(directory):
    original = storage.TREE / '.cache/xnu-work/bsd/kern/bsd_init.c'
    text = original.read_text()
    site = '\tdomaininit();\n'
    require(text.count(site) == 1, 'XNU BSD domain initialization hook site changed')
    source = directory / original.name
    source.write_text(text.replace(site, site + '\tdodge_wifi_control27_init();\n'
                                   '\tdodge_wifi_control27_checkpoint();\n', 1).replace(
        '#include <sys/protosw.h>', 'extern void dodge_wifi_control27_init(void);\n'
        'extern void dodge_wifi_control27_checkpoint(void);\n#include <sys/protosw.h>', 1))
    return storage.compile_storage_object(source, 'bsd/DEVELOPMENT/bsd_init.o.json',
                                          ['-iquote', str(original.parent)], directory, kernel_source=True)


def compile_graphics_probe(directory):
    original = storage.TREE / '.cache/xnu-work/iokit/Kernel/IOUserClient.cpp'
    text = original.read_text()
    site = 'if (native_mobile_graphics_client_init) {'
    require(text.count(site) == 1, 'XNU mobile graphics ABI probe changed')
    replacement = ('// The modern externalMethod requires a provider-owned framebuffer connection.\n'
                   '\t\t// This offline probe only allocates a standalone metaclass instance.\n'
                   '\t\tif (native_mobile_graphics_client_init && !OSDynamicCast(IOUserClient2022, client)) {')
    source = directory / original.name
    source.write_text(text.replace(site, replacement))
    return storage.compile_storage_object(source, 'iokit/DEVELOPMENT/IOUserClient.cpo.json',
                                          ['-iquote', str(original.parent)], directory, kernel_source=True)


def link_kernel(directory, archives, *, armcpu=None, extra_objects=()):
    objdir = storage.OBJECTS
    records = objdir / (PRELINK + '.link')
    arguments = shlex.split((records / (PRELINK + '.linkarguments')).read_text())
    arguments.remove('-Wl,-rename_segment,__LASTDATA_CONST,__LAST')
    base_archives = shlex.split((records / (PRELINK + '.linkarchives')).read_text())
    if armcpu is not None:
        original = f'-Wl,-force_load,{storage.TREE / "build/armcpu/libArmCpu.a"}'
        require(base_archives.count(original) == 1, 'Expected one baseline ArmCpu archive')
        base_archives[base_archives.index(original)] = f'-Wl,-force_load,{armcpu}'
    lines = (objdir / 'link.filelist').read_text().splitlines()
    for original, rebuild in (('iokit/DEVELOPMENT/IOStartIOKit.cpo', compile_boot_hook),
                              ('bsd/DEVELOPMENT/bsd_init.o', compile_wifi_hook),
                              ('iokit/DEVELOPMENT/IOUserClient.cpo', compile_graphics_probe)):
        site = str(objdir / original)
        require(lines.count(site) == 1, f'Expected one XNU {Path(site).name} object')
        lines[lines.index(site)] = str(rebuild(directory))
    filelist = directory / 'link.filelist'
    filelist.write_text('\n'.join(lines) + '\n')
    toolchain = Path(os.environ.get('UNIXNU_TOOLCHAIN', ROOT / '.toolchains/xnu-linux'))
    compiler = Path(os.environ.get('UNIXNU_CROSS_CLANG', toolchain / 'llvm/bin/clang'))
    native = directory / 'kernel.native'
    command = [compiler, '-target', storage.TRIPLE, f'--ld-path={toolchain / "CommandLineTools/usr/bin/ld"}',
               *arguments, '-Wl,-add_split_seg_info', '-Wl,-kernel',
               f'-Wl,-alias_list,{objdir / "all-alias.exp"}',
               f'-Wl,-sectcreate,__LINKINFO,__symbolsets,{objdir / "symbolsets.plist"}',
               '-Wl,-segprot,__LINKINFO,r--,r--', '-filelist', filelist,
               'lastkerneldataconst.o', 'lastkernelconstructor.o', 'nonlto.o', 'version.o',
               *base_archives, *(f'-Wl,-force_load,{archive}' for archive in archives), *extra_objects, '-o', native]
    write_json(directory / 'link.command.json', list(map(str, command)))
    with (directory / 'link.log').open('w') as log:
        run(*command, cwd=objdir, stdout=log, stderr=log)
    run(sys.executable, CORE / 'scripts/seal-source-crypto-kernel.py', native,
        env={**os.environ, 'UNIXNU_XNU_ARCH': 'arm64e', 'UNIXNU_IOS_VERSION': '27.0'})
    return native


def names_in(image):
    return {name: address for address, names in image.symbols().items() for name in names}


def audit_symbols(directory, nm, native, kernel, archives, glue):
    undef = storage.symbols(nm, native, '--undefined-only')
    require(not undef, f'Native kernel has undefined symbols: {sorted(undef)}')
    raw = native.read_bytes()
    native_image = read_image(raw, 2, 'native kernel')
    raw = kernel.read_bytes()
    fileset = check_fileset(raw)
    embedded = Image(raw, fileset.entries['com.apple.kernel'][1])
    native_names = names_in(native_image)
    names = names_in(embedded)
    native_symbols = storage.symbols(nm, native, '--defined-only')
    # llvm-nm 14 does not read MH_FILESET. Present the unmodified kernel
    # member header at offset zero. Its symbol-table offsets are absolute.
    size = 32 + struct.unpack_from('<I', raw, embedded.at + 20)[0]
    nm_view = directory / 'fileset-symbol-view.macho'
    with nm_view.open('wb') as stream:
        stream.write(raw[embedded.at:embedded.at + size])
        stream.write(memoryview(raw)[size:])
    try:
        fileset_symbols = storage.symbols(nm, nm_view, '--defined-only')
    finally:
        nm_view.unlink()
    references = storage.symbols(nm, directory / 'DodgeBoardDrivers27.o', '--undefined-only')
    evidence = {}
    for name, archive in archives.items():
        symbols = storage.symbols(nm, archive, '--defined-only')
        # The proof symbols are called by the actual runtime cold probes.
        called = sorted(symbols & references)
        require(called, f'Board glue has no live reference into {archive.name}')
        require(set(called) <= native_symbols & native_names.keys() & names.keys() & fileset_symbols,
                f'{archive.name} lost live symbols during linking or Fileset emission')
        evidence[name] = [{'symbol': symbol, 'native_vmaddr': hex(native_names[symbol]),
                           'fileset_vmaddr': hex(names[symbol])} for symbol in called]
    needed = {INIT, PROOF, WIFI_CHECKPOINT, WIFI_RESULT}
    glue_symbols = storage.symbols(nm, glue, '--defined-only')
    linked = glue_symbols & native_symbols & names.keys() & fileset_symbols
    require(needed <= linked,
            'DodgeBoardGlue27 entry or telemetry was lost')
    classes = {}
    for name in USER_CLIENT_CLASSES:
        vtable = f'__ZTV{len(name)}{name}'
        require(vtable in linked, f'Missing linked IOKit vtable for {name}')
        classes[name] = {'symbol': vtable, 'fileset_vmaddr': hex(names[vtable])}
    return names, {'drivers': evidence, 'board_glue': sorted(needed),
                   'user_client_classes': classes, 'fileset_symbol_tool': Path(nm).name,
                   'native_undefined_symbols': len(undef), 'duplicate_symbol_errors': 0,
                   'fileset_entries': len(fileset.entries)}


def build_payload(kernel, directory, board, seed, *, gpu_addon=None, trust_cache=None):
    firmware = json.loads(payload.FIRMWARE_REPORT.read_text())
    lock = json.loads((ROOT / 'upstream.lock.json').read_text())
    require(firmware['returncode'] == 0 and firmware['parallel_jobs_confirmed'] and
            firmware['darwinboot_revision'] == lock['darwinboot']['revision'] and
            firmware['memory_patch_sha256'] == lock['memory_patch']['sha256'],
            'A verified Dodge UEFI build is required')
    fd_record, = [item for item in firmware['artifacts'] if item['path'].endswith('.fd')]
    fd = ROOT / fd_record['path']
    require(artifact(fd) == {key: fd_record[key] for key in ('bytes', 'sha256')},
            'Validated Dodge firmware has changed')
    for name in ('UniXNU', 'DarwinBoot'):
        image, = [item for item in firmware['embedded_modules'] if item['name'] == name]
        require(artifact(qemu.EFI / (name + '.efi')) == {key: image[key] for key in ('bytes', 'sha256')},
                f'Validated {name} EFI module has changed')
    capacities = json.loads((ROOT / 'hardware/dodge-boot-storage.json').read_text())['boot_partitions']
    board_cfg = tomllib.loads((ROOT / 'board.toml').read_text())
    require(capacities == {'boot_a': payload.SLOT_BYTES, 'boot_b': payload.SLOT_BYTES} and
            board_cfg['bootimg']['max_image_bytes'] == payload.SLOT_BYTES, 'Dodge boot slot capacity changed')
    package = directory / 'payload'
    package.mkdir()
    env = dict(os.environ, UNIXNU_UNIQUE_CHIP_ID=seed)
    env['PATH'] = os.pathsep.join([str(payload.UEFI / 'Mu_Basecore/BaseTools/Source/C/bin'), env.get('PATH', '')])
    out = package / 'unixnu'
    options, components = [], {}
    for option, suffix, source in (('--gpu-addon', 'gpuaddon', gpu_addon),
                                    ('--owner-trust-cache', 'trustcache', trust_cache)):
        if source is not None:
            options += [option, str(source)]
            components[f'kernel.macho.{suffix}'] = artifact(source)
    payload.run_unixnu('payload', '-j', str(JOB_COUNT), '--out', str(out), '--kernel', str(kernel),
                       *options, env=env)
    fat = next(out.glob('dodge/*/*/payload/payload.img'))
    manifest = json.loads((fat.parent / 'payload.json').read_text())
    require(artifact(fat) == {'bytes': manifest['payload_bytes'], 'sha256': manifest['payload_sha256']},
            'Generated FAT failed checksum')
    board_path = package / 'production.adt'
    adt.write_private(board_path, board)
    os.utime(board_path, (315532800, 315532800))
    run('mcopy', '-o', '-m', '-i', fat, board_path, payload.FAT_DIR + 'Payloads/kernel.macho.adt',
        env={**env, 'TZ': 'UTC'})
    manifest['adt_sha256'] = sha256_file(board_path)
    payload.stage_boot_menu(fat, package)
    menu = payload.verify_fat(fat, kernel, manifest, package, seed, components=components)
    boot = package / 'boot.img'
    dtb = payload.UEFI / 'Resources/DTBs/dodge.dtb'
    payload.run_unixnu('bootimg', '-j', str(JOB_COUNT), '--out', str(out), '--fd', str(fd), '--dtb', str(dtb),
                       '--ramdisk', str(fat), '--output', str(boot), env=env)
    evidence = payload.verify_android(boot, fd, dtb, fat, package)
    readback = (package / 'readback/kernel.macho.adt').read_bytes()
    require(readback == board and boot.stat().st_size <= payload.SLOT_BYTES,
            'Packaged ADT or Android boot image failed readback')
    boot.replace(directory / 'boot.img')
    return readback, {**evidence, 'menu': menu['menu'], 'default': menu['default'],
                      'components': components}, menu['adt']


def observe(remote, names, layout, case, board, *, block_ufs=False, use_usb_root=False,
            fault_watch_at_hook=False):
    disabled = case == 'disabled'
    audit = case == 'adt-audit'
    remote.packet('qSupported')
    require(remote.packet('?').startswith('T'), 'QEMU GDB did not enter the initial stop')
    remote.discover_registers()
    checkpoints = ('_arm_init', '_kernel_bootstrap', '_InitIOKit', INIT, '_IOLog', '_bsd_init')
    unexpected = ('_panic', '_panic_trap_to_debugger', '_sleh_synchronous')
    targets = {names[name]: name for name in (*checkpoints, *unexpected)}
    require(len(targets) == len(checkpoints) + len(unexpected), 'QEMU checkpoint names alias')
    # Arm the IOLog breakpoint only while the allocation-free board hook runs.
    def breakpoint(pc, operation):
        require(remote.packet(f'{operation}1,{pc:x},4') == 'OK', 'QEMU refused a hardware breakpoint')

    def panic_message(values):
        fmt = remote.memory(values[0], min(256, 4096 - values[0] % 4096)).split(b'\0')[0]
        message = fmt.decode(errors='replace').splitlines()[0]
        if fmt.startswith(b'%s at pc 0x%016llx, lr 0x%016llx (saved state:'):
            text, fault_pc, fault_lr = struct.unpack('<3Q', remote.memory(values[31], 24))
            reason = remote.memory(text, min(128, 4096 - text % 4096)).split(b'\0')[0].decode(errors='replace')
            esr = remote.register('ESR_EL1', 'ESR')
            far = remote.register('FAR_EL1', 'FAR')
            message = f'{reason} at {fault_pc:#x}, LR {fault_lr:#x}, ESR {esr!r}, FAR {far!r}'
        stack = []
        fp, lr = values[29:31]
        va_mask = (1 << 38) - 1
        for _ in range(8):
            address = (lr & va_mask) | (0xffffffffffffffff ^ va_mask)
            at, symbol = max((pc, symbol) for symbol, pc in names.items() if pc <= address)
            stack.append(f'{symbol}+{address - at:#x} ({address:#x})')
            if not fp:
                break
            try:
                parent, lr = struct.unpack('<2Q', remote.memory(fp, 16))
            except ValueError:
                break
            if not fp < parent < fp + 4096:
                break
            fp = parent
        return f'{message} [{", ".join(stack)}]'

    for pc, name in targets.items():
        if name not in ('_IOLog', '_sleh_synchronous'):
            breakpoint(pc, 'Z')
    rows = []
    init_return = None
    log_messages = ([UFS_BLOCKED] if block_ufs else []) + [DISABLED if disabled else SUMMARY]
    if block_ufs:
        checkpoints = (*checkpoints[:-1], '_IOLog', checkpoints[-1])
    if fault_watch_at_hook:
        checkpoints = (*checkpoints[:-1], 'board hook returned', checkpoints[-1])
    for expected in checkpoints:
        require(remote.packet('c').startswith('T05'), 'QEMU stopped outside an execution breakpoint')
        values = struct.unpack_from('<33QI', bytes.fromhex(remote.packet('g')))
        pc, pstate = values[32:]
        name = targets.get(pc, 'unknown')
        if name == '_panic':
            raise ValueError(f'QEMU panic before {expected}: {panic_message(values)}')
        if name == '_sleh_synchronous':
            lr, _, fault_pc = struct.unpack('<3Q', remote.memory(values[0] + 248, 24))
            at, symbol = max((address, symbol) for symbol, address in names.items() if address <= fault_pc)
            raise ValueError(f'QEMU synchronous exception before {expected}: '
                             f'{symbol}+{fault_pc - at:#x}, PC {fault_pc:#x}, LR {lr:#x}, '
                             f'ESR {values[1]:#x}, FAR {values[2]:#x}')
        require(name == expected, f'QEMU stopped at {name} before {expected}')
        breakpoint(pc, 'z')
        row = remote.sample(pstate)
        require(row['exception_level'] == 1 and row['mmu_enabled'] and row['tg0_4k'] and row['tg1_4k'] and
                row['pauth_cpu'] and int(row['pac_enable_bits'], 16) == qemu.PAC_MASK and
                all(row['pac_keys_nonzero'].values()), f'Bad EL1 translation or PAC state at {name}')
        if name == '_arm_init':
            require(row['t0sz'] == 26, 'Unexpected DarwinBoot entry translation geometry')
        else:
            qemu.check_user_translation(row)
        if name == INIT:
            # Stock prelink and security initialization can take VM faults
            # while preparing kext mappings before StartIOKitMatching.
            breakpoint(names['_sleh_synchronous'], 'Z')
            breakpoint(names['_IOLog'], 'Z')
            if fault_watch_at_hook:
                init_return = values[30]
                targets[init_return] = 'board hook returned'
                breakpoint(init_return, 'Z')
        if pc == init_return:
            breakpoint(names['_sleh_synchronous'], 'z')
        if name == '_IOLog':
            expected_log = log_messages.pop(0)
            logged = remote.memory(values[0], len(expected_log) + 2).split(b'\0')[0]
            require(logged == expected_log.encode() + b'\n',
                    f'Wrong live IOLog checkpoint: {logged.decode(errors="replace")!r}')
            if log_messages:
                require(remote.packet('s').startswith('T05'), 'QEMU could not step past IOLog')
                breakpoint(pc, 'Z')
        rows.append({'symbol': name, **row})
        print(f'QEMU {case} {name} EL1 T0SZ={row["t0sz"]}', flush=True)

    (registered, state, skipped, routed, failed, ufs_blocked, usb_root, maps, reads, writes, runs,
     adt_nodes, adt_bytes, services, adt_cpus) = struct.unpack('<15I', remote.memory(names[PROOF], 60))
    expected = (COUNT, 0, 0, 0, 0, 0, 0, 0, 1) if disabled else (COUNT, 1, ALL_SUBSYSTEMS, 0, 0, 0, 0, 0, 1)
    require((registered, state, skipped, routed, failed, maps, reads, writes, runs) == expected,
            'Live board proof did not confirm all cold probes or the disabled override')
    require((ufs_blocked, usb_root) == (block_ufs, use_usb_root),
            'Live board proof disagrees with the UFS and USB boot arguments')
    require((adt_nodes, adt_bytes, adt_cpus) == ((COUNT, len(board), 8) if audit else (0, 0, 0)),
            f'Live SecureDT audit matched {adt_nodes}/{COUNT} nodes over {adt_bytes} bytes')
    require(services == (0 if disabled else (1 << len(SERVICES)) - 1),
            f'Live IORegistry class matching failed (mask {services:#x})')
    user_t0sz, = struct.unpack('<Q', remote.memory(names['_gT0Sz'], 8))
    require(user_t0sz == 17, 'Kernel does not advertise T0SZ_USER=17')
    counts = Counter(row['name'] for row in registered_policies(remote, names, layout) if row['registered'])
    require(all(counts[name] == count for name, count in qemu.POLICIES.items()),
            'AppleImage4, AMFI, and Sandbox must each register once')
    evidence = {'result': 'PASS', 'checkpoints': rows, 'mac_policy_counts': dict(counts), 'user_t0sz': user_t0sz,
            'board': 'disabled' if disabled else 'absent', 'registered_count': registered,
            'cold_skip_count': skipped.bit_count() - ufs_blocked, 'mmio_map_attempts': maps, 'mmio_reads': reads,
            'mmio_writes': writes, 'boot_hook_runs': runs, 'panics': 0, 'synchronous_faults': 0,
            'adt_nodes_matched': adt_nodes, 'adt_bytes_authenticated': adt_bytes,
            'adt_cpus_matched': adt_cpus, 'ufs_blocked': bool(ufs_blocked), 'usb_root': bool(usb_root),
            'iokit_services_matched': [name for bit, name in enumerate(SERVICES) if services & (1 << bit)],
            'log': DISABLED if disabled else SUMMARY}
    if audit:
        evidence['packaged_adt_sha256'] = hashlib.sha256(board).hexdigest()
        evidence['adt_resource_values_verified'] = True
    if block_ufs:
        evidence['ufs_guard_log'] = UFS_BLOCKED
    if not disabled:
        # BSD can take ordinary VM faults. Keep the panic watch while BSD
        # initializes the Darwin control socket used by the signed supplicant.
        if not fault_watch_at_hook:
            breakpoint(names['_sleh_synchronous'], 'z')
        breakpoint(names[WIFI_CHECKPOINT], 'Z')
        require(remote.packet('c').startswith('T05'), 'QEMU stopped before Wi-Fi control registration')
        values = struct.unpack_from('<33QI', bytes.fromhex(remote.packet('g')))
        if values[32] != names[WIFI_CHECKPOINT]:
            if values[32] == names['_panic']:
                raise ValueError(f'QEMU panic during BSD domain initialization: {panic_message(values)}')
            raise ValueError(f'QEMU stopped at {targets.get(values[32], hex(values[32]))} '
                             'during BSD domain initialization')
        errno, = struct.unpack('<i', remote.memory(names[WIFI_RESULT], 4))
        require(errno == 0, f'Wi-Fi control registration returned errno {errno}')
        evidence['wifi_control_socket_registered'] = True
        evidence['native_adreno_gpu_published'] = bool(services & (1 << SERVICES.index('Gpu')))
    return evidence


def boot_qemu(directory, kernel, board, names, timeout):
    version = run(qemu.QEMU, '--version', capture_output=True, text=True).stdout.splitlines()[0]
    require(version == 'QEMU emulator version 9.2.2', 'Expected pinned QEMU 9.2.2')
    bundle, _ = qemu.trust_bundle()
    components = {'kernel.macho': kernel.read_bytes(), 'kernel.macho.trustcache': bundle}
    layout = qemu.policy_layout(directory)
    evidence = {'version': version, 'machine': qemu.MACHINE, 'cpu': qemu.CPU,
                'fault_monitor': 'board hook through _bsd_init', 'log_capture': 'live IOLog argument',
                'cases': {}}
    for case in ('default', 'disabled', 'adt-audit'):
        work = directory / case
        esp = qemu.esp_for(work, 'entry', components, board)
        if case != 'default':
            config = esp / 'EFI/UniXNU/unixnu.toml'
            argument = 'dodge-drivers=0' if case == 'disabled' else 'dodge-adt-audit=1'
            config.write_text(config.read_text().replace(qemu.BOOT_ARGS, f'{qemu.BOOT_ARGS} {argument}'))
        if case == 'adt-audit':
            # Keep QEMU's virtual interrupt controller and memory topology.
            # XNU audits the entire byte-for-byte production ADT in place.
            nodes = qemu.virtual_tree(board)
            nodes['/']['dodge-production-adt'] = board
            live_tree, manifest = prepare_policy(encode_tree(nodes), components, identity=qemu.IDENTITY)
            require(parse_adt(live_tree)['/']['dodge-production-adt'] == board,
                    'QEMU did not receive the exact boot image ADT')
            (esp / 'EFI/UniXNU/Payloads/kernel.macho.adt').write_bytes(live_tree)
            write_json(work / 'owner-manifest.json', manifest)
        serial = work / 'serial.log'
        variables = work / 'vars.fd'
        shutil.copyfile(qemu.AAVMF / 'AAVMF_VARS.fd', variables)
        with tempfile.TemporaryDirectory(prefix='dodge-glue-qemu-') as sockets, (work / 'qemu.log').open('w') as log:
            gdb = Path(sockets) / 'gdb'
            command = [qemu.QEMU, '-L', qemu.ROMS, '-M', qemu.MACHINE, '-accel', 'tcg', '-cpu', qemu.CPU,
                       '-m', str(qemu.RAM_MIB), '-smp', '1',
                       '-drive', f'if=pflash,format=raw,readonly=on,file={qemu.AAVMF / "AAVMF_CODE.fd"}',
                       '-drive', f'if=pflash,format=raw,file={variables}',
                       '-drive', f'if=none,id=esp,format=raw,readonly=on,file=fat:{esp}',
                       '-device', 'virtio-blk-pci,drive=esp,bootindex=0',
                       '-device', 'virtio-rng-pci', '-device', 'ramfb',
                       '-nic', 'none', '-display', 'none', '-monitor', 'none', '-no-reboot',
                       '-serial', f'file:{serial}', '-gdb', f'unix:{gdb},server=on,wait=off', '-S']
            end = time.monotonic() + timeout
            process = subprocess.Popen(command, stdout=log, stderr=log)
            try:
                def idle():
                    require(process.poll() is None, 'QEMU exited before the required kernel checkpoint')
                    require('DARWINBOOT: boot refused:' not in qemu.serial_text(serial),
                            'DarwinBoot refused the unified kernel')

                with qemu.connect(gdb, process, end) as stream:
                    evidence['cases'][case] = observe(qemu.Observer(stream, end, idle), names, layout,
                                                       case, board)
            finally:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
        console = qemu.serial_text(serial)
        require(qemu.HANDOFF in console and qemu.ENTROPY_REFRESHED in console and
                'DARWINBOOT: loader v2 installed EL1' in console, 'DarwinBoot handoff was not observed')
    return evidence


def build_fileset(directory, board, profile, report, *, armcpu=None, prelink_tool=None, extra_objects=()):
    ar = storage.llvm_tool('llvm-ar', 'llvm-ar-18', 'llvm-ar-14')
    nm = storage.llvm_tool('llvm-nm', 'llvm-nm-18', 'llvm-nm-14')
    inputs = archive_records()
    members = {name: verify_archive(ar, path) for name, path in inputs.items()}
    archives = {**inputs, 'Power': stage_power(directory, ar, nm, inputs['Power'], members['Power'])}
    report['driver_archives'] = {name: {
        'input_sha256': sha256_file(path), 'linked_sha256': sha256_file(archives[name]),
        'members': members[name],
    } for name, path in inputs.items()}
    print('Verified 17 arm64e (PAC00) driver archives', flush=True)

    glue, report['host_tests'] = compile_glue(directory, ar, board)
    policy = directory / 'owner-policy'
    policy.mkdir()
    prepare_policies(policy, {})
    support_dir = directory / 'storage'
    support_dir.mkdir()
    support, _ = storage.prepare_archive(support_dir, policy, profile)
    native = link_kernel(directory, [*archives.values(), glue, support], armcpu=armcpu, extra_objects=extra_objects)
    print('Linked native XNU kernel', flush=True)

    kernel, counts = storage.prelink(directory, native, profile, tool=prelink_tool)
    require(all(counts[key] == 0 for key in ('prelink_regressions', 'missing_sites_above_policy',
                                             'stubbed_sites_above_policy')), 'Prelink regression detected')
    report.update(counts)
    names, report['symbol_audit'] = audit_symbols(directory, nm, native, kernel, archives, glue)
    report['drivers_linked_count'] = len(report['symbol_audit']['drivers'])
    report['user_clients_linked'] = True
    report['artifacts'] = {path.name: artifact(path) for path in (native, kernel, glue, support)}
    return kernel, names, native, glue


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--timeout', type=int, default=90, help='Seconds allowed per QEMU boot')
    args = parser.parse_args()
    require(args.timeout > 0, 'QEMU timeout must be positive')
    OUT.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix='run-', dir=OUT))
    report = {'result': 'FAIL', 'profile': PROFILE, 'target': storage.TRIPLE,
              'xnu': '12377.121.6', 'hardware_tested': False,
              'signed_addons_executed_in_qemu': False}
    step = 'archive input verification'
    try:
        step = 'Dodge Apple device tree generation'
        seed = os.environ.get('UNIXNU_UNIQUE_CHIP_ID')
        if not seed:
            seed = json.loads((ROOT / '.cache/platform.json').read_text())['unique_chip_id']
        base = adt.base_adt(directory / 'adt-base', seed)
        board, adt_report = adt.build(base)
        adt.write_private(directory / 'production.adt', board)
        step = 'Dodge kernel and Fileset build'
        profile = tomllib.loads(storage.OS_PROFILE.read_text())
        kernel, names, native, glue = build_fileset(directory, board, profile, report)

        step = 'Android v4 boot image readback'
        board, report['boot_img'], report['production_adt'] = build_payload(kernel, directory, board, seed)
        report['boot_img_bytes'] = report['boot_img']['bytes']
        step = 'QEMU coexistence'
        report['qemu'] = boot_qemu(directory, kernel, board, names, args.timeout)
        report['adt_subsystems_verified_in_qemu'] = report['qemu']['cases']['adt-audit']['adt_nodes_matched']
        step = 'publishing verified artifacts'
        for path in (native, kernel, glue, directory / 'boot.img', directory / 'production.adt'):
            path.replace(OUT / path.name)
        adt.write_report(adt.REPORT, adt_report)
        report['result'] = 'PASS'
    except (Error, OSError, ValueError, KeyError, StopIteration, struct.error, subprocess.CalledProcessError) as error:
        print(f'{step}: {error}', file=sys.stderr)
        if isinstance(error, subprocess.CalledProcessError):
            for output in (error.stdout, error.stderr):
                if output:
                    print(output.decode(errors='replace') if isinstance(output, bytes) else output, file=sys.stderr)
        report['failed_step'] = step
    serialized = json.dumps(report, indent=2) + '\n'
    require('/home/' not in serialized, 'Integration report contains an absolute home path')
    local = directory / REPORT.name
    local.write_text(serialized)
    local.replace(REPORT)
    if report['result'] == 'PASS':
        print(f'PASS: {report["drivers_linked_count"]} drivers; zero prelink regressions; '
              f'boot.img {report["boot_img_bytes"]:,} bytes; QEMU 9.2.2 audited '
              f'{report["adt_subsystems_verified_in_qemu"]}/17 subsystem nodes and reached _bsd_init', flush=True)
    else:
        print(f'FAIL: {step} ({directory.relative_to(ROOT)})', flush=True)
    return report['result'] != 'PASS'


if __name__ == '__main__':
    raise SystemExit(main())
