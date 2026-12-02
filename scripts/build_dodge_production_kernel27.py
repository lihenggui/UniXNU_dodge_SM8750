#!/usr/bin/env python3
"""Build and verify the Dodge iPadOS 27 kernel with all 17 driver archives."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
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
import build_dodge_qemu_storage as storage
import build_ipados27_payload as payload
import check_qemu_ipados27_entry as qemu
from check_qemu_ipados27_storage_userspace import prepare_policies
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
SUMMARY = 'DodgeBoardGlue27: 17/17 subsystems registered; hardware=absent (QEMU/virt graceful skip)'
DISABLED = 'DodgeBoardGlue27: 17/17 subsystems registered; probes disabled'
PRELINK = 'mach.development.bcm2837'
HEADERS = storage.OBJECTS.parent / 'EXPORT_HDRS'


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


def compile_glue(directory, ar):
    require((HEADERS / 'iokit/IOKit/IOService.h').is_file(), 'XNU EXPORT_HDRS are required')
    flags = ['-std=c++17', '-mgeneral-regs-only', '-Wframe-larger-than=3072',
             '-Wno-unnecessary-virtual-specifier', '-Wno-c99-designator', '-Wno-reorder-init-list',
             '-I', str(CORE / 'drivers/QcomGeniSpi')]
    sources = sorted(GLUE.glob('*.cpp'))
    with ThreadPoolExecutor(max_workers=JOB_COUNT) as jobs:
        objects = list(jobs.map(lambda source: storage.compile_storage_object(
            source, storage.CPP_RECIPE, flags, directory), sources))
    archive = directory / 'libDodgeBoardGlue27.a'
    run(ar, 'rcsD', archive, *objects)
    verify_archive(ar, archive)

    host = directory / 'DodgeBoardGlue27Test'
    run('clang++-14', '-std=c++17', '-Wall', '-Wextra', '-Werror', '-O1', '-g',
        '-fno-omit-frame-pointer', '-fno-pie', '-no-pie', '-fno-sanitize-recover=all',
        '-fsanitize=address,undefined', ROOT / 'tests/DodgeBoardGlue27Test.cpp',
        GLUE / 'DodgeBoardRegistry27.cpp', '-o', host)
    test = run(host, capture_output=True, text=True, env={**os.environ,
               'ASAN_OPTIONS': 'halt_on_error=1:detect_leaks=1', 'UBSAN_OPTIONS': 'halt_on_error=1'})
    require(test.stdout.strip() == 'PASS 5 board registry suites' and not test.stderr,
            'Host registry tests did not complete cleanly')
    return archive, {'result': 'PASS', 'suites': 5, 'sanitizers': ['address', 'undefined'],
                     'leak_detection': True, 'model_virtual_mmio_touches': 0}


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


def link_kernel(directory, archives):
    objdir = storage.OBJECTS
    records = objdir / (PRELINK + '.link')
    arguments = shlex.split((records / (PRELINK + '.linkarguments')).read_text())
    arguments.remove('-Wl,-rename_segment,__LASTDATA_CONST,__LAST')
    base_archives = shlex.split((records / (PRELINK + '.linkarchives')).read_text())
    replacement = compile_boot_hook(directory)
    site = str(objdir / 'iokit/DEVELOPMENT/IOStartIOKit.cpo')
    lines = (objdir / 'link.filelist').read_text().splitlines()
    require(lines.count(site) == 1, 'Expected one XNU IOStartIOKit object')
    lines[lines.index(site)] = str(replacement)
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
               *base_archives, *(f'-Wl,-force_load,{archive}' for archive in archives), '-o', native]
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
    require(len(fileset.entries) == 32, 'Expected 32 entries in the unified Fileset')
    embedded = Image(raw, fileset.entries['com.apple.kernel'][1])
    native_names = names_in(native_image)
    names = names_in(embedded)
    native_symbols = storage.symbols(nm, native, '--defined-only')
    references = storage.symbols(nm, directory / 'DodgeBoardDrivers27.o', '--undefined-only')
    evidence = {}
    for name, archive in archives.items():
        symbols = storage.symbols(nm, archive, '--defined-only')
        # The proof symbols are called by the actual runtime cold probes.
        called = sorted(symbols & references)
        require(called, f'Board glue has no live reference into {archive.name}')
        require(set(called) <= native_symbols & native_names.keys() & names.keys(),
                f'{archive.name} lost live symbols during linking or Fileset emission')
        evidence[name] = [{'symbol': symbol, 'native_vmaddr': hex(native_names[symbol]),
                           'fileset_vmaddr': hex(names[symbol])} for symbol in called]
    needed = {INIT, PROOF}
    require(needed <= storage.symbols(nm, glue, '--defined-only') & native_symbols & names.keys(),
            'DodgeBoardGlue27 entry or telemetry was lost')
    return names, {'drivers': evidence, 'board_glue': sorted(needed),
                   'native_undefined_symbols': len(undef), 'duplicate_symbol_errors': 0,
                   'fileset_entries': len(fileset.entries)}


def build_payload(kernel, directory):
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
    seed = os.environ.get('UNIXNU_UNIQUE_CHIP_ID')
    if not seed:
        seed = json.loads((ROOT / '.cache/platform.json').read_text())['unique_chip_id']
    package = directory / 'payload'
    package.mkdir()
    evidence, _, boot = payload.assemble(kernel, fd, package, seed)
    adt = package / 'readback/kernel.macho.adt'
    require(artifact(adt) == evidence['adt'] and boot.stat().st_size <= payload.SLOT_BYTES,
            'Packaged ADT or Android boot image failed readback')
    boot.replace(directory / 'boot.img')
    return adt.read_bytes(), evidence['boot_image']


def observe(remote, names, layout, disabled):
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

    for pc, name in targets.items():
        if name not in ('_IOLog', '_sleh_synchronous'):
            breakpoint(pc, 'Z')
    rows = []
    for expected in checkpoints:
        require(remote.packet('c').startswith('T05'), 'QEMU stopped outside an execution breakpoint')
        values = struct.unpack_from('<33QI', bytes.fromhex(remote.packet('g')))
        pc, pstate = values[32:]
        name = targets.get(pc, 'unknown')
        if name == '_panic':
            fmt = remote.memory(values[0], 192).split(b'\0')[0].decode(errors='replace')
            raise ValueError(f'QEMU panic before {expected}: {fmt}')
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
        if name == '_IOLog':
            expected_log = DISABLED if disabled else SUMMARY
            require(remote.memory(values[0], len(expected_log) + 2) == expected_log.encode() + b'\n\0',
                    'Wrong live IOLog checkpoint')
        rows.append({'symbol': name, **row})
        print(f'QEMU {"disabled" if disabled else "default"} {name} EL1 T0SZ={row["t0sz"]}', flush=True)

    registered, board, skipped, routed, failed, maps, reads, writes, runs = struct.unpack(
        '<9I', remote.memory(names[PROOF], 36))
    expected = (COUNT, 0, 0, 0, 0, 0, 0, 0, 1) if disabled else (COUNT, 1, ALL_SUBSYSTEMS, 0, 0, 0, 0, 0, 1)
    require((registered, board, skipped, routed, failed, maps, reads, writes, runs) == expected,
            'Live board proof did not confirm all cold probes or the disabled override')
    user_t0sz, = struct.unpack('<Q', remote.memory(names['_gT0Sz'], 8))
    require(user_t0sz == 17, 'Kernel does not advertise T0SZ_USER=17')
    counts = Counter(row['name'] for row in registered_policies(remote, names, layout) if row['registered'])
    require(all(counts[name] == count for name, count in qemu.POLICIES.items()),
            'AppleImage4, AMFI, and Sandbox must each register once')
    return {'result': 'PASS', 'checkpoints': rows, 'mac_policy_counts': dict(counts), 'user_t0sz': user_t0sz,
            'board': 'disabled' if disabled else 'absent', 'registered_count': registered,
            'cold_skip_count': skipped.bit_count(), 'mmio_map_attempts': maps, 'mmio_reads': reads,
            'mmio_writes': writes, 'boot_hook_runs': runs, 'panics': 0, 'synchronous_faults': 0,
            'log': DISABLED if disabled else SUMMARY}


def boot_qemu(directory, kernel, board, names, timeout):
    version = run(qemu.QEMU, '--version', capture_output=True, text=True).stdout.splitlines()[0]
    require(version == 'QEMU emulator version 9.2.2', 'Expected pinned QEMU 9.2.2')
    bundle, _ = qemu.trust_bundle()
    components = {'kernel.macho': kernel.read_bytes(), 'kernel.macho.trustcache': bundle}
    layout = qemu.policy_layout(directory)
    evidence = {'version': version, 'machine': qemu.MACHINE, 'cpu': qemu.CPU,
                'fault_monitor': 'board hook through _bsd_init', 'log_capture': 'live IOLog argument',
                'cases': {}}
    for case in ('default', 'disabled'):
        work = directory / case
        esp = qemu.esp_for(work, 'entry', components, board)
        if case == 'disabled':
            config = esp / 'EFI/UniXNU/unixnu.toml'
            config.write_text(config.read_text().replace(qemu.BOOT_ARGS, qemu.BOOT_ARGS + ' dodge-drivers=0'))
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
                                                       case == 'disabled')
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--timeout', type=int, default=90, help='Seconds allowed per QEMU boot')
    args = parser.parse_args()
    require(args.timeout > 0, 'QEMU timeout must be positive')
    OUT.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix='run-', dir=OUT))
    report = {'result': 'FAIL', 'profile': PROFILE, 'target': storage.TRIPLE,
              'xnu': '12377.121.6', 'hardware_tested': False}
    step = 'archive input verification'
    try:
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

        step = 'board glue compilation and sanitizer tests'
        glue, report['host_tests'] = compile_glue(directory, ar)
        step = 'source-backed storage support'
        profile = tomllib.loads(storage.OS_PROFILE.read_text())
        policy = directory / 'owner-policy'
        policy.mkdir()
        prepare_policies(policy, {})
        support_dir = directory / 'storage'
        support_dir.mkdir()
        support, _ = storage.prepare_archive(support_dir, policy, profile)
        step = 'native XNU link'
        native = link_kernel(directory, [*archives.values(), glue, support])
        print('Linked native XNU kernel', flush=True)

        step = 'XnuPrelink regression check'
        kernel, counts = storage.prelink(directory, native, profile)
        require(all(counts[key] == 0 for key in ('prelink_regressions', 'missing_sites_above_policy',
                                                 'stubbed_sites_above_policy')), 'Prelink regression detected')
        report.update(counts)
        step = 'native and Fileset symbol audit'
        names, report['symbol_audit'] = audit_symbols(directory, nm, native, kernel, archives, glue)
        report['drivers_linked_count'] = len(report['symbol_audit']['drivers'])
        report['artifacts'] = {path.name: artifact(path) for path in (native, kernel, glue, support)}

        step = 'Android v4 boot image readback'
        board, report['boot_img'] = build_payload(kernel, directory)
        report['boot_img_bytes'] = report['boot_img']['bytes']
        step = 'QEMU coexistence'
        report['qemu'] = boot_qemu(directory, kernel, board, names, args.timeout)
        step = 'publishing verified artifacts'
        for path in (native, kernel, glue, directory / 'boot.img'):
            path.replace(OUT / path.name)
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
              f'boot.img {report["boot_img_bytes"]:,} bytes; QEMU 9.2.2 reached _bsd_init', flush=True)
    else:
        print(f'FAIL: {step} ({directory.relative_to(ROOT)})', flush=True)
    return report['result'] != 'PASS'


if __name__ == '__main__':
    raise SystemExit(main())
