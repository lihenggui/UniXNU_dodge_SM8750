#!/usr/bin/env python3
"""Observe the production iPadOS 27 Fileset under DarwinBoot and QEMU TCG."""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import time

from validate_ipados27_kernel import Image, PROFILE, ROOT, WORK, artifact, check_fileset, require
from qemu_entry_observer import Remote, registered_policies
from image4_boot_policy import encode_tree, prepare_policy, strip_policy
from prepare_device_tree import parse_adt
from unixnu.ipsw import im4p_payload
from unixnu.util import Error

OUT = ROOT / 'build/ipados27-qemu-entry'
PUBLIC = ROOT / 'reports/public'
REPORT = PUBLIC / 'ipados27-qemu-entry.json'
IPSW = ROOT / 'build/unixnu/ipsw/24A446'
EFI = ROOT / 'uefi/Mu-Silicium/Build/dodgePkg/DEBUG_CLANGPDB/AARCH64'
QEMU = ROOT / 'build/ipados27-qemu-toolchain/obj/qemu-system-aarch64'
ROMS = ROOT / '.toolchains/qemu-9/share/qemu'
AAVMF = Path('/usr/share/AAVMF')
IDENTITY = ('iPad17,3', '24A446', 0x8142)
MACHINE = 'virt,virtualization=off,secure=off,gic-version=3'
CPU = 'max,pauth-impdef=on'
RAM_MIB = 2048
CHECKPOINTS = ('_arm_init', '_kernel_bootstrap', '_InitIOKit', '_bsd_init')
CONTROLS = {
    'missing-entropy': 'DARWINBOOT: entropy refresh refused: Compromised Data',
    'missing-manifest': 'DARWINBOOT: missing boot manifest hash',
    'missing-nonce': 'DARWINBOOT: missing boot nonce hash',
}
TRUST_COMPONENTS = ('StaticTrustCache', 'Cryptex1,SystemTrustCache', 'Cryptex1,AppTrustCache')
POLICIES = {'AppleImage4': 1, 'AMFI': 1, 'Sandbox': 1}
PAC_MASK = (1 << 31) | (1 << 30) | (1 << 27) | (1 << 13)
HANDOFF = 'DARWINBOOT: inputs validated; exiting boot services'
FIRMWARE_RETAINED = 'DARWINBOOT: boot refused: Compromised Data; firmware retained'
ENTROPY_REFRESHED = 'DARWINBOOT: refreshed kernel entropy using EFI RNG'
BOOT_ARGS = '-v serial=3 debug=0x14e cpus=1 timeouts_are_fatal=0 dodge-qemu-boot-policy=1'


class Refused(Exception):
    pass


class Observer(Remote):
    """Read CPU state through the GDB register descriptions for this VM."""

    def discover_registers(self):
        self.indices = {}
        for include in self.xml('target.xml').iter():
            if not include.tag.endswith('include'):
                continue
            for entry in self.xml(include.attrib['href']).iter('reg'):
                if 'regnum' in entry.attrib:
                    self.indices[entry.attrib['name'].upper()] = int(entry.attrib['regnum'])

    def register(self, *aliases):
        for alias in aliases:
            if alias in self.indices:
                raw = self.packet(f'p{self.indices[alias]:x}')
                if re.fullmatch(r'(?:[0-9a-f]{2}){1,8}', raw):
                    return int.from_bytes(bytes.fromhex(raw), 'little')
        return None

    def interrupt(self):
        self.deadline = time.monotonic() + 3
        self.stream.sendall(b'\x03')
        require(self.receive().startswith('T'), 'QEMU did not acknowledge the GDB interrupt')
        return struct.unpack_from('<33QI', bytes.fromhex(self.packet('g')))

    def sample(self, pstate):
        values = {name: self.register(name, name.removesuffix('_EL1')) for name in
                  ('SCTLR_EL1', 'TCR_EL1', 'TTBR0_EL1', 'TTBR1_EL1', 'ID_AA64ISAR1_EL1')}
        require(all(values[name] is not None for name in ('SCTLR_EL1', 'TCR_EL1', 'TTBR0_EL1', 'TTBR1_EL1')),
                'QEMU omitted EL1 translation registers')
        keys = {}
        for name in ('APIA', 'APIB', 'APDA', 'APDB', 'APGA'):
            lo = self.register(f'{name}KEYLO_EL1', f'{name}KEYLO')
            hi = self.register(f'{name}KEYHI_EL1', f'{name}KEYHI')
            keys[name] = None if lo is None or hi is None else bool(lo or hi)
        isar1 = values['ID_AA64ISAR1_EL1']
        return {
            'exception_level': (pstate >> 2) & 3,
            'pstate': hex(pstate),
            'registers': {name: hex(value) for name, value in values.items() if value is not None},
            'mmu_enabled': bool(values['SCTLR_EL1'] & 1),
            'tg0_4k': (values['TCR_EL1'] >> 14) & 3 == 0,
            'tg1_4k': (values['TCR_EL1'] >> 30) & 3 == 2,
            't0sz': values['TCR_EL1'] & 63,
            't1sz': (values['TCR_EL1'] >> 16) & 63,
            'ttbr0_walks_enabled': not bool(values['TCR_EL1'] & (1 << 7)),
            'pauth_cpu': None if isar1 is None else bool(isar1 & 0xff0),
            'pac_enable_bits': hex(values['SCTLR_EL1'] & PAC_MASK),
            'pac_keys_nonzero': keys,
        }


def check_user_translation(sample):
    require(sample['tg0_4k'] and sample['tg1_4k'] and sample['t0sz'] == 17 and
            sample['t1sz'] == 26 and sample['ttbr0_walks_enabled'],
            'Expected 47-bit TTBR0 with walks enabled and the 38-bit TTBR1 bootstrap geometry')


def trust_bundle(extra_modules=()):
    verification = json.loads((IPSW / 'verification.json').read_text())
    require(Path(verification['profile']).parent.name == PROFILE, 'Verify the 24A446 IPSW inputs first')
    members, modules = {}, []
    for name in TRUST_COMPONENTS:
        record = verification['members'][name]
        path = IPSW / Path(record['file']).name
        blob = path.read_bytes()
        require(record['whole_member_matches'] and len(blob) == record['size'] and
                hashlib.sha256(blob).hexdigest() == record['sha256'] and
                hashlib.sha384(blob).hexdigest() == record['manifest_digest'], f'Unverified {name}')
        module = im4p_payload(blob)
        version, _, count = struct.unpack_from('<I16sI', module)
        require(version == 2 and len(module) == 24 + count * 24, f'Invalid {name} module')
        entries = [module[at:at + 24] for at in range(24, len(module), 24)]
        hashes = [entry[:20] for entry in entries]
        require(all(1 <= entry[20] <= 4 for entry in entries) and
                hashes == sorted(set(hashes)), f'Invalid {name} entry order or hash type')
        modules.append(module)
        members[name] = {'entries': count, 'img4_sha256': record['sha256']}
    modules.extend(extra_modules)
    offsets, cursor = [], 4 * (len(modules) + 1)
    for module in modules:
        offsets.append(cursor)
        cursor += len(module)
    return struct.pack(f'<{len(modules) + 1}I', len(modules), *offsets) + b''.join(modules), members


def virtual_tree(production_adt):
    """Keep the iPad identity and map only the virtual board resources."""
    original = strip_policy(parse_adt(production_adt))
    chosen = original['/chosen']
    chosen.pop('root-matching', None)
    chosen.update({
        'dram-base': struct.pack('<Q', 0x40000000),
        'dram-size': struct.pack('<Q', RAM_MIB << 20),
        'darwinboot-memory-size': struct.pack('<Q', 1 << 30),
        'unique-chip-id': bytes(8),
        'random-seed': bytes(256),
    })
    nodes = {key: original[key] for key in
             ('/', '/chosen', '/chosen/memory-map', '/cpus', '/defaults', '/options', '/product', '/buttons')}
    nodes['/']['compatible'] = b'J820AP\0qemu,virt\0'
    nodes['/chosen/memory-map']['TrustCache'] = bytes(16)
    nodes['/defaults']['vmm-present'] = struct.pack('<I', 1)
    nodes['/cpus/cpu0'] = {
        'name': b'cpu0\0', 'state': b'running\0', 'reg': bytes(4), 'device_type': b'cpu\0',
        'compatible': b'arm,armv8\0', 'timebase-frequency': struct.pack('<I', 62500000),
        'clock-frequency': struct.pack('<I', 1000000000),
    }
    nodes['/arm-io'] = {
        'name': b'arm-io\0', 'device_type': b'qemu-virt\0',
        '#address-cells': struct.pack('<I', 2), '#size-cells': struct.pack('<I', 2),
        'ranges': struct.pack('<3Q', 0, 0x08000000, 0x04000000),
    }
    nodes['/arm-io/intc'] = {
        'name': b'intc\0', 'compatible': b'arm,gic-v3\0',
        'reg': struct.pack('<4Q', 0, 0x10000, 0xa0000, 0xf60000),
    }
    return nodes


def policy_layout(directory):
    fields = {
        'list_bytes': 'sizeof(mac_policy_list_t)',
        **{key: f'__builtin_offsetof(mac_policy_list_t,{key})'
           for key in ('numloaded', 'max', 'maxindex', 'entries')},
        'element_bytes': 'sizeof(struct mac_policy_list_element)',
        'conf_bytes': 'sizeof(struct mac_policy_conf)',
        **{key: f'__builtin_offsetof(struct mac_policy_conf,{key})'
           for key in ('mpc_name', 'mpc_ops', 'mpc_runtime_flags')},
        'registered_flag': 'MPC_RUNTIME_FLAG_REGISTERED',
    }
    objects = WORK / 'tree/build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837'
    record, _ = json.JSONDecoder().raw_decode((objects / 'security/DEVELOPMENT/mac_base.o.json').read_text())
    source = directory / 'PolicyLayout.c'
    output = directory / 'PolicyLayout.s'
    source.write_text('#include <security/mac_internal.h>\nconst unsigned dodge_policy_layout[] = {\n' +
                      ',\n'.join(fields.values()) + '\n};\n')
    args = record['arguments'].copy()
    args[args.index(record['file'])] = str(source)
    args[args.index('-o') + 1] = str(output)
    args[args.index('-c')] = '-S'
    args.append('-g0')
    subprocess.run(args, cwd=record['directory'], capture_output=True, check=True)
    _, layout = output.read_text().split('_dodge_policy_layout:', 1)
    values = [int(value, 0) for value in re.findall(r'^\s*\.long\s+(0x[0-9a-f]+|[0-9]+)\b', layout, re.M)]
    require(len(values) == len(fields), 'Unexpected compiler MAC ABI layout')
    return dict(zip(fields, values))


def esp_for(directory, case, components, board, *, tree=None, boot_args=BOOT_ARGS):
    esp = directory / 'esp'
    payloads = esp / 'EFI/UniXNU/Payloads'
    drivers = esp / 'EFI/UniXNU/Drivers'
    boot = esp / 'EFI/BOOT'
    for path in (payloads, drivers, boot):
        path.mkdir(parents=True)
    shutil.copyfile(EFI / 'UniXNU.efi', boot / 'BOOTAA64.EFI')
    shutil.copyfile(EFI / 'DarwinBoot.efi', drivers / 'DarwinBoot.efi')
    for name, blob in components.items():
        (payloads / name).write_bytes(blob)
    tree, manifest = prepare_policy(encode_tree(virtual_tree(board) if tree is None else tree),
                                    components, identity=IDENTITY)
    (directory / 'owner-manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    nodes = parse_adt(tree)
    if case == 'missing-entropy':
        del nodes['/chosen']['random-seed']
    if case == 'missing-manifest':
        del nodes['/chosen']['boot-manifest-hash']
    if case == 'missing-nonce':
        del nodes['/chosen/manifest-properties']['BNCH']
    (payloads / 'kernel.macho.adt').write_bytes(encode_tree(nodes))
    (esp / 'EFI/UniXNU/unixnu.toml').write_text(
        'version = 1\n[boot]\ntimeout = 0\ndefault = "xnu"\n[kits]\nautoload = false\n'
        '[[driver]]\npath = "Drivers/DarwinBoot.efi"\n[[entry]]\nid = "xnu"\ntype = "xnu"\n'
        f'path = "Payloads/kernel.macho"\nargs = "{boot_args}"\n')
    return esp


def serial_text(path):
    return path.read_text(errors='replace') if path.exists() else ''


def connect(path, process, deadline):
    end = min(deadline, time.monotonic() + 10)
    while time.monotonic() < end:
        require(process.poll() is None, 'QEMU exited during GDB startup')
        with socket.socket(socket.AF_UNIX) as probe:
            try:
                probe.connect(str(path))
            except OSError:
                time.sleep(0.05)
                continue
            return probe.dup()
    raise ValueError('QEMU GDB socket did not appear')


def observe(remote, case, names, layout, result):
    remote.packet('qSupported')
    require(remote.packet('?').startswith('T'), 'QEMU GDB did not enter the initial stop')
    remote.discover_registers()
    targets = {names[name]: name for name in (*CHECKPOINTS, '_panic', '_panic_trap_to_debugger') if name in names}
    for pc in targets:
        require(remote.packet(f'Z1,{pc:x},4') == 'OK', 'QEMU refused a hardware breakpoint')
    while True:
        require(remote.packet('c').startswith('T05'), 'QEMU stopped outside an execution breakpoint')
        raw = bytes.fromhex(remote.packet('g'))
        values = struct.unpack_from('<33Q', raw)
        pc, pstate = values[32], struct.unpack_from('<I', raw, 264)[0]
        name = targets.get(pc, 'unknown')
        if name not in CHECKPOINTS:
            stop = result['stop'] = {'symbol': name, 'pc': hex(pc)}
            if name == '_panic':
                message = remote.memory(values[0], 256).split(b'\0')[0].decode(errors='replace')
                stop['format'] = message.splitlines()[0]
                if message.startswith('%s at pc 0x%016llx, lr 0x%016llx (saved state:'):
                    text, fault_pc, fault_lr = struct.unpack('<3Q', remote.memory(values[31], 24))
                    stop['exception'] = remote.memory(text, 256).split(b'\0')[0].decode(errors='replace')
                    stop['fault_pc'], stop['fault_lr'] = hex(fault_pc), hex(fault_lr)
                    for register in ('ESR_EL1', 'FAR_EL1'):
                        value = remote.register(register, register.removesuffix('_EL1'))
                        if value is not None:
                            stop[register] = hex(value)
            raise ValueError(f'Unexpected stop at {name}')
        require(case == 'entry', f'Kernel ran with {case.removeprefix("missing-")} missing')
        row = remote.sample(pstate)
        result['checkpoints'].append({'symbol': name, 'pc': hex(pc), **row})
        print(f'{case} {name} EL{row["exception_level"]} SCTLR={row["registers"]["SCTLR_EL1"]} '
              f'TCR={row["registers"]["TCR_EL1"]}', flush=True)
        require([entry['symbol'] for entry in result['checkpoints']] == list(CHECKPOINTS[:len(result['checkpoints'])]),
                'Kernel checkpoints arrived out of order')
        require(row['exception_level'] == 1 and row['mmu_enabled'] and row['tg0_4k'] and row['tg1_4k'],
                'Checkpoint did not run at EL1 with the MMU and both 4 KiB granules')
        require(remote.packet(f'z1,{pc:x},4') == 'OK', 'QEMU refused to release checkpoint')
        if name == '_bsd_init':
            check_user_translation(row)
            policies = registered_policies(remote, names, layout)
            result['mac_policy_counts'] = dict(Counter(row['name'] for row in policies if row['registered']))
            require(all(result['mac_policy_counts'].get(name) == count for name, count in POLICIES.items()),
                    'Required MAC policies did not each register once')
            require(row['pauth_cpu'] and int(row['pac_enable_bits'], 16) == PAC_MASK and
                    all(row['pac_keys_nonzero'].values()), 'Live EL1 pointer authentication was not established')
            result['result'] = 'PASS'
            return


def run_case(directory, case, components, board, names, layout, timeout, qemu=QEMU):
    esp = esp_for(directory, case, components, board)
    serial = directory / 'serial.log'
    variables = directory / 'vars.fd'
    shutil.copyfile(AAVMF / 'AAVMF_VARS.fd', variables)
    result = {'result': 'FAIL', 'checkpoints': []}
    with tempfile.TemporaryDirectory(prefix='dodge-qemu-') as socket_dir:
        gdb = Path(socket_dir) / 'gdb'
        command = [
            qemu, '-L', ROMS, '-M', MACHINE, '-accel', 'tcg', '-cpu', CPU, '-m', str(RAM_MIB), '-smp', '1',
            '-drive', f'if=pflash,format=raw,readonly=on,file={AAVMF / "AAVMF_CODE.fd"}',
            '-drive', f'if=pflash,format=raw,file={variables}',
            '-drive', f'if=none,id=esp,format=raw,readonly=on,file=fat:{esp}',
            '-device', 'virtio-blk-pci,drive=esp,bootindex=0',
            '-device', 'virtio-rng-pci', '-device', 'ramfb',
            '-nic', 'none', '-display', 'none', '-monitor', 'none', '-no-reboot',
            '-serial', f'file:{serial}', '-gdb', f'unix:{gdb},server=on,wait=off', '-S',
        ]
        deadline = time.monotonic() + timeout
        with (directory / 'qemu.log').open('w') as log:
            process = subprocess.Popen(command, stdout=log, stderr=log)
            try:
                def idle():
                    require(process.poll() is None, 'QEMU exited before the expected kernel stop')
                    log = serial_text(serial)
                    if case in CONTROLS and CONTROLS[case] in log and FIRMWARE_RETAINED in log:
                        result['firmware_refusal'] = CONTROLS[case]
                        raise Refused
                    refusal = re.search(r'DARWINBOOT: boot refused: ([^;\r\n]+); firmware retained', log)
                    if refusal:
                        result['firmware_refusal'] = refusal[1]
                        raise ValueError('DarwinBoot refused before kernel handoff')

                with connect(gdb, process, deadline) as stream:
                    remote = Observer(stream, deadline, idle)
                    try:
                        observe(remote, case, names, layout, result)
                    except ValueError as error:
                        if str(error) == 'QEMU entry timed out':
                            try:
                                regs = remote.interrupt()
                                pc, pstate = regs[32:]
                                nearest = max((address, name) for name, address in names.items() if address <= pc)
                                result['timeout_stop'] = {
                                    'pc': hex(pc), 'pstate': hex(pstate), 'nearest_symbol': nearest[1],
                                    'symbol_offset': pc - nearest[0],
                                }
                                (directory / 'timeout-registers.json').write_text(json.dumps([hex(reg) for reg in regs]))
                            except (OSError, ValueError, struct.error):
                                pass
                        raise
            except Refused:
                result['result'] = 'REJECTED'
            except (OSError, ValueError, struct.error) as error:
                result['error'] = str(error)
            finally:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            result['qemu_returncode'] = process.returncode
    log = serial_text(serial)
    result['darwinboot_loaded'] = 'DARWINBOOT: loader v2 installed EL1' in log
    result['firmware_entropy_refreshed'] = ENTROPY_REFRESHED in log
    result['exit_boot_services_requested'] = HANDOFF in log
    if result['result'] != 'FAIL' and (
        not result['darwinboot_loaded'] or
        any(result[key] == (case in CONTROLS)
            for key in ('firmware_entropy_refreshed', 'exit_boot_services_requested'))
    ):
        result.update(result='FAIL', error='Firmware handoff evidence did not match the case')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--case', choices=('entry', *CONTROLS), help='Run one case and keep its report under build/')
    parser.add_argument('--qemu', type=Path, default=QEMU, help='Override the local QEMU 9.2.2 executable')
    parser.add_argument('--timeout', type=int, default=70, help='Seconds allowed per QEMU instance')
    args = parser.parse_args()
    require(args.timeout > 0, 'Timeout must be positive')
    OUT.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix='run-', dir=OUT))
    report = {
        'result': 'FAIL', 'os_profile': PROFILE, 'product': IDENTITY[0],
        'evidence': 'qemu-tcg', 'hardware_tested': False,
        'machine': MACHINE, 'cpu': CPU, 'ram_bytes': RAM_MIB << 20, 'boot_args': BOOT_ARGS, 'cases': {},
    }
    try:
        qemu = args.qemu.resolve()
        report['qemu_version'] = subprocess.check_output([qemu, '--version'], text=True).splitlines()[0]
        require(report['qemu_version'].split()[:4] == ['QEMU', 'emulator', 'version', '9.2.2'],
                'Expected pinned QEMU 9.2.2')
        report['qemu_binary'] = artifact(qemu)
        report['aavmf_code'] = artifact(AAVMF / 'AAVMF_CODE.fd')
        prelink = json.loads((PUBLIC / 'ipados27-kernel-prelink.json').read_text())
        production = json.loads((PUBLIC / 'ipados27-uefi-payload.json').read_text())
        kernel = WORK / 'kernel/kernel.macho'
        require(prelink['result'] == production['result'] == 'PASS' and prelink['prelink_regressions'] == 0 and
                artifact(kernel) == prelink['artifacts']['prelinked'] == production['payload']['kernel'],
                'Production Fileset does not match its zero-regression validation')
        report['kernel'] = prelink['artifacts']['prelinked']
        report['prelink_regressions'] = 0
        firmware = production['firmware']
        require(firmware['darwinboot_revision'].startswith('98f528dd'), 'Wrong DarwinBoot revision')
        report['darwinboot_revision'] = firmware['darwinboot_revision']
        for module in ('UniXNU', 'DarwinBoot'):
            expected, = [row for row in firmware['embedded_modules'] if row['name'] == module]
            require(artifact(EFI / (module + '.efi')) == {key: expected[key] for key in ('bytes', 'sha256')},
                    f'{module} differs from the verified Dodge firmware module')
        board_path = directory / 'production.adt'
        fat = ROOT / production['output'] / 'payload.img'
        subprocess.run(['mcopy', '-i', fat, '::/EFI/UniXNU/Payloads/kernel.macho.adt', board_path],
                       capture_output=True, check=True)
        require(artifact(board_path) == production['payload']['adt'], 'Production ADT differs from its report')
        bundle, report['trust_cache_inputs'] = trust_bundle()
        board = board_path.read_bytes()
        data = kernel.read_bytes()
        image = check_fileset(data)
        native = Image(data, image.entries['com.apple.kernel'][1])
        names = {name: va for va, symbols in native.symbols().items() for name in symbols}
        require(all(name in names for name in (*CHECKPOINTS, '_panic', '_mac_policy_list')),
                'Missing required live XNU symbols')
        layout = policy_layout(directory)
        report['mac_policy_layout'] = layout
        components = {'kernel.macho': data, 'kernel.macho.trustcache': bundle}
        for case in (args.case,) if args.case else ('entry', *CONTROLS):
            report['cases'][case] = run_case(directory / case, case, components, board, names, layout, args.timeout, qemu)
        passed = all(row['result'] == ('PASS' if case == 'entry' else 'REJECTED')
                     for case, row in report['cases'].items())
        report['result'] = ('PASS' if passed else 'FAIL') if not args.case else report['cases'][args.case]['result']
    except (Error, OSError, ValueError, KeyError, StopIteration, subprocess.CalledProcessError, struct.error) as error:
        report['error'] = (str(error) if not isinstance(error, subprocess.CalledProcessError)
                           else f'{Path(error.cmd[0]).name} exited {error.returncode}').replace(str(ROOT) + '/', '')
        if isinstance(error, subprocess.CalledProcessError) and error.stderr:
            (directory / 'host-error.log').write_bytes(error.stderr)
    serialized = json.dumps(report, indent=2) + '\n'
    (directory / 'report.json').write_text(serialized)
    if not args.case:
        REPORT.write_text(serialized)
    print(f'{report["result"]} {directory.relative_to(ROOT)}/report.json', flush=True)
    raise SystemExit(report['result'] not in {'PASS', 'REJECTED'})


if __name__ == '__main__':
    main()
