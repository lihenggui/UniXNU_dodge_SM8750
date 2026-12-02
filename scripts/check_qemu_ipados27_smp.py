#!/usr/bin/env python3
"""Verify the two-vCPU iPadOS 27 QEMU boot and service regressions."""

import argparse
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import time

from check_qemu_ipados27_storage_userspace import PUBLIC, ROOT, PROFILE, qmp, require, run_variant
from unixnu.util import Error

OUT = ROOT / 'build/ipados27-qemu-smp'
REPORT = PUBLIC / 'ipados27-qemu-smp.json'


def appsync_policy(directory):
    patch = ROOT / 'sources/refs/UniXNU-sheng/patches/xnu-12377/sheng-appsync-user-trust.patch'
    fixture = ROOT / 'sources/UniXNU/scripts/appsync/test-trust.c'
    section = patch.read_text().split('+++ b/bsd/kern/appsync_trust.inc\n', 1)[1].split('diff --git ', 1)[0]
    source = ''.join(line[1:] + '\n' for line in section.splitlines() if line.startswith('+'))
    require('appsync_trust_user_code' in source, 'The AppSync trust fixture source changed')
    (directory / 'appsync_trust.inc').write_text(source)
    binary = directory / 'test-appsync-trust'
    command = ['clang-14', '-std=c11', '-O1', '-g', '-Wall', '-Wextra', '-Werror', '-fno-pie', '-no-pie',
               '-fsanitize=address,undefined', '-pthread', '-include', 'bsd/string.h',
               '-I', directory, fixture, '-o', binary, '-lbsd']
    subprocess.run(command, check=True, capture_output=True)
    output = subprocess.check_output([binary], text=True, stderr=subprocess.STDOUT, timeout=30).splitlines()[-1]
    require(output.startswith('PASS: dynamic user trust'), 'AppSync policy regression did not pass')
    return {'result': 'PASS', 'environment': 'host ASan/UBSan with mocked trust cache runtime', 'summary': output}


def observe_smp(remote, monitor, symbols, result, *, cpus=2):
    ready = symbols['_dodge_qemu_services_ready']
    panics = {symbols['_panic'], symbols['_panic_trap_to_debugger']}
    milestones = {symbols[name]: name for name in ('_arm_init', '_kernel_bootstrap', '_InitIOKit', '_bsd_init')}
    for pc in panics | {ready} | milestones.keys():
        require(remote.packet(f'Z1,{pc:x},4') == 'OK', 'QEMU refused an SMP checkpoint')
    cpu_indices = sorted(row['cpu-index'] for row in qmp(monitor, 'query-cpus-fast'))
    require(cpu_indices == list(range(cpus)), 'QEMU did not expose the requested CPU threads')

    def words(symbol, count=1):
        values = struct.unpack('<' + 'I' * count, remote.memory(symbols['_' + symbol], 4 * count))
        return values[0] if count == 1 else list(values)

    while True:
        require(remote.packet('c').startswith('T05'), 'Unexpected QEMU stop before SMP services')
        registers = struct.unpack_from('<33QI', bytes.fromhex(remote.packet('g')))
        pc = registers[32]
        if pc in panics:
            message = remote.memory(registers[0], min(256, 4096 - registers[0] % 4096)).split(b'\0')[0]
            result['startup_at_panic'] = {
                'qemu_cpu_count': len(cpu_indices), 'requested': words('armcpu_smp_requested'),
                'startup_steps': words('armcpu_smp_step', 2), 'timer_interrupts': words('armcpu_core_timer', 2),
                'IPI_interrupts': words('armcpu_core_sgi', 2),
                'running_secondaries': words('armcpu_smp_running'),
                'conduit': words('armcpu_smp_conduit'), 'PSCI_CPU_ON_status': words('armcpu_smp_psci_rc', 2)[1],
                'secondary_mpidr': words('armcpu_smp_seen_mpidr', 2)[1] & 0xffff,
            }
            remote.discover_registers()
            tcr = remote.register('TCR_EL1', 'TCR')
            mask = (1 << (64 - ((tcr >> 16) & 63))) - 1
            stack = registers[29]
            addresses = [registers[30]]
            for _ in range(8):
                if not stack:
                    break
                try:
                    parent, lr = struct.unpack('<QQ', remote.memory(stack, 16))
                except (Error, ValueError):
                    break
                addresses.append((lr & mask) | (0xffffffffffffffff ^ mask))
                if parent <= stack or parent - stack > 4096:
                    break
                stack = parent
            result['panic_stack'] = []
            for address in addresses:
                at, name = max((va, name) for name, va in symbols.items() if va <= address)
                result['panic_stack'].append({'symbol': name, 'offset': address - at})
            raise ValueError(message.decode(errors='replace'))
        require(pc == ready or pc in milestones, 'The service regression checkpoint was not reached')
        result['checkpoints'].append(milestones.get(pc, 'services ready'))
        require(remote.packet(f'z1,{pc:x},4') == 'OK', 'QEMU could not release the SMP breakpoint')
        if pc == ready:
            break

    services = result['services'] = {
        'AES_KAT': words('native_aes_kat_status'),
        'AES_registered': words('native_aes_registered'),
        'AES_0x899_roundtrip': words('dodge_qemu_aes_899_roundtrip'),
        'AES_0x899_calls': words('native_aes_fairplay_key_uses'),
        'AKS_per_user_returns': [hex(status) for status in words('dodge_qemu_aks_per_user', 2)],
    }
    require(services['AES_KAT'] == services['AES_registered'] == services['AES_0x899_roundtrip'] == 1 and
            services['AES_0x899_calls'] >= 2 and services['AKS_per_user_returns'] == ['0xe00002f0'] * 2,
            'The live SoftwareAES or AppleKeyStoreState regression failed')
    if cpus == 1:
        return
    deadline = time.monotonic() + 12
    while True:
        cpu = result['ArmCpu'] = {
            'qemu_cpu_count': len(cpu_indices), 'requested': words('armcpu_smp_requested'),
            'running_secondaries': words('armcpu_smp_running'),
            'startup_steps': words('armcpu_smp_step', 2), 'conduit': words('armcpu_smp_conduit'),
            'GICv3_ready': words('armcpu_gic_ready'),
            'PSCI_CPU_ON_status': words('armcpu_smp_psci_rc', 2)[1],
            'secondary_mpidr': words('armcpu_smp_seen_mpidr', 2)[1] & 0xffff,
            'timer_interrupts': words('armcpu_core_timer', 2), 'IPI_interrupts': words('armcpu_core_sgi', 2),
            'failures': words('armcpu_smp_fail', 2),
        }
        if (cpu['requested'] == cpu['running_secondaries'] == cpu['GICv3_ready'] == 1
                and cpu['conduit'] in (1, 2) and cpu['PSCI_CPU_ON_status'] == 0 and cpu['secondary_mpidr'] == 1
                and min(cpu['timer_interrupts']) and min(cpu['IPI_interrupts']) and not any(cpu['failures'])):
            break
        require(time.monotonic() < deadline, 'ArmCpu did not complete PSCI, per-core timer and IPI checks')
        qmp(monitor, 'cont')
        time.sleep(0.2)
        remote.interrupt()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--timeout', type=int, default=180)
    parser.add_argument('--inputs', type=Path, help='Reuse prepared local root policies and Data seed')
    parser.add_argument('--kernel-dir', type=Path, help='Reuse a verified local QEMU Fileset build')
    parser.add_argument('--services-only', action='store_true', help='Isolate service tests on a single vCPU')
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error('--timeout must be positive')
    OUT.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix='run-', dir=OUT))
    cpus = 1 if args.services_only else 2
    report = {'result': 'FAIL', 'os_profile': PROFILE, 'hardware_tested': False, 'requested_vcpus': cpus}
    try:
        if not args.services_only:
            report['appsync_policy'] = appsync_policy(directory)

        def observer(*values):
            observe_smp(*values, cpus=cpus)

        run_variant(directory, report, args.timeout, observer, inputs=args.inputs, kernel_dir=args.kernel_dir,
                    cpus=cpus, service_test=True)
        report['result'] = 'PASS'
    except (Error, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        if isinstance(error, subprocess.CalledProcessError) and error.stderr:
            (directory / 'error.log').write_bytes(error.stderr)
        report['error'] = str(error).replace(str(ROOT) + '/', '')
    serialized = json.dumps(report, indent=2) + '\n'
    (directory / 'report.json').write_text(serialized)
    if not args.services_only:
        REPORT.write_text(serialized)
    print(f'{report["result"]} {directory.relative_to(ROOT)}/report.json', flush=True)
    return report['result'] != 'PASS'


if __name__ == '__main__':
    raise SystemExit(main())
