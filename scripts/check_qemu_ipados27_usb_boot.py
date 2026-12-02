#!/usr/bin/env python3
"""Verify the packaged Phase 8 kernel and ADT on QEMU 9.2.2 virt."""
# SPDX-License-Identifier: BSD-2-Clause-Patent
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import time
import tomllib

import build_dodge_adt27 as adt
import build_dodge_production_kernel27 as production
from build_dodge_usb_boot27 import IMAGE, OUT, USB_KEXTS
from build_ipados27_payload import SLOT_BYTES, boot_menu
import check_qemu_ipados27_entry as qemu
from check_qemu_ipados27_storage_userspace import qmp, virtual_smp_tree
from unixnu.devicetree import read_fdt
from unixnu.util import Error
from validate_ipados27_kernel import PROFILE, ROOT, Image, artifact, check_fileset, require

REPORT = ROOT / 'reports/public/ipados27-usb-boot-8core-gpu.json'
CPUS = 8
CASES = ('usb-8core-gpu-ufs-blocked', 'ufs-unblocked-toggle', 'adt-8core-17subsystems-audit')
GPU_FLAGS = {
    'gpu-power=9', 'gpu-metal=1', 'gpu-dcvs=1', 'gpu-addon=1', 'fb-gpu=1', 'fb-bgra=1',
    'dpu-scanout=2', 'vsync=120', 'vsync-fixed=1', 'offline-mobile-graphics-load=1',
    'offline-mobile-graphics-client=1', 'offline-legacy-register=1', 'offline-legacy-gop=1',
}


def synthetic_disk(path):
    with path.open('xb') as stream:
        stream.truncate(32 << 20)
    subprocess.run(['sgdisk', '--disk-guid=04822f46-85b3-4b4f-a986-c2013d7cc501',
                    '--new=1:2048:0', '--typecode=1:0700', '--change-name=1:DodgeQemuUSB',
                    '--partition-guid=1:04822f46-85b3-4b4f-a986-c2013d7cc502', path],
                   check=True, capture_output=True)
    subprocess.run(['sgdisk', '--verify', path], check=True, capture_output=True)
    return path


def usb_devices(monitor):
    controller = any((device['id']['vendor'], device['id']['device']) == (0x1b36, 0x000d)
                     for bus in qmp(monitor, 'query-pci') for device in bus['devices'])
    storage = qmp(monitor, 'human-monitor-command', {'command-line': 'info usb'})
    medium = any(entry.get('device') == 'usbdisk' and entry.get('inserted', {}).get('ro') and
                 entry.get('qdev') for entry in qmp(monitor, 'query-block'))
    require(controller and 'Product QEMU USB MSD' in storage and medium,
            'QEMU did not expose the xHCI controller and GPT USB mass-storage device')
    return {'controller': 'qemu-xhci', 'device': 'usb-storage', 'drive': 'usbdisk', 'gpt': True,
            'read_only': True, 'qemu_attachment_verified': True}


def observe_armcpu(remote, monitor, names, result):
    indices = sorted(entry['cpu-index'] for entry in qmp(monitor, 'query-cpus-fast'))
    require(indices == list(range(CPUS)), 'QEMU did not expose eight vCPUs')
    require(remote.packet(f'z1,{names[production.WIFI_CHECKPOINT]:x},4') == 'OK',
            'QEMU refused to release the Wi-Fi checkpoint')
    panics = {names['_panic'], names['_panic_trap_to_debugger']}
    timer = names['_rtclock_intr']

    def words(symbol, count=1):
        values = struct.unpack(f'<{count}I', remote.memory(names['_armcpu_' + symbol], 4 * count))
        return values[0] if count == 1 else list(values)

    end = min(remote.deadline, time.monotonic() + 20)
    remote.deadline = end
    while True:
        cpu = result['ArmCpu'] = {
            'qemu_cpu_count': len(indices), 'requested': words('smp_requested'),
            'running_secondaries': words('smp_running'), 'startup_steps': words('smp_step', CPUS),
            'conduit': words('smp_conduit'), 'GICv3_ready': words('gic_ready'),
            'PSCI_CPU_ON_status': words('smp_psci_rc', CPUS)[1:],
            'secondary_mpidrs': [value & 0xffffff for value in words('smp_seen_mpidr', CPUS)[1:]],
            'timer_interrupts': words('core_timer', CPUS), 'IPI_interrupts': words('core_sgi', CPUS),
            'failures': words('smp_fail', CPUS),
        }
        require(not any(cpu['failures']), 'ArmCpu recorded a secondary startup failure')
        if (cpu['requested'] == cpu['GICv3_ready'] == 1 and cpu['conduit'] in (1, 2) and
                cpu['running_secondaries'] == CPUS - 1 and cpu['startup_steps'][1:] == [7] * (CPUS - 1) and
                cpu['PSCI_CPU_ON_status'] == [0] * (CPUS - 1) and
                cpu['secondary_mpidrs'] == indices[1:] and
                min(cpu['timer_interrupts']) > 0 and min(cpu['IPI_interrupts']) > 0):
            return
        require(time.monotonic() < end, f'ArmCpu did not complete PSCI, timers and IPIs: {cpu}')
        require(remote.packet(f'Z1,{timer:x},4') == 'OK', 'QEMU refused the timer checkpoint')
        require(remote.packet('c').startswith('T05'), 'QEMU did not stop at a timer or panic checkpoint')
        state = struct.unpack_from('<33QI', bytes.fromhex(remote.packet('g')))
        require(state[32] not in panics, 'XNU panicked while observing secondary CPUs')
        require(state[32] == timer and remote.packet(f'z1,{timer:x},4') == 'OK',
                'QEMU stopped outside the timer checkpoint')
        require(remote.packet('s').startswith('T05'), 'QEMU could not step past the timer checkpoint')


def run_case(directory, case, base, components, board, nodes, names, layout, disk, args, timeout):
    directory.mkdir()
    blocked = case != CASES[1]
    audit = case == CASES[2]
    if audit:
        nodes = {**nodes, '/': {**nodes['/'], 'dodge-production-adt': board}}
    extra = [arg for arg in qemu.BOOT_ARGS.split() if not arg.startswith('cpus=')]
    extra += ['armcpu-edge=1', 'ml-timeout-lock-panic-scale=40']
    case_args = ['dodge-ufs-block=0' if arg == 'dodge-ufs-block=1' and not blocked else arg for arg in args]
    arguments = ' '.join([*case_args, *extra, *(['dodge-adt-audit=1'] if audit else [])])
    esp = qemu.esp_for(directory, 'entry', components, board, tree=nodes, boot_args=arguments)
    if audit:
        packaged = adt.parse_adt((esp / 'EFI/UniXNU/Payloads/kernel.macho.adt').read_bytes())
        require(packaged['/'].properties['dodge-production-adt'] == board, 'Guest ADT does not carry the packaged blob')
    serial, variables = directory / 'serial.log', directory / 'vars.fd'
    shutil.copyfile(qemu.AAVMF / 'AAVMF_VARS.fd', variables)
    with tempfile.TemporaryDirectory(prefix='dodge-usb-qemu-') as sockets, (directory / 'qemu.log').open('w') as log:
        gdb, monitor = Path(sockets) / 'gdb', Path(sockets) / 'qmp'
        command = [*base,
                   '-drive', f'if=pflash,format=raw,readonly=on,file={qemu.AAVMF / "AAVMF_CODE.fd"}',
                   '-drive', f'if=pflash,format=raw,file={variables}',
                   '-drive', f'if=none,id=esp,format=raw,readonly=on,file=fat:{esp}',
                   '-device', 'virtio-blk-pci,drive=esp,bootindex=0',
                   '-drive', f'if=none,id=usbdisk,format=raw,readonly=on,file={disk}',
                   '-device', 'qemu-xhci', '-device', 'usb-storage,drive=usbdisk',
                   '-device', 'virtio-rng-pci', '-device', 'ramfb', '-nic', 'none',
                   '-display', 'none', '-monitor', 'none', '-no-reboot', '-serial', f'file:{serial}',
                   '-qmp', f'unix:{monitor},server=on,wait=off', '-gdb', f'unix:{gdb},server=on,wait=off', '-S']
        end = time.monotonic() + timeout
        process = subprocess.Popen(command, stdout=log, stderr=log)
        evidence = {'boot_args': arguments}
        try:
            def idle():
                require(process.poll() is None, 'QEMU exited before verification completed')
                require('DARWINBOOT: boot refused:' not in qemu.serial_text(serial), 'DarwinBoot refused the USB Fileset')

            with qemu.connect(gdb, process, end) as stream:
                remote = qemu.Observer(stream, end, idle)
                try:
                    evidence.update(production.observe(remote, names, layout, 'adt-audit' if audit else case,
                                                       board, block_ufs=blocked, use_usb_root=True,
                                                       fault_watch_at_hook=True))
                except ValueError as error:
                    if str(error) == 'QEMU entry timed out':
                        try:
                            qmp(monitor, 'stop')
                            registers = qmp(monitor, 'human-monitor-command', {'command-line': 'info registers -a'})
                            (directory / 'timeout-registers.log').write_text(registers)
                            remote.deadline = time.monotonic() + 5
                            fields = {'smp_running': 1, 'smp_step': CPUS, 'smp_psci_rc': CPUS,
                                      'smp_fail': CPUS, 'core_timer': CPUS, 'core_sgi': CPUS}
                            evidence['timeout_armcpu'] = {
                                key: list(struct.unpack(f'<{count}I', remote.memory(names['_armcpu_' + key], 4 * count)))
                                for key, count in fields.items()
                            }
                        except (OSError, ValueError, struct.error) as diagnostic:
                            evidence['timeout_diagnostic_error'] = str(diagnostic)
                    raise
                graphics = {}
                for field in ('load_status', 'client_init', 'client_released'):
                    at = names['_native_mobile_graphics_' + field]
                    graphics[field], = struct.unpack('<i', remote.memory(at, 4))
                require(graphics == {'load_status': 0, 'client_init': 1, 'client_released': 1},
                        f'Original IOMobileGraphicsFamily client probe did not complete: {graphics}')
                evidence['mobile_graphics_probe'] = graphics
                evidence['usb'] = usb_devices(monitor)
                observe_armcpu(remote, monitor, names, evidence)
        except (OSError, ValueError, struct.error) as error:
            evidence['result'] = 'FAIL'
            (directory / 'failure.json').write_text(json.dumps(evidence, indent=2) + '\n')
            raise ValueError(f'{case}: {error}') from error
        finally:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
    console = qemu.serial_text(serial)
    require(all(signal in console for signal in (qemu.HANDOFF, qemu.ENTROPY_REFRESHED,
                                                  'DARWINBOOT: loader v2 installed EL1')),
            'DarwinBoot handoff and ESP entropy refresh did not complete')
    evidence['kernel'] = {'sha256': hashlib.sha256(components['kernel.macho']).hexdigest()}
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qemu', type=Path, default=qemu.QEMU)
    parser.add_argument('--timeout', type=int, default=120)
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error('--timeout must be positive')
    OUT.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix='verify-', dir=OUT))
    report = {'result': 'FAIL', 'os_profile': PROFILE, 'hardware_tested': False, 'cases': {}}
    try:
        version = subprocess.check_output([args.qemu, '--version'], text=True).splitlines()[0]
        require(version == 'QEMU emulator version 9.2.2', 'Expected pinned QEMU 9.2.2')
        report.update(qemu_version=version, machine=qemu.MACHINE, cpu=qemu.CPU, requested_vcpus=CPUS,
                      accelerator='tcg,thread=single', fault_monitor='Dodge board glue boot hook',
                      usb_observation='QEMU controller and read-only synthetic disk attachment',
                      gpu_observation='Boot arguments, IOMobileGraphicsFamily probe and matching IOKit service',
                      gpu_rendering_verified=False, usb_root_mount_verified=False)
        build = json.loads((OUT / 'build-report.json').read_text())
        kernel, board, image = OUT / 'kernel.macho', OUT / 'production.adt', OUT / IMAGE
        verified_image = {key: build['boot_img'][key] for key in ('bytes', 'sha256')}
        checks = ('prelink_regressions', 'missing_sites_above_policy', 'stubbed_sites_above_policy')
        require(build['result'] == 'PASS' and all(build[key] == 0 for key in checks) and
                artifact(image) == verified_image and image.stat().st_size <= SLOT_BYTES and
                artifact(kernel) == build['kernel'] and artifact(board) == build['production_adt'],
                'Packaged artifacts differ from the verified build')
        report.update({key: build[key] for key in (*checks, 'usb_kexts_count', 'boot_img_bytes', 'kernel')})
        report.update(boot_image=verified_image, production_adt=build['production_adt'],
                      dodge_drivers_count=build['drivers_linked_count'],
                      iokit_classes_count=len(build['symbol_audit']['user_client_classes']),
                      armcpu_linked=build['armcpu_linked'])
        data, tree = kernel.read_bytes(), board.read_bytes()
        fileset = check_fileset(data, USB_KEXTS)
        native = Image(data, fileset.entries['com.apple.kernel'][1])
        names = production.names_in(native)
        require({'_ArmSmmu4KAttachStreams', '_ArmSmmu4KProgramDisabledContext',
                 '_ArmSmmu4KLiveMapContextBatchExclusive'} <= names.keys(),
                'ArmSmmu4K was lost from the packaged A830 kernel')
        report['arm_smmu_4k_linked'] = True
        layout = qemu.policy_layout(directory)
        packaged = build['boot_img']['components']
        require(set(packaged) == {'kernel.macho.gpuaddon', 'kernel.macho.trustcache'},
                'Expected packaged NativeAdrenoMetal, Turnip and their trust cache')
        components = {'kernel.macho': data}
        for name, expected in packaged.items():
            blob = (OUT / name).read_bytes()
            require(len(blob) == expected['bytes'] and hashlib.sha256(blob).hexdigest() == expected['sha256'],
                    f'{name} differs from the packaged input')
            components[name] = blob
        report['graphics_payload'] = packaged
        config = tomllib.loads((ROOT / 'board.toml').read_text())['payload']
        require(boot_menu(config) == build['boot_img']['menu'], 'Checked-in profile differs from packaged menu')
        flags = build['boot_img']['menu'][0]['args'].split()
        require(GPU_FLAGS | {'cpus=8', 'smp=1', 'armcpu-spi-ipi=1', 'armcpu-self-ipi=1', 'cpufreq=4',
                             'usb=1', 'dodge-usb-root=1', 'dodge-ufs-block=1',
                             'aks=1', 'aks-sls=3', 'appsync=1'} <= set(flags),
                'Default menu misses required CPU, GPU or USB profile flags')
        base = [args.qemu.resolve(), '-L', qemu.ROMS, '-M', qemu.MACHINE, '-accel', 'tcg,thread=single',
                '-cpu', qemu.CPU, '-m', str(qemu.RAM_MIB), '-smp', str(CPUS)]
        fdt = directory / 'virt.dtb'
        subprocess.run([*base, '-M', f'{qemu.MACHINE},dumpdtb={fdt}', '-nodefaults', '-nographic'],
                       check=True, capture_output=True)
        nodes = virtual_smp_tree(tree, list(read_fdt(fdt.read_bytes()).walk()), CPUS)
        disk = synthetic_disk(directory / 'usb-gpt.img')
        for case in CASES:
            report['cases'][case] = run_case(directory / case, case, base, components, tree, nodes, names,
                                              layout, disk, flags, args.timeout)
        report.update(result='PASS', qemu_smp_cpus_online=CPUS, gpu_acceleration_enabled=True,
                      ufs_runtime_switch_verified=True)
    except (Error, OSError, KeyError, ValueError, struct.error, subprocess.SubprocessError) as error:
        if isinstance(error, subprocess.CalledProcessError):
            report['error'] = f'{Path(error.cmd[0]).name} exited {error.returncode}'
            if error.stderr:
                (directory / 'host-error.log').write_bytes(error.stderr)
        else:
            report['error'] = str(error).replace(str(ROOT) + '/', '')
        print(f'FAIL: {report["error"]}')
    adt.write_report(directory / 'report.json', report)
    adt.write_report(REPORT, report)
    print(f'{report["result"]}: {REPORT.relative_to(ROOT)} ({directory.relative_to(ROOT)})')
    return report['result'] != 'PASS'


if __name__ == '__main__':
    raise SystemExit(main())
