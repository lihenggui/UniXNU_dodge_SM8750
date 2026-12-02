#!/usr/bin/env python3
"""Verify the iPadOS 27 ramfb console and VirtIO input in QEMU."""

import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import time

from check_qemu_ipados27_storage_userspace import PUBLIC, ROOT, PROFILE, qmp, require, run_variant
from unixnu.util import Error

OUT = ROOT / 'build/ipados27-qemu-desktop'
REPORT = PUBLIC / 'ipados27-qemu-desktop.json'


def ppm(path):
    with path.open('rb') as stream:
        require(stream.readline().strip() == b'P6', 'screendump is not a binary PPM')
        width, height = map(int, stream.readline().split())
        require(stream.readline().strip() == b'255' and 0 < width <= 16384 and 0 < height <= 16384,
                'Invalid screendump geometry or depth')
        pixels = stream.read()
    require(len(pixels) == width * height * 3, 'Truncated screendump')
    return width, height, pixels


def register_values(remote):
    return struct.unpack_from('<33QI', bytes.fromhex(remote.packet('g')))


def observe_desktop(directory, remote, monitor, symbols, result):
    before = directory / 'before.ppm'
    after = directory / 'screen.ppm'
    targets = {symbols['_dodge_qemu_desktop_start']: 'before', symbols['_dodge_qemu_desktop_ready']: 'ready',
               symbols['_panic']: 'panic', symbols['_panic_trap_to_debugger']: 'panic'}
    for pc in targets:
        require(remote.packet(f'Z1,{pc:x},4') == 'OK', 'QEMU refused a desktop checkpoint')
    for checkpoint in ('before', 'ready'):
        require(remote.packet('c').startswith('T05'), 'Unexpected QEMU stop at the desktop checkpoint')
        values = register_values(remote)
        pc = values[32]
        if targets.get(pc) == 'panic':
            message = remote.memory(values[0], min(256, 4096 - values[0] % 4096)).split(b'\0')[0]
            raise ValueError(message.decode(errors='replace'))
        require(targets.get(pc) == checkpoint, f'Desktop checkpoint {checkpoint} was not reached')
        result['checkpoints'].append(checkpoint)
        require(remote.packet(f'z1,{pc:x},4') == 'OK', 'QEMU could not release the desktop breakpoint')
        qmp(monitor, 'screendump', {'filename': str(before if checkpoint == 'before' else after)})
    geometry = struct.unpack('<3I', remote.memory(symbols['_dodge_qemu_desktop_geometry'], 12))
    ready, = struct.unpack('<I', remote.memory(symbols['_native_gop_ready'], 4))
    width, height, pixels = ppm(after)
    previous_width, previous_height, previous = ppm(before)
    require(ready == 1 and geometry[:2] == (width, height) == (previous_width, previous_height)
            and geometry[2] >= width * 4, 'The QEMU screendump does not match the published GOP mode')
    colors = set(zip(pixels[0::3], pixels[1::3], pixels[2::3]))
    changed = sum(a != b for a, b in zip(zip(pixels[0::3], pixels[1::3], pixels[2::3]),
                                         zip(previous[0::3], previous[1::3], previous[2::3])))
    result['screen'] = {'width': width, 'height': height, 'stride_bytes': geometry[2],
                        'unique_colors': len(colors), 'changed_pixels': changed,
                        'pixel_sha256': hashlib.sha256(pixels).hexdigest(),
                        'presentation': 'XNU text console over GOP ramfb'}
    require(len(colors) > 1 and changed > 0, 'The XNU console did not change the visible GOP frame')

    def input_state():
        fields = ('ready', 'errors', 'key_down', 'key_up', 'x', 'y', 'frames')
        return {field: int.from_bytes(remote.memory(symbols['_dodge_qemu_hid_' + field], 4), 'little')
                for field in fields}

    initial = input_state()
    require(initial['ready'] == 3 and initial['key_down'] == initial['key_up'] == initial['frames'] == 0,
            'VirtIO keyboard and tablet queues are not ready and empty')
    qmp(monitor, 'cont')
    coords = (8192, 16384)
    commands = [
        {'type': 'key', 'data': {'down': down, 'key': {'type': 'qcode', 'data': 'a'}}} for down in (True, False)
    ]
    commands.extend({'type': 'abs', 'data': {'axis': axis, 'value': value}}
                    for axis, value in zip(('x', 'y'), coords))
    for event in (commands[:1], commands[1:2], commands[2:]):
        qmp(monitor, 'input-send-event', {'events': event})
    end = time.monotonic() + 8
    while True:
        time.sleep(0.1)
        remote.interrupt()
        state = result['input'] = input_state()
        if (state['errors'] == 0 and state['key_down'] > 0 and state['key_up'] > 0 and state['frames'] > 0
                and (state['x'], state['y']) == coords):
            return
        require(time.monotonic() < end, 'QMP inputs did not reach both guest event queues')
        qmp(monitor, 'cont')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--timeout', type=int, default=180)
    parser.add_argument('--inputs', type=Path, help='Reuse prepared local root policies and Data seed')
    parser.add_argument('--kernel-dir', type=Path, help='Reuse a verified local QEMU Fileset build')
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error('--timeout must be positive')
    OUT.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix='run-', dir=OUT))
    report = {'result': 'FAIL', 'os_profile': PROFILE, 'hardware_tested': False}
    try:
        def observer(*values):
            observe_desktop(directory, *values)
        run_variant(directory, report, args.timeout, observer, inputs=args.inputs, kernel_dir=args.kernel_dir,
                    desktop=True)
        (directory / 'screen.ppm').replace(OUT / 'screen.ppm')
        report['result'] = 'PASS'
    except (Error, OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        report['error'] = str(error).replace(str(ROOT) + '/', '')
    serialized = json.dumps(report, indent=2) + '\n'
    (directory / 'report.json').write_text(serialized)
    REPORT.write_text(serialized)
    print(f'{report["result"]} {directory.relative_to(ROOT)}/report.json', flush=True)
    return report['result'] != 'PASS'


if __name__ == '__main__':
    raise SystemExit(main())
