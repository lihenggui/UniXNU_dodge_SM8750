"""Read-only QEMU GDB observation and XNU MAC policy list decoding."""

import socket
import struct
import time
import xml.etree.ElementTree as ET

from native_driver_build import require


class Remote:
    """The read/continue subset of GDB RSP; never writes kernel registers or RAM."""
    def __init__(self, stream, deadline, idle):
        self.stream, self.deadline, self.idle = stream, deadline, idle
        stream.settimeout(0.5)

    def read(self, count):
        result = bytearray()
        while len(result) < count:
            require(time.monotonic() < self.deadline, 'QEMU entry timed out')
            try:
                part = self.stream.recv(count - len(result))
            except socket.timeout:
                self.idle()
                continue
            require(part, 'QEMU GDB disconnected')
            result.extend(part)
        return bytes(result)

    def packet(self, message):
        data = message.encode()
        self.stream.sendall(b'$' + data + b'#' + f'{sum(data) % 256:02x}'.encode())
        return self.receive()

    def receive(self):
        while self.read(1) != b'$':
            pass
        data = bytearray()
        while True:
            value = self.read(1)
            if value == b'#':
                break
            data.extend(value)
        require(int(self.read(2), 16) == sum(data) % 256, 'Invalid QEMU GDB checksum')
        self.stream.sendall(b'+')
        return data.decode()

    def memory(self, address, size):
        reply = self.packet(f'm{address:x},{size:x}')
        require(not reply.startswith('E'),
                f'QEMU refused a bounded memory read at {address:#x} ({size} bytes): {reply}')
        data = bytes.fromhex(reply)
        require(len(data) == size, 'Short QEMU memory read')
        return data

    def xml(self, filename):
        result = ''
        while True:
            reply = self.packet(f'qXfer:features:read:{filename}:{len(result):x},fff')
            require(reply[:1] in ('m', 'l'), 'QEMU omitted register metadata')
            result += reply[1:]
            if reply[0] == 'l':
                # QEMU 6.2 uses xi:include without declaring the xi prefix.
                return ET.fromstring(result.replace('xi:include', 'include'))

    def system_registers(self):
        result = {}
        for include in self.xml('target.xml').iter():
            if not include.tag.endswith('include'):
                continue
            for register in self.xml(include.attrib['href']).iter('reg'):
                name = register.attrib['name']
                if name == 'SCTLR':
                    name = 'SCTLR_EL1'
                if name in ('SCTLR_EL1', 'TCR_EL1', 'TTBR0_EL1', 'TTBR1_EL1'):
                    raw = bytes.fromhex(self.packet('p' + format(int(register.attrib['regnum']), 'x')))
                    result[name] = int.from_bytes(raw, 'little')
        require(len(result) == 4, 'QEMU omitted the actual EL1 translation registers')
        return result


def registered_policies(remote, names, layout):
    header = remote.memory(names['_mac_policy_list'], layout['list_bytes'])
    loaded, maximum, last = [struct.unpack_from('<I', header, layout[key])[0] for key in ('numloaded', 'max', 'maxindex')]
    entries, = struct.unpack_from('<Q', header, layout['entries'])
    require(0 < loaded <= maximum <= 64 and last < maximum and entries, 'Invalid live MAC policy list')
    result = []
    for index in range(last + 1):
        pointer, = struct.unpack('<Q', remote.memory(entries + index * layout['element_bytes'], 8))
        if not pointer:
            continue
        data = remote.memory(pointer, layout['conf_bytes'])
        label, = struct.unpack_from('<Q', data, layout['mpc_name'])
        operations, = struct.unpack_from('<Q', data, layout['mpc_ops'])
        flags, = struct.unpack_from('<I', data, layout['mpc_runtime_flags'])
        text = remote.memory(label, 64)
        require(b'\0' in text and operations, 'Incomplete live MAC policy')
        result.append({'name': text.split(b'\0')[0].decode(), 'registered': bool(flags & layout['registered_flag']),
                       'record': hex(pointer), 'original_operations': hex(operations)})
    require(len(result) == loaded and len({row['name'] for row in result}) == loaded,
            'MAC policies are missing or duplicated')
    return result
