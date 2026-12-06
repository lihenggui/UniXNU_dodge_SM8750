#!/usr/bin/env python3
"""Add captured Dodge subsystem resources to an iPad17,3 Apple Device Tree."""
# SPDX-License-Identifier: BSD-2-Clause-Patent
import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import tempfile

from extract_dodge_hardware_inventory import runtime_path, translation
from validate_ipados27_kernel import ROOT
from unixnu.cli import parser as unixnu_parser
from unixnu.config import Context
from unixnu.devicetree import compile_hardware, generate, node, read_fdt, registers
from unixnu.util import Error

OUT = ROOT / 'build/ipados27-production-kernel'
REPORT = ROOT / 'reports/public/ipados27-dodge-adt.json'
CONTAINER = 'dodge-hardware'
REGISTRY = ROOT / 'drivers/DodgeBoardGlue27/DodgeBoardRegistry27.cpp'
REQUIRED_NODES = {'/chosen', '/arm-io', '/cpus', '/defaults'}
IDENTITY = (b'oneplus,dodge', b'qcom,sm8750')


@dataclass
class Entry:
    properties: dict
    records: dict
    start: int
    properties_end: int
    children: int
    end: int


def parse_adt(blob):
    """Validate structure and retain the original bytes of every property record."""
    entries = {}

    def read(offset, parent, depth):
        start = offset
        if depth > 64 or offset + 8 > len(blob):
            raise ValueError('Truncated or excessively deep Apple device tree')
        props, child_count = struct.unpack_from('<II', blob, offset)
        offset += 8
        if not props or props > (len(blob) - offset) // 36:
            raise ValueError('Invalid ADT property count')
        values, records = {}, {}
        for _ in range(props):
            if offset + 36 > len(blob):
                raise ValueError('Truncated ADT property header')
            raw_name, raw_length = struct.unpack_from('<32sI', blob, offset)
            key, terminator, padding = raw_name.partition(b'\0')
            if not key or not terminator or any(padding):
                raise ValueError('Invalid ADT property name')
            key = key.decode('ascii')
            length = raw_length & 0x7fffffff
            value_at = offset + 36
            end = value_at + ((length + 3) & ~3)
            if end > len(blob) or key in values:
                raise ValueError('Duplicate or truncated ADT property')
            values[key] = blob[value_at:value_at + length]
            records[key] = blob[offset:end]
            offset = end

        name = values.get('name', b'')
        if not name.endswith(b'\0') or not re.fullmatch(rb'[^/\x00-\x20\x7f]+', name[:-1]):
            raise ValueError('Invalid or missing ADT node name')
        name = name[:-1].decode('ascii')
        if parent is None and name != 'device-tree':
            raise ValueError('Invalid ADT root node')
        path = '/' if parent is None else parent.rstrip('/') + '/' + name
        if path in entries:
            raise ValueError(f'Duplicate ADT node {path}')
        entry = entries[path] = Entry(values, records, start, offset, child_count, offset)
        if child_count > (len(blob) - offset) // 48:
            raise ValueError('Invalid ADT child count')
        for _ in range(child_count):
            offset = read(offset, path, depth + 1)
        entry.end = offset
        return offset

    if read(0, None, 0) != len(blob):
        raise ValueError('Trailing ADT bytes')
    return entries


def descriptors():
    rows = re.findall(r'\{Subsystem::(\w+), "(\w+)", "([^"]+)", (?:nullptr|"[^"]+")\},',
                      REGISTRY.read_text())
    if len(rows) != 17 or len({name for _, name, _ in rows}) != 17 or any(
            subsystem != name for subsystem, name, _ in rows):
        raise ValueError('Expected 17 unique board registry descriptors')
    if len({compatible for _, _, compatible in rows}) != 17:
        raise ValueError('Duplicate board registry compatibility')
    return {name: compatible for _, name, compatible in rows}


def number(value):
    return int(value, 0) if isinstance(value, str) else value


def cells(values):
    return b''.join(struct.pack('<I', number(value)) for value in values)


def string_list(values):
    return b''.join(value.encode('ascii') + b'\0' for value in values)


def property_record(name, value):
    return struct.pack('<32sI', name.encode(), len(value)) + value + bytes(-len(value) % 4)


def cpu_properties():
    platform = json.loads((ROOT / 'hardware/dodge-platform-memory.json').read_text())
    topology = platform['cpu_topology']
    captured = {entry['path']: entry for entry in topology['cpus']}
    clusters = topology['clusters']
    if [entry['core_count'] for entry in clusters] != [6, 2] or len(captured) != 8:
        raise ValueError('Expected eight captured CPUs in the Dodge 6+2 topology')
    timer, = [entry for entry in platform['components']['psci_timer']['runtime_nodes']
              if 'arm,armv8-timer' in entry['compatible'] and entry['enabled_in_runtime_tree']]
    psci, = [entry for entry in platform['components']['psci_timer']['runtime_nodes']
             if 'arm,psci-1.0' in entry['compatible'] and entry['enabled_in_runtime_tree']]
    if psci['properties']['method'] != 'smc':
        raise ValueError('Dodge PSCI requires the captured SMC conduit')
    frequency = timer['properties']['clock-frequency']
    cpus = {}
    for cluster, entries in enumerate(clusters):
        if len(entries['cpu_paths']) != entries['core_count']:
            raise ValueError('Dodge CPU inventory has an incomplete cluster')
        for core, path in enumerate(entries['cpu_paths']):
            entry = captured.pop(path)
            affinity = number(entry['mpidr'])
            if (affinity != (cluster << 16 | core << 8) or not entry['enabled_in_runtime_tree'] or
                    entry['properties']['enable-method'] != 'psci'):
                raise ValueError(f'Invalid captured Dodge CPU {path}')
            cpus[f'cpu{len(cpus)}'] = {
                'reg': cells([affinity]),
                'state': b'waiting\0' if cpus else b'running\0',
                'device_type': b'cpu\0',
                'compatible': string_list(entry['compatible']),
                'status': b'okay\0',
                'enable-method': b'psci\0',
                'timebase-frequency': cells([frequency]),
                'cluster-type': cells([ord('P' if cluster else 'M')]),
                'cluster-id': cells([cluster]),
                'cluster-core-id': cells([core]),
            }
    return cpus, {'compatible': string_list(psci['compatible']), 'method': b'smc\0',
                  'cpu-on': cells([0xc4000003])}


def inventory_resources(capture):
    def load(slug):
        return json.loads((ROOT / f'hardware/dodge-{slug}.json').read_text())

    def component(slug, key, *, prefix='/soc/', compatible=None):
        return [entry for entry in load(slug)['components'][key]['runtime_nodes']
                if entry['enabled_in_runtime_tree'] and entry['path'].startswith(prefix) and
                (compatible is None or compatible in entry['compatible'])]

    def only(entries):
        entry, = entries
        return entry

    # Several inventories summarize their endpoint without copying every cell
    # of its parent controller. Read those records from the same hash-pinned FDT.
    platform = load('platform-memory')
    memory_doc = platform['dram']
    capture_identity = json.loads((ROOT / 'hardware/cph2653.json').read_text())['source']
    raw = runtime_path(capture).read_bytes()
    if (len(raw) != capture_identity['dtb_bytes'] or
            hashlib.sha256(raw).hexdigest() != capture_identity['dtb_sha256']):
        raise ValueError('Runtime FDT differs from the Dodge inventories')
    tree = read_fdt(raw)
    indexed = {}

    def index(entry, path=''):
        indexed[path] = entry
        for child in entry.children:
            index(child, path + '/' + child.name)

    index(tree)
    iommu_cells = {entry.scalar('phandle'): entry.scalar('#iommu-cells')
                   for entry in indexed.values()
                   if 'phandle' in entry.properties and '#iommu-cells' in entry.properties}

    def captured(path):
        entry = indexed[path]
        if not entry.enabled():
            raise ValueError(f'Disabled runtime resource {path}')
        regs = []
        for base, size in registers(entry):
            physical = translation(entry, base, size) if size else None
            if physical is not None:
                regs.append({'physical': number(physical), 'bytes': size})
        streams = []
        specifiers = entry.cells('iommus')
        pos = 0
        while pos < len(specifiers):
            count = iommu_cells[specifiers[pos]]
            if count < 1 or pos + count >= len(specifiers):
                raise ValueError(f'Malformed IOMMU specifier at {path}')
            streams.append({'stream_id': specifiers[pos + 1]})
            pos += count + 1
        return {'path': path, 'reg': regs, 'properties': {
            key: entry.cells(key) for key in ('interrupts', 'interrupts-extended') if key in entry.properties},
            'references': {'iommus': streams}}

    def explicit(path, regs, irqs=(), streams=()):
        return {'path': path, 'reg': regs, 'properties': {'interrupts': irqs},
                'references': {'iommus': [{'stream_id': sid} for sid in streams]}}

    gpu = load('gpu')
    native = load('native-a830')
    gpu_nodes = [explicit(path, [
        {'physical': reg['start'], 'bytes': reg['bytes']} for reg in regs],
        gpu['interrupt_specifiers'][path], native['sids'].values() if i == 0 else ())
                 for i, (path, regs) in enumerate(gpu['register_windows'].items())]
    touch = load('peripherals')['touch']
    touch_bus = f"/soc/qcom,qupv3_1_geni_se@{number(touch['wrapper_base']):x}/spi@{number(touch['se_base']):x}"
    touch_compatible = load('input')['compatible']
    touch_endpoint = only([path for path, entry in indexed.items()
                           if path.startswith(touch_bus + '/') and touch_compatible in entry.strings('compatible')
                           and entry.enabled()])
    touch_resources = captured(touch_bus)
    if touch_resources['reg'] != [{'physical': number(touch['se_base']), 'bytes': touch['se_bytes']}]:
        raise ValueError('Touch GENI capture differs from its inventory')
    touch_resources['references'] = {'iommus': [{'stream_id': touch['stream_id']}]}

    wifi = load('wifi')
    wifi_rc = captured(wifi['pcie_node'])
    if [(number(reg['physical']), reg['bytes']) for reg in wifi['registers']] != [
            (reg['physical'], reg['bytes']) for reg in wifi_rc['reg']]:
        raise ValueError('PCIe capture differs from the Wi-Fi inventory')
    wifi_rc['references'] = {'iommus': [{'stream_id': sid} for sid in wifi['iommu_streams'].values()]}
    panel = only(component('power', 'selected_panel_backlight'))
    display = captured(panel['path'].rsplit('/', 1)[0])
    # DPU contexts belong to the display block. The USB inventory also
    # contains the integrated DP endpoint and its separate controller IRQ.
    display_contexts = [captured('/soc/qcom,smmu_sde_' + kind + '_cb') for kind in ('unsec', 'sec')]
    audio_dma = captured('/soc/spf_core_platform/qcom,msm-audio-ion')
    entropy = load('entropy')
    gcc = captured(load('touch-clock')['gcc_node'])
    if [(number(r['physical']), r['bytes']) for r in gcc['reg']] != [tuple(native['windows']['gcc'])]:
        raise ValueError('GCC capture differs from the platform inventory')
    resources = {
        'Sm8750Platform': [gcc, *component('platform-memory', 'gic'), *component('platform-memory', 'tlmm'),
                           *component('platform-memory', 'smem_glink_ipcc', compatible='qcom,ipcc'),
                           *component('platform-memory', 'rpmh_cmd_db'), *component('platform-memory', 'spmi'),
                           *component('platform-memory', 'smmu', prefix='/soc/apps-smmu@')],
        'Ufs': component('ufs', 'host') + component('ufs', 'phy'),
        'Power': component('power', 'fuel_gauge') + component('power', 'thermal_controllers') +
                 component('power', 'cpu_dvfs'),
        'Security27': [explicit('/soc/rng@' + entropy['physical'][2:],
                                [{'physical': entropy['physical'], 'bytes': entropy['bytes']}])],
        'Display27': [display, *display_contexts] + component('usb', 'dp_alt_mode', compatible='qcom,dp-display'),
        'Gpu27': gpu_nodes,
        'Video27': (component('video', 'codec') + component('video', 'clock_power_controller') +
                    component('video', 'codec_context_banks')),
        'Input27': [touch_resources, captured(touch_endpoint)],
        'HapticsIr27': (component('haptics-nfc-fp', 'haptics') + component('haptics-nfc-fp', 'buttons') +
                        component('sensors', 'infrared_transmitter')),
        'Usb27': component('usb', 'dwc3') + component('usb', 'phys'),
        'Wifi27': component('bluetooth', 'wlan') + [wifi_rc],
        'Bluetooth27': component('bluetooth', 'bluetooth_power') +
                       component('bluetooth', 'uart', compatible='qcom,msm-geni-serial-hs') +
                       component('bluetooth', 'bluetooth_soundwire'),
        'Baseband27': (component('modem-gnss', 'modem_pas_pil_mss', compatible='qcom,sun-modem-pas') +
                       component('modem-gnss', 'smem_glink') + component('modem-gnss', 'ipa')),
        'Audio27': component('audio', 'adsp_lpass') + component('audio', 'soundwire') + [audio_dma],
        'Sensors27': component('sensors', 'ssc_slpi_qmi') + component('sensors', 'hall'),
        'Camera27': component('camera-flash', 'camera_pipeline') + component('camera-flash', 'flash_torch'),
        'NfcFp27': component('haptics-nfc-fp', 'nfc') + component('haptics-nfc-fp', 'fingerprint'),
    }
    if memory_doc['installed_bytes'] != 24 << 30 or memory_doc['installed_gib'] != 24:
        raise ValueError('Expected Dodge 24 GiB RAM metadata')
    return resources, memory_doc['installed_bytes'], capture_identity['dtb_sha256']


def subsystem_properties(capture=None):
    resources, dram, capture_sha = inventory_resources(capture)
    compat = descriptors()
    if resources.keys() != compat.keys():
        raise ValueError('Inventory coverage differs from board registry')
    nodes = {}
    for name, compatible in compat.items():
        if not resources[name]:
            raise ValueError(f'No capture evidence for {name}')
        regs, irqs, streams, irq_sources, irq_lengths = [], [], [], [], []
        for entry in resources[name]:
            for reg in entry.get('reg', ()):
                if 'physical' in reg and reg['bytes']:
                    base, size = number(reg['physical']), reg['bytes']
                    if base < 0 or size < 1 or base + size > 1 << 64:
                        raise ValueError(f'Invalid MMIO range for {name}')
                    if (base, size) not in regs:
                        regs.append((base, size))
            for key in ('interrupts', 'interrupts-extended'):
                if specifier := entry.get('properties', {}).get(key):
                    irqs.extend(specifier)
                    irq_sources.append(entry['path'] + ':' + key)
                    irq_lengths.append(len(specifier))
            for ref in entry.get('references', {}).get('iommus', ()):
                sid = number(ref['stream_id'])
                if not 0 <= sid <= 0xffff:
                    raise ValueError(f'Invalid SMMU stream for {name}')
                if sid not in streams:
                    streams.append(sid)
        nodes[name] = {
            'compatible': string_list([compatible]),
            'status': b'okay\0',
            **({'reg': b''.join(struct.pack('<QQ', *reg) for reg in regs)} if regs else {}),
            **({'interrupts': cells(irqs), 'interrupt-cell-count': cells(irq_lengths),
                'interrupt-source': string_list(irq_sources)} if irqs else {}),
            **({'smmu-stream': cells(streams)} if streams else {}),
        }
    return nodes, dram, capture_sha


def inject(base, nodes, ram_bytes, cpus=None, psci=None):
    original = parse_adt(base)
    root = original['/']
    if root.properties.get('model') != b'iPad17,3\0' or not REQUIRED_NODES <= original.keys():
        raise ValueError('Expected the iPad17,3 base ADT with its core Apple nodes')
    if f'/{CONTAINER}' in original or 'dodge-installed-ram' in root.properties:
        raise ValueError('Dodge resources already present in base ADT')
    compat = root.properties.get('compatible', b'').split(b'\0')
    if not compat or compat[-1] or not all(compat[:-1]) or not compat[:-1]:
        raise ValueError('Invalid base ADT compatibility list')
    records = dict(root.records)
    if missing := [key for key in IDENTITY if key not in compat]:
        old = root.properties['compatible']
        flag, = struct.unpack_from('<I', records['compatible'], 32)
        value = old + b'\0'.join(missing) + b'\0'
        records['compatible'] = (records['compatible'][:32] +
                                 struct.pack('<I', (flag & 0x80000000) | len(value)) +
                                 value + bytes(-len(value) % 4))
    ram = struct.pack('<Q', ram_bytes)
    records['dodge-installed-ram'] = property_record('dodge-installed-ram', ram)
    intc = original.get('/arm-io/intc')
    intc_phandle = (intc.properties.get('AAPL,phandle') or intc.properties.get('phandle')) if intc else None
    injected_nodes = {
        name: ({**props, 'interrupt-parent': intc_phandle}
               if (intc_phandle and 'interrupts' in props and 'interrupt-parent' not in props)
               else props)
        for name, props in nodes.items()
    }
    board_props = [
        ('compatible', string_list(key.decode() for key in IDENTITY)),
        ('#address-cells', cells([2])), ('#size-cells', cells([2])),
        ('dodge-installed-ram', ram), ('hardware-model', b'PJZ110\0'),
        ('firmware-model', b'CPH2653\0'),
    ]
    if intc_phandle:
        board_props.append(('interrupt-parent', intc_phandle))
    board = node(CONTAINER, board_props,
                 [node(name, props.items()) for name, props in injected_nodes.items()])
    if cpus is None:
        cpus, psci = cpu_properties()
    cpu_root = original['/cpus']
    old_cpus = {path for path, entry in original.items() if path.startswith('/cpus/') and
                path.count('/') == 2 and (entry.properties.get('device_type') == b'cpu\0' or
                                          path.removeprefix('/cpus/') in cpus)}
    other_children = [base[entry.start:entry.end] for path, entry in original.items()
                      if path.startswith('/cpus/') and path.count('/') == 2 and path not in old_cpus]
    cpu_tree = (struct.pack('<II', len(cpu_root.records), len(other_children) + len(cpus)) +
                b''.join(cpu_root.records.values()) +
                b''.join(node(name, props.items()) for name, props in cpus.items()) +
                b''.join(other_children))
    replacements = [(cpu_root.start, cpu_root.end, cpu_tree)]
    chosen = original.get('/chosen')
    if chosen and 'kernel-ctrr-to-be-enabled' not in chosen.records:
        chosen_record = (struct.pack('<II', len(chosen.records) + 1, chosen.children) +
                         b''.join(chosen.records.values()) +
                         property_record('kernel-ctrr-to-be-enabled', cells([0])) +
                         base[chosen.properties_end:chosen.end])
        replacements.append((chosen.start, chosen.end, chosen_record))
    if intc and intc_phandle and 'AAPL,phandle' not in intc.records:
        if intc.children:
            raise ValueError('Expected /arm-io/intc to be a leaf node')
        intc_record = (struct.pack('<II', len(intc.records) + 1, 0) +
                       b''.join(intc.records.values()) +
                       property_record('AAPL,phandle', intc_phandle))
        replacements.append((intc.start, intc.end, intc_record))
    added = [board]
    if old_psci := original.get('/psci'):
        if old_psci.children or any(key in old_psci.properties and old_psci.properties[key] != value
                                   for key, value in psci.items()):
            raise ValueError('Base ADT PSCI differs from the Dodge capture')
        extra = [property_record(key, value) for key, value in psci.items() if key not in old_psci.records]
        psci_record = (struct.pack('<II', len(old_psci.records) + len(extra), 0) +
                       b''.join(old_psci.records.values()) + b''.join(extra))
        replacements.append((old_psci.start, old_psci.end, psci_record))
    else:
        added.insert(0, node('psci', psci.items()))
    output = bytearray(struct.pack('<II', len(records), root.children + len(added)) +
                       b''.join(records.values()))
    cursor = root.properties_end
    for start, end, replacement in sorted(replacements):
        output += base[cursor:start]
        output += replacement
        cursor = end
    output = bytes(output + base[cursor:] + b''.join(added))
    result = parse_adt(output)
    for path, entry in original.items():
        if any(path == cpu or path.startswith(cpu + '/') for cpu in old_cpus):
            continue
        for key, record in entry.records.items():
            if path == '/' and key == 'compatible' and missing:
                continue
            if result[path].records[key] != record:
                raise ValueError(f'Apple property changed at {path}/{key}')
    if any(
            result[f'/{CONTAINER}/{name}'].properties != {'name': name.encode() + b'\0', **props}
            for name, props in injected_nodes.items()):
        raise ValueError('Injected subsystem did not survive ADT round-trip')
    if any(result[f'/cpus/{name}'].properties != {'name': name.encode() + b'\0', **props}
           for name, props in cpus.items()):
        raise ValueError('Dodge CPU topology did not survive ADT round-trip')
    return output


def build(base, capture=None):
    nodes, ram, capture_sha = subsystem_properties(capture)
    cpus, psci = cpu_properties()
    result = inject(base, nodes, ram, cpus, psci)
    return result, {
        'result': 'PASS', 'hardware_tested': False, 'base_model': 'iPad17,3',
        'base_sha256': hashlib.sha256(base).hexdigest(), 'sha256': hashlib.sha256(result).hexdigest(),
        'bytes': len(result), 'capture_sha256': capture_sha, 'installed_ram_bytes': ram,
        'subsystems_injected': len(nodes), 'apple_property_records_preserved': True,
        'base_cpu_entries_replaced': True,
        'cpu_nodes': len(cpus), 'psci_method': 'smc', 'psci_cpu_on': '0xc4000003',
        'cpu_topology': [{'name': name, 'mpidr': hex(struct.unpack('<I', props['reg'])[0]),
                          'cluster': struct.unpack('<I', props['cluster-id'])[0],
                          'core_class': 'prime' if props['cluster-type'] == cells([ord('P')]) else 'performance'}
                         for name, props in cpus.items()],
        'root_compatible_appended_if_missing': True,
        'capture_basis': 'Dodge JSON inventories and their SHA-256-verified runtime FDT',
        'subsystems': {name: {
            'compatible': props['compatible'][:-1].decode(),
            'mmio_ranges': len(props.get('reg', b'')) // 16,
            'interrupt_cells': len(props.get('interrupts', b'')) // 4,
            'smmu_streams': len(props.get('smmu-stream', b'')) // 4,
        } for name, props in nodes.items()},
    }


def base_adt(out, seed=None, *, trust=False, addon=False):
    ctx = Context(unixnu_parser().parse_args(
        ['tree', '-D', str(ROOT), '--out', str(out), '-j', '4']))
    if seed is None:
        seed = os.environ.get('UNIXNU_UNIQUE_CHIP_ID') or json.loads(
            (ROOT / '.cache/platform.json').read_text())['unique_chip_id']
    return generate(compile_hardware(ctx), ctx.board, unique_chip_id=seed, trust=trust, addon=addon)


def write_private(path, blob):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as file:
        file.write(blob)
    Path(file.name).replace(path)


def write_report(path, report):
    serialized = json.dumps(report, indent=2) + '\n'
    if '/home/' in serialized:
        raise ValueError('ADT report contains an absolute home path')
    write_private(path, serialized.encode())
    path.chmod(0o644)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--base', type=Path, help='Base iPad17,3 binary ADT, or generate the Format 2 handoff')
    cli.add_argument('--runtime-dtb', type=Path, help='Override the location of the pinned offline runtime capture')
    cli.add_argument('--output', type=Path, default=OUT / 'production.adt')
    cli.add_argument('--report', type=Path, default=REPORT)
    args = cli.parse_args()
    try:
        base = args.base.read_bytes() if args.base else base_adt(OUT / 'adt-base')
        output, report = build(base, args.runtime_dtb)
        write_private(args.output, output)
        write_report(args.report, report)
        print(f'PASS: {report["cpu_nodes"]} Oryon CPUs; {report["subsystems_injected"]} Dodge subsystems; '
              f'{len(output):,} ADT bytes')
    except (Error, OSError, ValueError, KeyError, struct.error) as error:
        cli.exit(1, f'ADT build failed: {error}\n')


if __name__ == '__main__':
    main()
