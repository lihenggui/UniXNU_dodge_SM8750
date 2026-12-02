#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
import hashlib
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import build_dodge_adt27 as adt
from unixnu.devicetree import node


COMPATIBLE = {
    'Sm8750Platform': 'qcom,sm8750-gcc', 'Ufs': 'qcom,sm8750-ufshc',
    'Power': 'oplus,mms_gauge', 'Security27': 'qcom,trng', 'Display27': 'qcom,sm8750-mdss',
    'Gpu27': 'qcom,adreno-gpu-gen8-0-1', 'Video27': 'qcom,sm8750-vidc',
    'Input27': 'synaptics,tcm-spi-hbp', 'HapticsIr27': 'qcom,pmih010x-swr-haptics',
    'Usb27': 'qcom,dwc-usb3-msm', 'Wifi27': 'qcom,cnss-peach', 'Bluetooth27': 'qcom,peach-bt',
    'Baseband27': 'qcom,sun-modem-pas', 'Audio27': 'qcom,sun-adsp-pas',
    'Sensors27': 'oplus,sensor-devinfo', 'Camera27': 'qcom,cam-req-mgr', 'NfcFp27': 'nxp,sn-vbat',
}
FIXTURE_SHA256 = '0615accfe2a4c34cd2466107a5bf01e35c9613073aa774fdbdf96dc369ab38ba'


def fixture(*additional):
    return node('device-tree', [('model', b'iPad17,3\0'), ('compatible', b'J820AP\0AppleARM\0')],
                [node(name, [('opaque', b'\xff\x02\x00')], [node(name + '-child')])
                 for name in ('chosen', 'arm-io', 'cpus', 'defaults')] + list(additional))


class DodgeAdtTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.nodes, cls.ram, _ = adt.subsystem_properties()

    def test_all_subsystems_exact_round_trip_and_deterministic_hash(self):
        base = fixture()
        merged, report = adt.build(base)
        repeat, _ = adt.build(base)
        self.assertEqual(merged, repeat)
        self.assertEqual(hashlib.sha256(merged).hexdigest(), FIXTURE_SHA256)
        self.assertEqual(report['sha256'], FIXTURE_SHA256)
        self.assertEqual(report['subsystems_injected'], 17)
        self.assertFalse(report['hardware_tested'])
        tree = adt.parse_adt(merged)
        children = {path.rsplit('/', 1)[1]: entry.properties for path, entry in tree.items()
                    if path.startswith('/dodge-hardware/')}
        self.assertEqual(children.keys(), COMPATIBLE.keys())
        for name, compatible in COMPATIBLE.items():
            with self.subTest(subsystem=name):
                values = children[name]
                self.assertEqual(values['compatible'], compatible.encode() + b'\0')
                for prop in ('reg', 'interrupts', 'smmu-stream'):
                    self.assertEqual(values.get(prop), self.nodes[name].get(prop))
        self.assertEqual(tree['/'].properties['compatible'], b'J820AP\0AppleARM\0oneplus,dodge\0qcom,sm8750\0')
        self.assertEqual(tree['/'].properties['dodge-installed-ram'], struct.pack('<Q', 24 << 30))
        self.assertEqual(tree['/dodge-hardware'].properties['hardware-model'], b'PJZ110\0')
        self.assertEqual(tree['/dodge-hardware'].properties['firmware-model'], b'CPH2653\0')
        ufs = children['Ufs']
        self.assertEqual(list(struct.iter_unpack('<QQ', ufs['reg'])),
                         [(0x1d84000, 0x3000), (0x1d88000, 0x18000), (0x1da5000, 0x2000),
                          (0x1da4000, 0x10), (0x1d80000, 0x2000)])
        self.assertEqual(struct.unpack('<3I', ufs['interrupts']), (0, 265, 4))
        self.assertEqual(struct.unpack('<I', ufs['smmu-stream']), (0x60,))
        self.assertEqual(struct.unpack('<5I', children['Input27']['interrupts']), (0, 357, 4, 162, 8200))
        self.assertEqual(struct.unpack('<2I', children['Wifi27']['smmu-stream']), (0x1400, 0x1401))
        self.assertEqual(struct.unpack('<3I', children['Gpu27']['smmu-stream']), (0, 1, 5))
        self.assertEqual(struct.unpack('<2I', children['Display27']['smmu-stream']), (0x800, 0x801))
        self.assertEqual(struct.unpack('<2I', children['Audio27']['smmu-stream']), (0x1001, 0x1041))
        self.assertNotIn('reg', children['NfcFp27'])

    def test_apple_properties_byte_for_byte(self):
        base = bytearray(fixture())
        start = adt.parse_adt(base)['/arm-io'].properties_end - 40
        struct.pack_into('<I', base, start + 32, 0x80000003)
        base[start + 39] = 0x42
        before = adt.parse_adt(bytes(base))
        after = adt.parse_adt(adt.inject(bytes(base), self.nodes, self.ram))
        for path, entry in before.items():
            for key, record in entry.records.items():
                if (path, key) != ('/', 'compatible'):
                    self.assertEqual(after[path].records[key], record)
        self.assertEqual(before['/arm-io'].records['opaque'][-1], 0x42)

    def test_malformed_binary(self):
        base = fixture()
        for blob in (b'', base[:11], base[:-1], base + b'\0', b'\0' * 8,
                     node('wrong-root'), node('device-tree', children=[node('bad/name')]),
                     node('device-tree', [('name', b'duplicate\0')]),
                     node('device-tree', [('valid', b'123')])[:-1]):
            with self.subTest(length=len(blob)), self.assertRaises(ValueError):
                adt.parse_adt(blob)

    def test_duplicate_tree_nodes_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Duplicate ADT node'):
            adt.inject(fixture(node('chosen')), self.nodes, self.ram)
        with self.assertRaisesRegex(ValueError, 'already present'):
            adt.inject(fixture(node('dodge-hardware')), self.nodes, self.ram)
        with self.assertRaisesRegex(ValueError, 'already present'):
            adt.inject(adt.inject(fixture(), self.nodes, self.ram), self.nodes, self.ram)


if __name__ == '__main__':
    unittest.main()
