"""Check policy selections in the actual generated payload and native hooks."""
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import unittest

from test_bh17_backend import BackendMachine, TOTALS, IMAGE, DEPENDENCIES, DATA
from test_bh17_web_integration import WebMachine
from build_bh17_diagnostic import read_payload, COLORS

ORDER = (0, 2, 1, 3)


class PolicyMachine(BackendMachine):
    def write(self, uc, access, address, size, value, data):
        if address == 0x4282ed84 + ORDER[self.color] and size == 1:
            return
        super().write(uc, access, address, size, value, data)

    def code(self, uc, address, size, data):
        from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_PC, UC_ARM_REG_LR
        args = [uc.reg_read(r) for r in self.registers]
        if 0x40933df6 <= address < 0x40933dfc or 0x404d30d4 <= address < 0x404d3102:
            return
        if address == 0x40a6f3e2:
            result = -1 if self.options.get('offline') else 0
        elif address == 0x40a704b6:
            assert args[0] == ORDER[self.color]
            result = self.options['sample']
        elif address == 0x40a6949c and args[:2] == [0x596, 1]:
            uc.mem_write(args[2], bytes([self.options['latch']]))
            result = 0
        elif address == 0x404d2f6c:
            result = self.options['counter_flags']
        else:
            return super().code(uc, address, size, data)
        uc.reg_write(UC_ARM_REG_R0, result & 0xffffffff)
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))


@unittest.skipUnless(IMAGE and DEPENDENCIES and os.environ.get('BROTHER_BH17_CONTROL_DIR'),
                     'Requires a generated calibration artifact and private ZA source')
class PolicyIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = Path(os.environ['BROTHER_BH17_CONTROL_DIR'])
        cls.application = (directory / 'patched-ZlibRo.bin').read_bytes()
        cls.payload, cls.entry = read_payload((directory / 'diagnostic.elf').read_bytes())
        cls.manifest = json.loads((directory / 'manifest.json').read_text())
        cls.policy = cls.manifest['ink_policies']

    def test_artifact_and_manifest_describe_the_compiled_policies(self):
        self.assertEqual(hashlib.sha256(self.application).hexdigest(), self.manifest['application_sha256'])
        self.assertEqual(hashlib.sha256(self.payload).hexdigest(), self.manifest['payload_sha256'])
        m = WebMachine(self.application, self.payload, self.entry, method='GET')
        packed = self.policy['count_based_low_mask'] | self.policy['continue_empty_mask'] << 4
        m.u.mem_write(0x41c00d88, struct.pack('<5I', packed, 0, 1, 1, 0))
        html = m.render()
        details = re.search(r'<details>.*?</details>', html, re.S).group(0)
        rows = re.findall(r'<tr>(.*?)</tr>', details)[1:]
        self.assertEqual(len(rows), 4)
        for i, (color, row) in enumerate(zip(COLORS, rows)):
            cells = re.findall(r'<td>(.*?)</td>', row)
            low = bool(self.policy['count_based_low_mask'] & (1 << i))
            continued = bool(self.policy['continue_empty_mask'] & (1 << i))
            self.assertEqual(cells[3], 'Counter' if low else 'Native sensor')
            self.assertEqual(cells[4], 'Continue' if continued else 'Native stop')
            self.assertEqual(self.policy['colors'][color], {
                'low_ink_source': 'counter' if low else 'native',
                'calculated_empty': 'continue' if continued else 'native',
            })
        self.assertEqual(m.writes, [])
        self.assertIn('Rules take effect after Save and are reloaded on restart.', html)

    def test_generated_sensor_hook_obeys_selected_colors_without_storage_writes(self):
        for color in range(4):
            selected = bool(self.policy['count_based_low_mask'] & (1 << color))
            for total in (0, 7999, 8000, 10000):
                for sample in (118, 119):
                    for offline in (False, True):
                        with self.subTest(color=color, total=total, sample=sample, offline=offline):
                            latch = (1 << ORDER[color]) if sample >= 119 else 0
                            m = PolicyMachine(self.application, self.payload, self.entry, color=color,
                                              sample=sample, offline=offline, latch=latch,
                                              rules=self.policy['count_based_low_mask'] |
                                              self.policy['continue_empty_mask'] << 4)
                            slot = TOTALS[color]
                            m.physical[slot:slot + 5] = total.to_bytes(5, 'big')
                            value = m.call(0x40933df6, ORDER[color])
                            self.assertEqual(value, total < 8000 if selected else sample >= 119)
                            self.assertEqual(bool(m.reads), selected)
                            self.assertEqual(m.writes, [])
                            self.assertFalse(m.locked)

    def test_generated_empty_hook_retains_unselected_bits(self):
        mask = self.policy['continue_empty_mask']
        m = PolicyMachine(self.application, self.payload, self.entry,
                          rules=self.policy['count_based_low_mask'] | mask << 4)
        for flags in range(256):
            m.options['counter_flags'] = flags
            m.u.mem_write(DATA, b'\xab' * 8)
            m.call(0x404d30d4, DATA)
            empty = flags & 15 & ~mask
            near = (flags >> 4) & ~empty
            self.assertEqual(m.u.mem_read(DATA, 8), b'\xab\xab' + bytes([empty, near]) + b'\xab' * 4)
        self.assertEqual(m.writes, [])


if __name__ == '__main__':
    unittest.main()
