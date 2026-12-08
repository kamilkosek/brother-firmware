"""Exercise the generated page, parser and backend with native storage code."""
import os
from pathlib import Path
import struct
import unittest

from test_bh17_backend import BackendMachine, IMAGE, DEPENDENCIES, TOTALS, SENSORS
from test_bh17_eeprom import STOP, STACK
from build_bh17_diagnostic import read_payload

WEB = 0x10C000
COLORS = (0, 0x11, 0x12, 0x13)


class WebMachine(BackendMachine):
    def __init__(self, application, payload, entry, color=0, **options):
        super().__init__(application, payload, entry, color=color, **options)
        self.output, self.rendered_levels = [], []
        self.context, self.unit, self.http = WEB, WEB + 0x100, WEB + 0x200
        self.body_address, self.header_address = WEB + 0x400, WEB + 0xC00
        self.u.mem_write(self.context, struct.pack('<I', 0x013106C1))
        self.u.mem_write(self.context + 32, struct.pack('<I', self.unit))
        self.u.mem_write(self.unit + 44, struct.pack('<I', self.http))
        expected = options.get('expected', 9000)
        fields = ('bk', 'y', 'c', 'm')
        body = ('cfw_action=set_levels&cfw_confirm=1&' +
                '&'.join(f'cfw_{name}={options.get("percent", 100)}' for name in fields) +
                f'&cfw_mask={1 << color}&cfw_expect_{fields[color]}={expected}').encode()
        body = options.get('body', body)
        self.u.mem_write(self.body_address, body)
        self.u.mem_write(self.http + 72, struct.pack('<I', self.header_address))
        self.u.mem_write(self.http + 80, struct.pack('<I', self.body_address))
        self.u.mem_write(self.http + 88, struct.pack('<I', self.body_address + len(body)))
        values = {'Content-Length': str(len(body)), 'Origin': options.get('origin', 'http://printer.local'),
                  'Host': 'printer.local', 'Content-Type': 'application/x-www-form-urlencoded'}
        self.headers = {}
        for index, (key, value) in enumerate(values.items()):
            address = WEB + 0x1000 + index * 0x100
            self.u.mem_write(address, value.encode() + b'\0')
            self.headers[key] = address

    def text(self, address):
        value = bytearray()
        for offset in range(2048):
            byte = self.u.mem_read(address + offset, 1)[0]
            if not byte:
                return value.decode('ascii')
            value.append(byte)
        raise AssertionError('Unterminated output or header')

    def code(self, uc, address, size, data):
        from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_PC, UC_ARM_REG_LR, UC_ARM_REG_SP
        a = [uc.reg_read(r) for r in self.registers]
        result = 0
        if address == 0x409D2E9A:
            assert a[0] == self.context and a[2] == 0x419E8874 and self.text(a[3]) == ''
            assert uc.mem_read(uc.reg_read(UC_ARM_REG_SP), 4) == struct.pack('<I', 1)
            uc.reg_write(UC_ARM_REG_SP, STACK)
            uc.mem_write(STACK, struct.pack('<II', 1, 0))
            for register, value in zip(self.registers, (self.context, 2, 3, 4)):
                uc.reg_write(register, value)
            uc.reg_write(UC_ARM_REG_LR, STOP | 1)
            uc.reg_write(UC_ARM_REG_PC, a[1])
            return
        if address == 0x409D2CE4:
            assert a[0] == self.context
            uc.mem_write(a[1], struct.pack('<I', self.options.get('logged', 1)))
        elif address == 0x40E820BE:
            assert a[0] == self.context and self.text(a[1]) == 'REQUEST_METHOD' and a[3] == 16
            method = self.options.get('method', 'POST').encode() + b'\0'
            assert len(method) <= a[3]
            uc.mem_write(a[2], method)
        elif address == 0x40DAE9B2:
            assert a[0] == self.header_address
            result = self.headers[self.text(a[1])]
        elif address == 0x409F266E:
            assert a[0] == self.context
            self.output.append(self.text(a[1]))
        elif address == 0x40E5E3BC:
            assert a == [self.context, 2, 3, 4]
            assert not self.locked and not self.manager_locked and not self.critical
            self.rendered_levels.append(tuple(int.from_bytes(self.physical[p:p + 5], 'big') for p in TOTALS))
        elif address in (0x40A65DF0, 0x40A65F66, 0x40A66022):
            assert a[0] in COLORS
            result = {0x40A65DF0: 10000, 0x40A65F66: 2000, 0x40A66022: 0}[address]
        else:
            return super().code(uc, address, size, data)
        uc.reg_write(UC_ARM_REG_R0, result)
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    def render(self):
        assert self.call(self.entries, self.context) == 0
        return ''.join(self.output)


@unittest.skipUnless(IMAGE and DEPENDENCIES and os.environ.get('BROTHER_BH17_CONTROL_DIR'),
                     'Requires a generated calibration artifact and private ZA source')
class WebIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = Path(os.environ['BROTHER_BH17_CONTROL_DIR'])
        cls.application = (directory / 'patched-ZlibRo.bin').read_bytes()
        cls.payload, cls.entry = read_payload((directory / 'diagnostic.elf').read_bytes())

    def machine(self, **options):
        return WebMachine(self.application, self.payload, self.entry, **options)

    def test_post_calibrates_selected_color_before_rendering(self):
        for color in range(4):
            for percent in (1, 50, 100):
                with self.subTest(color=color, percent=percent):
                    m = self.machine(color=color, percent=percent)
                    html = m.render()
                    self.assertIn('Saved and read back.', html)
                    total = 10000 - percent * 100
                    expected = [9000] * 4
                    expected[color] = total
                    self.assertEqual(m.rendered_levels, [tuple(expected)])
                    for i in range(4):
                        self.assertEqual(m.call(0x40A66140, COLORS[i]), percent if i == color else 10)
                        if i != color:
                            self.assertEqual(m.ram_bytes()[i], m.initial_ram[i])
                            self.assertEqual(m.physical[SENSORS[i]:SENSORS[i] + 4], (1000).to_bytes(4, 'big'))
                    self.assertFalse(m.locked or m.manager_locked or m.critical)
                    self.assertLess(len(html), 16384)

    def test_get_auth_origin_stale_and_busy_do_not_write(self):
        for options in ({'method': 'GET'}, {'logged': 0}, {'origin': 'http://other.local'},
                        {'expected': 8999}, {'busy': True}):
            with self.subTest(options=options):
                m = self.machine(**options)
                self.assertNotIn('Saved and read back.', m.render())
                self.assertEqual(m.physical, m.before)
                self.assertEqual(m.writes, [])
                self.assertEqual(m.ram_bytes(), m.initial_ram)

    def test_uncertain_storage_avoids_further_native_rendering(self):
        m = self.machine(unlock_error=True)
        self.assertIn('Storage state is uncertain.', m.render())
        self.assertEqual(m.rendered_levels, [])


if __name__ == '__main__':
    unittest.main()
