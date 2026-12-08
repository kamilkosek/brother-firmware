"""Execute the legacy completion path without performing hardware flashing."""
import json
import os
from pathlib import Path
import struct
import unittest

from test_bh17_backend import IMAGE, DEPENDENCIES
from extract_bh17 import inspect
from bh17_patches import BASE


@unittest.skipUnless(IMAGE and DEPENDENCIES and os.environ.get('BROTHER_BH17_CONTROL_DIR'),
                     'Requires a generated calibration artifact and private ZA source')
class UpdateFinishTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sections, _ = inspect(Path(IMAGE).read_bytes())
        cls.original = sections['ZlibRo']
        directory = Path(os.environ['BROTHER_BH17_CONTROL_DIR'])
        cls.patched = (directory / 'patched-ZlibRo.bin').read_bytes()
        cls.manifest = json.loads((directory / 'manifest.json').read_text())

    def machine(self, application):
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB
        from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_SP
        u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        u.mem_map(0x40000000, 0x03000000)
        u.mem_map(0x100000, 0x20000)
        u.mem_write(BASE, application)
        u.reg_write(UC_ARM_REG_SP, 0x11f000)
        u.reg_write(UC_ARM_REG_LR, 0x100001)
        return u

    def test_native_flash_setup_suppresses_internal_reboot_in_legacy_mode(self):
        from unicorn import UC_HOOK_CODE
        from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2
        from unicorn.arm_const import UC_ARM_REG_R3, UC_ARM_REG_R5, UC_ARM_REG_PC, UC_ARM_REG_LR, UC_ARM_REG_SP
        for mode, suppressed in ((1, 1), (5, 0)):
            u = self.machine(self.original)
            calls = []
            stubs = {0x4043a830: 1, 0x4043ca60: 0xe0000000, 0x4043ca7a: 0x2000000,
                     0x4043cc8e: 4096, 0x4043cab6: 0, 0x4043df38: 0, 0x4043d918: 0}

            def hook(uc, address, size, data):
                if address in stubs:
                    calls.append(address)
                    uc.reg_write(UC_ARM_REG_R0, stubs[address])
                    uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
                elif address in (0x4043defc, 0x4044003a):
                    calls.append(address)
                    if address == 0x4043defc:
                        uc.emu_stop()

            u.hook_add(UC_HOOK_CODE, hook)
            for reg, value in ((UC_ARM_REG_R0, 0x41e91848), (UC_ARM_REG_R1, 7),
                               (UC_ARM_REG_R2, mode), (UC_ARM_REG_R3, 0)):
                u.reg_write(reg, value)
            u.emu_start(0x4043f84b, 0x100000, count=500000)
            self.assertEqual(u.reg_read(UC_ARM_REG_PC), 0x100000)
            self.assertEqual(u.reg_read(UC_ARM_REG_R0), 1)
            self.assertEqual(struct.unpack('<I', u.mem_read(0x41ea68a0, 4))[0], suppressed)
            u.reg_write(UC_ARM_REG_R5, 0x41ea6848)
            u.reg_write(UC_ARM_REG_SP, 0x11e000)
            u.mem_write(0x11e034, struct.pack('<9I', *([0] * 8 + [0x100001])))
            u.emu_start(0x40440033, 0x100000, count=100)
            self.assertEqual(calls[-1], 0x4044003a if suppressed else 0x4043defc)
            if suppressed:
                self.assertEqual(u.reg_read(UC_ARM_REG_PC), 0x100000)
                self.assertEqual(u.reg_read(UC_ARM_REG_R0), 0)

    def finish(self, application, result, *, flash_returns=True, initial_mask=0xff):
        from unicorn import UC_HOOK_CODE
        from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_PC, UC_ARM_REG_LR
        from unicorn.arm_const import UC_ARM_REG_R4, UC_ARM_REG_R5
        u = self.machine(application)
        u.mem_map(0xd7e00000, 0x1000)
        u.mem_write(0xd7e00104, struct.pack('<I', initial_mask))
        u.mem_write(0x105008, struct.pack('<I', 0x10000000))
        calls = []
        visited = {}

        def hook(uc, address, size, data):
            visited[address] = visited.get(address, 0) + 1
            if visited[address] > 10:
                uc.emu_stop()
            if address == 0x40a8a230:
                calls.append('lock')
            elif address == 0x4089175c:
                service = uc.reg_read(UC_ARM_REG_R1)
                self.assertIn(service, (0x1003c, 0x2013c))
                uc.reg_write(UC_ARM_REG_PC, 0x40f4bcb0 if service == 0x1003c else 0x40f4bce0)
            elif address == 0x40f4bea8:
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            elif address == 0x4044003e:
                self.assertEqual(struct.unpack('<I', uc.mem_read(0xd7e00104, 4))[0], 8)
                self.assertEqual((uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1)),
                                 (0x10000044, 27897044))
                calls.append('flash')
                if not flash_returns:
                    uc.emu_stop()
                    return
                uc.reg_write(UC_ARM_REG_R0, result & 0xffffffff)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            elif address == 0x40a69288:
                calls.append('finish')
                uc.reg_write(UC_ARM_REG_R0, 0xdeadbeef)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            elif address == 0x4046f284:
                self.fail('Manual update completion must not invoke the watchdog')

        u.hook_add(UC_HOOK_CODE, hook)
        u.reg_write(UC_ARM_REG_R4, 0x105000)
        u.reg_write(UC_ARM_REG_R5, 27897044 + 0x44)
        u.emu_start(0x4060a5f5, 0x100000, count=2000)
        self.assertNotEqual(u.reg_read(UC_ARM_REG_PC), 0x100000)
        self.assertEqual(struct.unpack('<I', u.mem_read(0xd7e00104, 4))[0], 8)
        return calls, u.reg_read(UC_ARM_REG_PC)

    def test_completion_preserves_native_halt_after_flash(self):
        for result in (0, 1, 2, 3, 4, -1):
            with self.subTest(result=result):
                calls, pc = self.finish(self.patched, result)
                self.assertEqual(calls, ['lock', 'flash', 'finish'])
                self.assertEqual(pc, 0x4060a608)
        calls, _ = self.finish(self.patched, 0, flash_returns=False)
        self.assertEqual(calls, ['lock', 'flash'])

    def test_legacy_receiver_bytes_are_unchanged(self):
        start, end = 0x4060a58c - BASE, 0x4060a60c - BASE
        self.assertEqual(self.patched[start:end], self.original[start:end])
        for patch in self.manifest['instruction_patches']:
            patch_start = patch['address'] - BASE
            patch_end = patch_start + len(bytes.fromhex(patch['after']))
            self.assertFalse(patch_start < end and patch_end > start)


if __name__ == '__main__':
    unittest.main()
