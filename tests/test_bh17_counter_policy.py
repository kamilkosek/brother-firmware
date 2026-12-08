"""Check the original project's EMPTY policy on the actual ZA wrapper."""
import importlib.util
import os
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from bh17_patches import BASE, COUNTER_EMPTY_PATCH, suppress_counter_empty, counter_empty_patch, calibration_patches
from build_bh17_diagnostic import color_mask, build
import argparse
from extract_bh17 import inspect

IMAGE = os.environ.get('BROTHER_BH17_IMAGE')
DEPENDENCIES = importlib.util.find_spec('unicorn') is not None


class CounterGuardTests(unittest.TestCase):
    def test_chip_hooks_require_initialized_rule_state(self):
        names = ('count', 'faults', 'response')
        for mask in range(1, 8):
            entries = {name: BASE + 1 for i, name in enumerate(names) if mask & (1 << i)}
            with self.subTest(entries=entries), self.assertRaisesRegex(ValueError, 'initialized rule state'):
                calibration_patches(b'', BASE + 1, chip_entries=entries)

    def test_rejects_foreign_or_already_modified_source(self):
        with self.assertRaisesRegex(ValueError, 'original ZA'):
            suppress_counter_empty(b'foreign')

    def test_policy_input_rejects_ambiguous_or_out_of_range_selections(self):
        for value in ('', 'black,black', 'all,cyan', 'none,magenta', 'red', 'Black', 'cyan,'):
            with self.subTest(value=value), self.assertRaises(argparse.ArgumentTypeError):
                color_mask(value)
        for value in (-1, 16, True, 1.5, '15'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                counter_empty_patch(value)
        self.assertEqual(color_mask('all'), 15)
        self.assertEqual(color_mask('none'), 0)
        self.assertEqual(color_mask('black,cyan'), 5)
        self.assertEqual(color_mask('yellow,magenta'), 10)
        for args in ({'count_based_low_mask': 0}, {'continue_empty_mask': 15},
                     {'calibration': True, 'continue_empty_mask': True},
                     {'calibration': True, 'count_based_low_mask': 16}):
            with self.subTest(args=args), self.assertRaises(ValueError):
                build(None, None, None, **args)


@unittest.skipUnless(IMAGE and DEPENDENCIES, 'Requires BROTHER_BH17_IMAGE and unicorn')
class CounterPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original = inspect(Path(IMAGE).read_bytes())[0]['ZlibRo']
        cls.patched = suppress_counter_empty(cls.original)

    def test_exact_patch_and_source_immutability(self):
        address, before, after = COUNTER_EMPTY_PATCH
        offset = address - BASE
        self.assertEqual(self.original[offset:offset + 4], before)
        self.assertEqual(self.patched[offset:offset + 4], after)
        self.assertEqual(self.patched[:offset], self.original[:offset])
        self.assertEqual(self.patched[offset + 4:], self.original[offset + 4:])
        with self.assertRaises(ValueError):
            suppress_counter_empty(self.patched)

    def test_all_empty_and_near_combinations(self):
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
        from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC
        stop, output, stack = 0x100000, 0x101000, 0x11f000
        flags = struct.unpack_from('<I', self.original, 0x404d31e4 - BASE)[0]
        for mask in (None, *range(16)):
            application = self.original if mask is None else suppress_counter_empty(self.original, mask)
            u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
            u.mem_map(BASE & ~4095, 0x43000000 - (BASE & ~4095))
            u.mem_map(stop, 0x20000)
            u.mem_write(BASE, application)
            current = [0]
            log_calls = []

            def code(uc, address, size, data):
                if address == 0x404d2f6c:
                    uc.reg_write(UC_ARM_REG_R0, current[0])
                    uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
                elif address == 0x40ab2d5e:
                    log_calls.append(current[0])
                    uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
                elif not 0x404d30d4 <= address <= 0x404d3100:
                    raise AssertionError(f'Unexpected native execution {address:#x}')

            def write(uc, access, address, size, value, data):
                self.assertTrue(stack - 16 <= address < stack or
                                output + 2 <= address < output + 4, hex(address))

            u.hook_add(UC_HOOK_CODE, code)
            u.hook_add(UC_HOOK_MEM_WRITE, write)
            for logging in (0, 0x10):
                for value in range(256):
                    with self.subTest(mask=mask, logging=logging, value=value):
                        current[0] = value
                        u.mem_write(output, b'\xab' * 8)
                        u.mem_write(flags, bytes([logging]))
                        u.reg_write(UC_ARM_REG_R0, output)
                        u.reg_write(UC_ARM_REG_SP, stack)
                        u.reg_write(UC_ARM_REG_LR, stop | 1)
                        u.emu_start(0x404d30d5, stop, count=1000)
                        self.assertEqual(u.reg_read(UC_ARM_REG_PC), stop)
                        empty = value & 15 & ~(mask or 0)
                        near = (value >> 4) & ~empty
                        self.assertEqual(u.mem_read(output, 8), b'\xab\xab' + bytes([empty, near]) + b'\xab' * 4)
            self.assertEqual(len(log_calls), 256)


if __name__ == '__main__':
    unittest.main()
