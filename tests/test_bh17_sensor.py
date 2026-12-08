"""Run the ZA sensor replacement and native debounce/publish functions."""
import importlib.util
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from build_bh17_diagnostic import PAYLOAD_BASE, read_payload

DEPENDENCIES = all(importlib.util.find_spec(name) for name in ('ziglang', 'unicorn'))
IMAGE = os.environ.get('BROTHER_BH17_IMAGE')
STOP, STACK = 0x100000, 0x11f000
ORDER = (0, 2, 1, 3)
COLORS = (0, 0x11, 0x12, 0x13)


@unittest.skipUnless(DEPENDENCIES, 'Requires ziglang and unicorn')
class SensorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import ziglang
        cls.directory = tempfile.TemporaryDirectory(prefix='bh17-sensor-')
        cls.addClassCleanup(cls.directory.cleanup)
        directory = Path(cls.directory.name)
        linker = directory / 'sensor.ld'
        linker.write_text(f'''ENTRY(cfw_count_based_sensor)
PHDRS {{ payload PT_LOAD FLAGS(5); }}
SECTIONS {{ . = {PAYLOAD_BASE:#x};
.text : {{ *(.text*) *(.rodata*) }} :payload
.data : {{ *(.data*) *(.bss*) *(COMMON) }} :payload
ASSERT(SIZEOF(.data) == 0, "Writable state")
/DISCARD/ : {{ *(.ARM.exidx*) *(.ARM.extab*) *(.comment*) *(.note*) }} }}
''')
        stub = directory / 'storage.c'
        stub.write_text('''#include "eeprom.h"
#include "policies.h"
struct bh17_rules bh17_rules_get(void) { struct bh17_rules r = {BH17_COUNT_BASED_LOW_MASK, 0}; return r; }
int bh17_rules_blocked(void) { return 0; }
enum bh17_eeprom_result bh17_eeprom_begin(struct bh17_eeprom_transaction *t, unsigned c)
{ return ((enum bh17_eeprom_result (*)(void *, unsigned))(uintptr_t)0x100401)(t, c); }
enum bh17_eeprom_result bh17_eeprom_end(struct bh17_eeprom_transaction *t)
{ return ((enum bh17_eeprom_result (*)(void *))(uintptr_t)0x100501)(t); }
int bh17_calibration_active(void)
{ return ((int (*)(void))(uintptr_t)0x100601)(); }
''')
        elf = directory / 'sensor.elf'
        cls.command = [str(Path(ziglang.__file__).parent / 'zig'), 'cc',
                        '-target', 'thumb-freestanding-eabi',
                        '-mcpu=generic+v7a-neon-vfp2-vfp3-vfp4', '-mthumb', '-mfloat-abi=soft',
                        '-ffreestanding', '-fno-builtin', '-fno-stack-protector', '-Oz',
                        '-Wall', '-Wextra', '-Werror', '-nostdlib', '-Wl,-T,' + str(linker),
                        '-Wl,--entry=cfw_count_based_sensor',
                        '-I', str(ROOT / 'profiles/mfc-j5730dw-za'),
                        str(ROOT / 'profiles/mfc-j5730dw-za/sensor.c'), str(stub), '-o', str(elf)]
        cls.environment = dict(os.environ, ZIG_GLOBAL_CACHE_DIR=str(directory / 'global'),
                               ZIG_LOCAL_CACHE_DIR=str(directory / 'local'))
        cls.elf_path = elf
        subprocess.run(cls.command, check=True, env=cls.environment)
        cls.payload, cls.entry = read_payload(elf.read_bytes())

    def run_sensor(self, channel, *, sample=200, total=0, near=0, offline=False,
                   latch=0, begin=0, end=0, threshold=10000, low=2000, active=False, native_hook=False):
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
        from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_PC, UC_ARM_REG_LR, UC_ARM_REG_SP
        u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        u.mem_map(STOP, 0x20000)
        u.mem_map(0x40433000, 0x43000000 - 0x40433000)
        if native_hook:
            from extract_bh17 import inspect
            from bh17_patches import BASE, calibration_patches
            application = inspect(Path(IMAGE).read_bytes())[0]['ZlibRo']
            u.mem_write(BASE, calibration_patches(application, self.entry)[0])
        u.mem_write(PAYLOAD_BASE, self.payload)
        u.mem_write(0x42835982, bytes([near]))
        u.mem_write(0x4282ed84, b'\xab' * 4)
        calls = []

        def code(uc, address, size, data):
            if PAYLOAD_BASE <= address < PAYLOAD_BASE + len(self.payload):
                return
            if native_hook and 0x40933df6 <= address < 0x40933dfc:
                return
            a = [uc.reg_read(r) for r in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2)]
            calls.append(address)
            if address == 0x40a6f3e2:
                result = -1 if offline else 0
            elif address == 0x40a704b6:
                self.assertEqual(a[0], channel)
                result = sample
            elif address == 0x40a6949c:
                self.assertEqual(a[:2], [0x596, 1])
                uc.mem_write(a[2], bytes([latch]))
                result = 0
            elif address in (0x40a65df0, 0x40a65f66):
                self.assertEqual(a[0], COLORS[ORDER[channel]])
                result = threshold if address == 0x40a65df0 else low
            elif address == 0x100400:
                self.assertEqual(a[1], ORDER[channel])
                uc.mem_write(a[0] + 8, total.to_bytes(5, 'big') + b'\0' * 4)
                result = begin
            elif address == 0x100500:
                result = end
            elif address == 0x100600:
                result = int(active)
            else:
                raise AssertionError(f'Unexpected native call {address:#x}')
            uc.reg_write(UC_ARM_REG_R0, result & 0xffffffff)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

        def write(uc, access, address, size, value, data):
            self.assertTrue(STACK - 4096 <= address < STACK or
                            address == 0x4282ed84 + channel, hex(address))

        u.hook_add(UC_HOOK_CODE, code)
        u.hook_add(UC_HOOK_MEM_WRITE, write)
        u.reg_write(UC_ARM_REG_R0, channel)
        u.reg_write(UC_ARM_REG_LR, STOP | 1)
        u.reg_write(UC_ARM_REG_SP, STACK)
        u.emu_start(0x40933df7 if native_hook else self.entry, STOP, count=10000)
        self.assertEqual(u.reg_read(UC_ARM_REG_PC), STOP)
        return u.reg_read(UC_ARM_REG_R0), bytes(u.mem_read(0x4282ed84, 4)), calls

    def test_all_colors_threshold_and_raw_diagnostics(self):
        for channel in range(4):
            for total in (0, 7999, 8000, 10000, 0xffffffffff):
                for sample in (0, 118, 119, 255):
                    with self.subTest(channel=channel, total=total, sample=sample):
                        full, raw, calls = self.run_sensor(channel, total=total, sample=sample)
                        self.assertEqual(full, total < 8000)
                        expected = bytearray(b'\xab' * 4)
                        expected[channel] = sample
                        self.assertEqual(raw, expected)
                        self.assertEqual(calls.count(0x100400), 1)
                        self.assertEqual(calls.count(0x100500), 1)

    def test_busy_freezes_logical_latch_in_physical_channel_order(self):
        for channel in range(4):
            for near in (0, 1 << ORDER[channel], 15):
                full, _, calls = self.run_sensor(channel, near=near, begin=2)
                self.assertEqual(full, not bool(near & (1 << ORDER[channel])))
                self.assertNotIn(0x100500, calls)

    def test_read_or_unlock_errors_keep_optical_fallback(self):
        for channel in range(4):
            for sample in (118, 119):
                for options in ({'begin': 1}, {'begin': 3}, {'begin': 6}, {'end': 6},
                                {'threshold': 2000}, {'threshold': 0}):
                    full, _, _ = self.run_sensor(channel, sample=sample, **options)
                    self.assertEqual(full, sample >= 119)

    def test_calibration_reservation_freezes_before_counter_or_threshold_read(self):
        for channel in range(4):
            for near in (0, 15):
                full, _, calls = self.run_sensor(channel, near=near, active=True)
                self.assertEqual(full, near == 0)
                self.assertNotIn(0x100400, calls)
                self.assertNotIn(0x40a65df0, calls)

    def test_offline_fallback_and_invalid_channel(self):
        for channel in range(4):
            for latch in (0, 1 << channel, 15):
                full, raw, calls = self.run_sensor(channel, offline=True, latch=latch, begin=3)
                self.assertEqual(full, bool(latch & (1 << channel)))
                self.assertEqual(raw, b'\xab' * 4)
                self.assertNotIn(0x40a704b6, calls)
        self.assertEqual(self.run_sensor(4), (0, b'\xab' * 4, []))

    def test_offline_count_policy_remains_available(self):
        for channel in range(4):
            for total in (0, 8000):
                full, raw, _ = self.run_sensor(channel, offline=True, total=total, latch=15)
                self.assertEqual(full, total < 8000)
                self.assertEqual(raw, b'\xab' * 4)

    @unittest.skipUnless(IMAGE, 'Requires the exact ZA image')
    def test_guarded_native_veneer_reaches_compiled_sensor(self):
        for channel in range(4):
            for total in (0, 8000):
                self.assertEqual(self.run_sensor(channel, total=total, native_hook=True)[0], total < 8000)

    def test_per_color_policy_masks_preserve_native_inputs_and_calibration_guard(self):
        original = self.payload, self.entry
        try:
            for mask in range(16):
                subprocess.run(self.command + [f'-DBH17_COUNT_BASED_LOW_MASK={mask}u'],
                               check=True, env=self.environment)
                self.payload, self.entry = read_payload(self.elf_path.read_bytes())
                for channel in range(4):
                    selected = bool(mask & (1 << ORDER[channel]))
                    for total in (0, 8000):
                        for sample in (118, 119):
                            with self.subTest(mask=mask, channel=channel, total=total, sample=sample):
                                full, raw, calls = self.run_sensor(channel, total=total, sample=sample)
                                self.assertEqual(full, total < 8000 if selected else sample >= 119)
                                self.assertEqual(raw[channel], sample)
                                self.assertEqual(0x100400 in calls, selected)
                                self.assertEqual(0x40a65df0 in calls, selected)
                                for latch in (0, 1 << channel):
                                    full, _, _ = self.run_sensor(channel, total=total, offline=True, latch=latch)
                                    self.assertEqual(full, total < 8000 if selected else latch != 0)
                    for near in (0, 1 << ORDER[channel]):
                        full, _, calls = self.run_sensor(channel, near=near, active=True)
                        self.assertEqual(full, near == 0)
                        self.assertNotIn(0x100400, calls)
        finally:
            self.payload, self.entry = original


if __name__ == '__main__':
    unittest.main()
