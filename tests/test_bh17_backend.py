"""Compiled ZA calibration with native EEPROM and resource-manager execution."""
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from test_bh17_eeprom import Machine, IMAGE, DEPENDENCIES, ROOT, DATA, CACHE, STACK
from bh17_patches import guard_eeprom_locks
from build_bh17_diagnostic import PAYLOAD_BASE, read_payload
from extract_bh17 import inspect

TOTALS, SENSORS = (0x9f, 0xa9, 0xa4, 0xae), (0xb3, 0xbb, 0xb7, 0xbf)
FLAGS = (0x42835982, 0x4282ed37, 0x4282ed8b, 0x4282ed27, 0x4282ecf3, 0x4283597e, 0x42835985)


class BackendMachine(Machine):
    def __init__(self, application, payload, entry, color=0, **options):
        self.color, self.options = color, options
        self.manager_locked = self.critical = False
        self.manager_unlocks = 0
        storage_options = {k: v for k, v in options.items() if k in (
            'fail_reads', 'fail_writes', 'corrupt_writes', 'partial_failure', 'lock_error', 'unlock_error')}
        super().__init__(application, payload, entry, **storage_options)
        self.u.mem_write(0x41c00d88, struct.pack('<5I', options.get('rules', 255), 0, 1, 1, 0))
        self.stubs.update((0x40f8ab94, 0x40f8b0e4, 0x40f8b10c, 0x40f8a9b4,
                           0x40f8b488, 0x40f8b614, 0x40a65df0, 0x40a65f66, 0x40a66022,
                           0x40a6949c, 0x40ab1138, 0x40ab3c98, 0x40f86dcc))
        self.u.mem_write(0x4283b840, struct.pack('<II', 19, 1))
        self.u.mem_write(0x42867654, struct.pack('<II', 0x412c2a84, DATA + 0x400))
        self.u.mem_write(DATA + 0x400, struct.pack('<64I', *([1] * 64)))
        for i in range(26):
            self.u.mem_write(0x42161234 + 8 * i, struct.pack('<II', 1, 0))
        for i in range(4):
            self.physical[TOTALS[i]:TOTALS[i] + 5] = (9000).to_bytes(5, 'big')
            self.physical[SENSORS[i]:SENSORS[i] + 4] = (1000).to_bytes(4, 'big')
            for address, size, value in self.ram_fields(i):
                self.u.mem_write(address, value.to_bytes(size, 'little'))
            self.u.mem_write(0x42835a78 + i, b'\x01')
            self.u.mem_write(0x42835b14 + i, b'\x01')
        self.physical[0x596] = 0
        self.physical[0x515] = 0x55
        self.before = bytes(self.physical)
        self.u.mem_write(CACHE, self.before)
        for address, value in zip(FLAGS, (15, 15, 15, 15, 0, 0xf0, 0xf0)):
            self.u.mem_write(address, bytes([value]))
        if options.get('fault'):
            self.u.mem_write(0x4283598b, bytes([(8, 4, 2, 1)[color]]))
        if options.get('busy'):
            self.u.mem_write(0x42161244, struct.pack('<II', 2, 99))
        self.initial_ram = self.ram_bytes()

    @staticmethod
    def ram_fields(i):
        return ((0x42212ef8 + 8 * i, 8, 9000), (0x42212f80 + 4 * i, 4, 1000),
                (0x42213050 + 8 * i, 8, 123), (0x42212f18 + i, 1, 7),
                (0x42212f90 + i, 1, 5), (0x42213070 + i, 1, 3), (0x4282ecdc + i, 1, 3))

    def ram_bytes(self):
        return [[bytes(self.u.mem_read(a, size)) for a, size, _ in self.ram_fields(i)] for i in range(4)]

    def write(self, uc, access, address, size, value, data):
        if (0x42161234 <= address < 0x42161234 + 26 * 8 or
                0x423664f4 <= address < 0x423674f8):
            assert self.manager_locked, 'Resource write without mutex'
            return
        if address in FLAGS or any(a <= address and address + size <= a + n for a, n, _ in self.ram_fields(self.color)):
            assert self.critical, 'RAM publication outside critical section'
            return
        if DATA <= address and address + size <= DATA + 64:
            return
        super().write(uc, access, address, size, value, data)

    def code(self, uc, address, size, data):
        from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_PC, UC_ARM_REG_LR
        a = [uc.reg_read(r) for r in self.registers]
        result = 0
        if address == 0x40f8ab94:
            result = 7
        elif address == 0x40f8b0e4:
            assert a[:2] == [19, 0]
            result = -1 if self.manager_locked else 0
            if result == 0:
                self.manager_locked = True
        elif address == 0x40f8b10c:
            assert self.manager_locked and a[0] == 19
            self.manager_unlocks += 1
            result = -1 if self.options.get('manager_unlock_failure') == self.manager_unlocks else 0
            if result == 0:
                self.manager_locked = False
        elif address == 0x40f8a9b4:
            uc.mem_write(a[0], struct.pack('<III', int(self.critical), 7, 7))
        elif address == 0x40f8b488:
            assert not self.critical
            result = -1 if self.options.get('critical_error') else 0
            self.critical = result == 0
        elif address == 0x40f8b614:
            assert self.critical
            result = -1 if self.options.get('enable_error') else 0
            self.critical = result != 0
        elif address in (0x40a65df0, 0x40a65f66, 0x40a66022):
            assert a[0] == (0, 0x11, 0x12, 0x13)[self.color]
            result = {0x40a65df0: 10000, 0x40a65f66: 2000, 0x40a66022: self.options.get('baseline', 0)}[address]
        elif address == 0x40a6949c:
            assert a[0] in TOTALS + SENSORS and a[1] in (4, 5)
            uc.mem_write(a[2], bytes(self.physical[a[0]:a[0] + a[1]]))
        elif address == 0x40ab1138:
            assert a[0] == 0x138
        elif address == 0x40ab3c98:
            assert a[1] != 0
            result = a[0] // a[1]
        elif address == 0x40f86dcc:
            numerator, denominator = a[0] | a[1] << 32, a[2] | a[3] << 32
            assert denominator
            result = numerator // denominator
            uc.reg_write(self.registers[1], result >> 32)
        elif 0x40a660d0 <= address <= 0x40a664ae or address in (0x40a69656, 0x40a6606c):
            return
        elif (0x4063a382 <= address < 0x4063a4ee or
              0x40778b86 <= address < 0x40778bbc or 0x40778c26 <= address < 0x40778d74 or
              0x40505f3e <= address < 0x4050601c):
            assert self.manager_locked
            return
        else:
            if address in (0x40473724, 0x40473a2e):
                assert not self.critical, 'Physical I/O with dispatch disabled'
            if address == 0x40473a2e and self.options.get('race'):
                uc.mem_write(0x42213050 + 8 * self.color, struct.pack('<Q', 456))
            if address == 0x40473a2e and self.options.get('policy_race'):
                uc.mem_write(0x41c00d88, struct.pack('<I', 0))
            if address == 0x40473a2e and self.options.get('late_gate'):
                location, value = self.options['late_gate']
                uc.mem_write(location, value)
            return super().code(uc, address, size, data)
        uc.reg_write(UC_ARM_REG_R0, result & 0xffffffff)
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    def save(self, percent=100, expected=9000, mask=None):
        mask = (1 << self.color) if mask is None else mask
        request = bytearray(48)
        request[:6] = bytes([percent] * 4 + [mask, 1])
        struct.pack_into('<4Q', request, 8, *([expected] * 4))
        request[40] = mask
        self.u.mem_write(DATA, bytes(request))
        return self.call(self.entries, DATA) if self.options.get('direct') else self.call(self.entries, 0, DATA)


@unittest.skipUnless(IMAGE and DEPENDENCIES, 'Requires BROTHER_BH17_IMAGE, Zig and Unicorn')
class BackendTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import ziglang
        cls.application = guard_eeprom_locks(inspect(Path(IMAGE).read_bytes())[0]['ZlibRo'])
        cls.directory = tempfile.TemporaryDirectory(prefix='bh17-backend-')
        cls.addClassCleanup(cls.directory.cleanup)
        directory = Path(cls.directory.name)
        linker = directory / 'backend.ld'
        linker.write_text(f'''ENTRY(backend_test)
PHDRS {{ payload PT_LOAD FLAGS(5); }}
SECTIONS {{ . = {PAYLOAD_BASE:#x};
.text : {{ *(.text*) *(.rodata*) }} :payload
.data : {{ *(.data*) *(.bss*) *(COMMON) }} :payload
ASSERT(SIZEOF(.data) == 0, "Writable state")
/DISCARD/ : {{ *(.ARM.exidx*) *(.ARM.extab*) *(.comment*) *(.note*) }} }}
''')
        dispatch = directory / 'dispatch.c'
        dispatch.write_text('''#include "native_backend.h"
int backend_test(unsigned op, uintptr_t arg, void *out)
{
    if (op == 0) return cfw_save_level((const struct cfw_level_request *)arg);
    return cfw_read_state(arg, out);
}
''')
        elf = directory / 'backend.elf'
        profile = ROOT / 'patches/mfc-j5730dw-za'
        subprocess.run([str(Path(ziglang.__file__).parent / 'zig'), 'cc', '-target', 'thumb-freestanding-eabi',
                        '-mcpu=generic+v7a-neon-vfp2-vfp3-vfp4', '-mthumb', '-mfloat-abi=soft',
                        '-ffreestanding', '-fno-builtin', '-fno-stack-protector', '-Oz',
                        '-Wall', '-Wextra', '-Werror', '-nostdlib', '-Wl,-T,' + str(linker),
                        '-Wl,--entry=backend_test', '-I', str(ROOT / 'patches/common'), '-I', str(profile),
                        str(profile / 'backend.c'), str(profile / 'resources.c'), str(profile / 'eeprom.c'),
                        str(profile / 'policies.c'),
                        str(ROOT / 'patches/common/native_level_model.c'), str(dispatch), '-o', str(elf)], check=True,
                       env=dict(os.environ, ZIG_GLOBAL_CACHE_DIR=str(directory / 'global'), ZIG_LOCAL_CACHE_DIR=str(directory / 'local')))
        cls.payload, cls.entry = read_payload(elf.read_bytes())

    def machine(self, **options):
        return BackendMachine(self.application, self.payload, self.entry,
                              direct=getattr(self, 'production', False), **options)

    def test_all_colors_and_normal_near_transitions(self):
        for color in range(4):
            for percent in (100, 50, 20, 19, 1):
                with self.subTest(color=color, percent=percent):
                    m = self.machine(color=color)
                    self.assertEqual(m.save(percent), 0)
                    total = 0 if percent == 100 else 10000 - percent * 100
                    near = total >= 8000
                    sensor = 2000 - percent * 100 if near else 0
                    expected = bytearray(m.before)
                    expected[TOTALS[color]:TOTALS[color] + 5] = total.to_bytes(5, 'big')
                    expected[SENSORS[color]:SENSORS[color] + 4] = sensor.to_bytes(4, 'big')
                    physical = (0, 2, 1, 3)[color]
                    expected[0x596] = 0 if near else 1 << physical
                    expected[0x515] = (0x55 & ~(3 << (2 * physical))) | (int(near) << (2 * physical))
                    self.assertEqual(m.physical, expected)
                    for i in range(4):
                        if i != color:
                            self.assertEqual(m.ram_bytes()[i], m.initial_ram[i])
                    self.assertEqual(m.ram_bytes()[color], [total.to_bytes(8, 'little'), sensor.to_bytes(4, 'little'),
                                                          b'\0' * 8, b'\0', b'\0', b'\0', b'\x03'])
                    self.assertEqual(m.call(0x40a66140, (0, 0x11, 0x12, 0x13)[color]), percent)
                    logical, raw = 1 << color, (8, 4, 2, 1)[color]
                    expected_flags = [15 if near else 15 & ~logical]
                    expected_flags += [15 if near else 15 & ~raw] * 3
                    expected_flags += [0 if near else 1 << physical]
                    expected_flags += [0xf0 if near else 0xf0 & ~(logical << 4)] * 2
                    self.assertEqual([m.u.mem_read(a, 1)[0] for a in FLAGS], expected_flags)
                    self.assertFalse(m.locked or m.manager_locked or m.critical)
                    self.assertEqual(struct.unpack('<I', m.u.mem_read(0x423674f4, 4))[0], 0)

    def test_busy_stale_fault_invalid_and_baseline_guards(self):
        for options, call, expected in (({'busy': True}, {}, 1), ({}, {'expected': 8999}, 2),
                                        ({'fault': True}, {}, 4), ({}, {'mask': 3}, 3),
                                        ({}, {'percent': 0}, 3), ({'baseline': 1000}, {'percent': 50}, 3)):
            with self.subTest(options=options, call=call):
                m = self.machine(**options)
                self.assertEqual(m.save(**call), expected)
                self.assertEqual(m.writes, [])
                self.assertEqual(m.physical, m.before)
                self.assertEqual(m.ram_bytes(), m.initial_ram)

    def test_continue_calibrates_latched_counter_empty_for_recognized_cartridge(self):
        for color in range(4):
            for kind in (1, 2):
                m = self.machine(color=color, rules=16 << color)
                m.u.mem_write(0x42835a78 + 3 - color, bytes([kind]))
                m.u.mem_write(0x4283597e, bytes([0xf0 | (1 << color)]))
                physical = (0, 2, 1, 3)[color]
                m.physical[0x515] = (m.physical[0x515] & ~(3 << (2 * physical))) | (2 << (2 * physical))
                m.u.mem_write(CACHE, bytes(m.physical))
                expected = bytearray(m.physical)
                expected[TOTALS[color]:TOTALS[color] + 5] = (6100).to_bytes(5, 'big')
                expected[SENSORS[color]:SENSORS[color] + 4] = b'\0' * 4
                expected[0x596] = 1 << physical
                expected[0x515] &= ~(3 << (2 * physical))
                with self.subTest(color=color, kind=kind):
                    self.assertEqual(m.save(percent=39), 0)
                    self.assertEqual(m.physical, expected)
                    self.assertEqual(m.call(0x40a66140, (0, 0x11, 0x12, 0x13)[color]), 39)
                    logical, raw = 1 << color, 8 >> color
                    expected_flags = [15 & ~logical] + [15 & ~raw] * 3
                    expected_flags += [1 << physical] + [0xf0 & ~(logical << 4)] * 2
                    self.assertEqual([m.u.mem_read(a, 1)[0] for a in FLAGS], expected_flags)
                    self.assertEqual(m.u.mem_read(0x4283597e, 1)[0] & (1 << color), 0)
                    self.assertEqual((m.physical[0x515] >> (2 * physical)) & 3, 0)
                    self.assertEqual(int.from_bytes(m.physical[TOTALS[color]:TOTALS[color] + 5], 'big'), 6100)
                    for other in range(4):
                        if other != color:
                            self.assertEqual(m.ram_bytes()[other], m.initial_ram[other])
                            self.assertEqual(m.physical[TOTALS[other]:TOTALS[other] + 5],
                                             m.before[TOTALS[other]:TOTALS[other] + 5])
                    self.assertFalse(m.locked or m.manager_locked or m.critical)
                    self.assertEqual(m.u.mem_read(0x423674f4, 4), b'\0' * 4)

    def test_counter_empty_calibration_preserves_native_stop_and_fault_guards(self):
        for color in range(4):
            for fault in ('native-stop', 'other-color-rule', 'no-cartridge', 'unknown-cartridge',
                          'chip-fault', 'chip-empty', 'storage-failed'):
                m = self.machine(color=color, rules=16 << color)
                m.u.mem_write(0x4283597e, bytes([0xf0 | (1 << color)]))
                if fault == 'native-stop':
                    m.u.mem_write(0x41c00d88, struct.pack('<I', 0))
                elif fault == 'other-color-rule':
                    m.u.mem_write(0x41c00d88, struct.pack('<I', 16 << ((color + 1) % 4)))
                elif fault in ('no-cartridge', 'unknown-cartridge'):
                    m.u.mem_write(0x42835a78 + 3 - color,
                                  bytes([0 if fault == 'no-cartridge' else 5]))
                elif fault == 'chip-fault':
                    m.u.mem_write(0x4283598b, bytes([8 >> color]))
                elif fault == 'chip-empty':
                    m.u.mem_write(0x42835b3a, bytes([0x80 >> color]))
                else:
                    m.u.mem_write(0x41c00d98, struct.pack('<I', 6))
                with self.subTest(color=color, fault=fault):
                    self.assertEqual(m.save(percent=39), 4)
                    self.assertEqual(m.writes, [])
                    self.assertEqual(m.physical, m.before)

    def test_native_stop_during_counter_empty_calibration_rolls_back(self):
        m = self.machine(rules=16, policy_race=True)
        m.u.mem_write(0x4283597e, b'\xf1')
        self.assertEqual(m.save(percent=39), 5)
        self.assertEqual(m.physical, m.before)
        self.assertEqual(m.ram_bytes(), m.initial_ram)
        self.assertEqual(m.u.mem_read(0x4283597e, 1), b'\xf1')
        self.assertFalse(m.locked or m.manager_locked or m.critical)

    def test_late_fault_class_storage_or_empty_change_rolls_back(self):
        cases = ((0x4283598b, b'\x08'), (0x42835b3a, b'\x80'),
                 (0x41c00d98, struct.pack('<I', 6)), (0x42835a7b, b'\x05'),
                 (0x4283597e, b'\xf0'))
        for location, value in cases:
            with self.subTest(location=hex(location)):
                m = self.machine(rules=16, late_gate=(location, value))
                m.u.mem_write(0x4283597e, b'\xf1')
                self.assertEqual(m.save(percent=39), 5)
                self.assertEqual(m.physical, m.before)
                self.assertEqual(m.ram_bytes(), m.initial_ram)
                self.assertEqual(m.u.mem_read(location, len(value)), value)
                self.assertFalse(m.locked or m.manager_locked or m.critical)

    def test_every_physical_io_failure_rolls_back(self):
        reference = self.machine()
        self.assertEqual(reference.save(), 0)
        for kind, count in (('reads', len(reference.reads)), ('writes', len(reference.writes))):
            for position in range(1, count + 1):
                with self.subTest(kind=kind, position=position):
                    m = self.machine(**{'fail_' + kind: (position,)}, partial_failure=True)
                    self.assertEqual(m.save(), 5)
                    self.assertEqual(m.physical, m.before)
                    self.assertEqual(m.ram_bytes(), m.initial_ram)
                    self.assertFalse(m.locked or m.manager_locked or m.critical)

    def test_race_and_dispatch_failure_restore_persistent_fields(self):
        for options in ({'race': True}, {'critical_error': True}):
            m = self.machine(**options)
            self.assertEqual(m.save(), 5)
            self.assertEqual(m.physical, m.before)
            if options.get('race'):
                self.assertEqual(m.u.mem_read(0x42213050, 8), struct.pack('<Q', 456))
            else:
                self.assertEqual(m.ram_bytes(), m.initial_ram)
            self.assertFalse(m.locked or m.manager_locked or m.critical)

    def test_failed_unlock_or_dispatch_enable_is_uncertain(self):
        for options in ({'unlock_error': True}, {'enable_error': True}, {'fail_writes': (2, 3), 'partial_failure': True}):
            m = self.machine(**options)
            self.assertEqual(m.save(), 6)

    def test_manager_unlock_failures_never_report_busy_or_success(self):
        for busy in (False, True):
            with self.subTest(busy=busy):
                m = self.machine(busy=busy, manager_unlock_failure=1)
                self.assertEqual(m.save(), 6)
                self.assertEqual(m.writes, [])
                self.assertEqual(m.physical, m.before)
                self.assertEqual(m.ram_bytes(), m.initial_ram)
                self.assertTrue(m.manager_locked)
                self.assertEqual(struct.unpack('<I', m.u.mem_read(0x423674f4, 4))[0], 0 if busy else 1)
        m = self.machine(manager_unlock_failure=2)
        self.assertEqual(m.save(), 6)
        self.assertEqual(m.physical[TOTALS[0]:TOTALS[0] + 5], b'\0' * 5)
        self.assertTrue(m.manager_locked)
        self.assertEqual(struct.unpack('<I', m.u.mem_read(0x423674f4, 4))[0], 0)

    def test_third_fault_bitmap_matches_native_getter_color_order(self):
        for color in range(4):
            for fault_color in range(4):
                with self.subTest(color=color, fault_color=fault_color):
                    m = self.machine(color=color)
                    m.u.mem_write(0x42835b3a, bytes([0x80 >> fault_color]))
                    self.assertEqual(m.save(), 4 if color == fault_color else 0)
                    self.assertEqual(m.call(0x40a66140, (0, 0x11, 0x12, 0x13)[color]),
                                     0 if color == fault_color else 100)
                    if color == fault_color:
                        self.assertEqual(m.writes, [])


@unittest.skipUnless(IMAGE and DEPENDENCIES and os.environ.get('BROTHER_BH17_CONTROL_DIR'),
                     'Requires a generated calibration artifact')
class CompiledArtifactTests(BackendTests):
    @classmethod
    def setUpClass(cls):
        from build_bh17_diagnostic import function_symbol
        directory = Path(os.environ['BROTHER_BH17_CONTROL_DIR'])
        cls.application = (directory / 'patched-ZlibRo.bin').read_bytes()
        elf = (directory / 'diagnostic.elf').read_bytes()
        cls.payload, _ = read_payload(elf)
        cls.entry = function_symbol(elf, 'cfw_save_level')
        cls.production = True


if __name__ == '__main__':
    unittest.main()
