"""Execute the compiled counter transaction and the native ZA EEPROM loop."""
import hashlib
import importlib.util
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from bh17_patches import BASE, guard_eeprom_locks
from build_bh17_diagnostic import PAYLOAD_BASE, read_payload
from extract_bh17 import inspect

IMAGE = os.environ.get('BROTHER_BH17_IMAGE')
DEPENDENCIES = all(importlib.util.find_spec(name) for name in ('ziglang', 'unicorn'))
STOP, STACK, DATA, SESSION, CACHE = 0x100000, 0x11F000, 0x101000, 0x102000, 0x103000
STATE, CONTEXT, BANK = 0x4282F844, 0x41ECDDF0, 0x41ECDE08
TOTALS, SENSORS = (0x9F, 0xA9, 0xA4, 0xAE), (0xB3, 0xBB, 0xB7, 0xBF)
OK, INVALID, BUSY, IO, RESTORED, UNCERTAIN, UNLOCK_FAILED = range(7)


class Machine:
    def __init__(self, application, payload, entries, *, page=32, fail_reads=(), fail_writes=(),
                 corrupt_writes=(), partial_failure=False, lock_error=False, unlock_error=False):
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
        from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3
        self.registers = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
        self.u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        self.u.mem_map(BASE & ~4095, 0x43000000 - (BASE & ~4095))
        self.u.mem_map(STOP, 0x20000)
        self.u.mem_map(0xD1D02000, 4096)
        self.u.mem_write(BASE, application)
        self.u.mem_write(PAYLOAD_BASE, payload)
        self.payload_size = len(payload)
        self.entries = entries
        self.u.mem_write(0xD1D02070, struct.pack('<I', 0x100 if page == 4 else 0))
        self.u.mem_write(STATE, struct.pack('<7I', 0x10001 | (0x100 if page != 1 else 0),
                                         1, 1, 0, 0, 0x8000, CACHE))
        self.u.mem_write(CONTEXT, struct.pack('<6I', 0, 0, 0, 0, 0, 17))
        self.u.mem_write(BANK, struct.pack('<III', 0x8000, 0, 6))
        self.physical = bytearray((i * 7 + 3) & 255 for i in range(0x8000))
        self.before = bytes(self.physical)
        self.u.mem_write(CACHE, b'\xee' * 0x8000)
        self.page = page
        self.fail_reads, self.fail_writes = set(fail_reads), set(fail_writes)
        self.corrupt_writes = set(corrupt_writes)
        self.partial_failure, self.lock_error, self.unlock_error = partial_failure, lock_error, unlock_error
        self.reads, self.writes, self.takes, self.gives = [], [], [], []
        self.locked = False
        self.stubs = {0x40473724, 0x40473A2E, 0x40AB3998, 0x40AB3A48, 0x40AB2D5E,
                      0x40A9A28E, 0x40A9A31C, 0x40AAAE96, 0x40473A24}
        self.u.hook_add(UC_HOOK_CODE, self.code)
        self.u.hook_add(UC_HOOK_MEM_WRITE, self.write)

    def write(self, uc, access, address, size, value, data):
        ranges = ((STACK - 0x4000, STACK + 8), (SESSION, SESSION + 32),
                  (CACHE, CACHE + 0x8000), (STATE + 2, STATE + 3))
        if not any(lo <= address and address + size <= hi for lo, hi in ranges):
            raise AssertionError(f'Unexpected emulated write {address:#x}+{size}')
        if CACHE <= address < CACHE + 0x8000 and not self.locked:
            raise AssertionError('Cache write without EEPROM lock')

    def code(self, uc, address, size, data):
        from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_PC, UC_ARM_REG_LR
        if address not in self.stubs:
            if (PAYLOAD_BASE <= address < PAYLOAD_BASE + self.payload_size or
                    0x404736FC <= address < 0x40473E1C):
                return
            raise AssertionError(f'Unexpected native execution {address:#x}')
        a = [uc.reg_read(r) for r in self.registers]
        result = 0
        if address in (0x40473724, 0x40473A2E):
            assert self.locked, 'Physical access without EEPROM lock'
            assert a[3] == 0 and 0 < a[1] <= 32 and a[0] + a[1] <= 0x8000
            if address == 0x40473724:
                self.reads.append(a[:2])
                if len(self.reads) in self.fail_reads:
                    result = -1
                else:
                    uc.mem_write(a[2], bytes(self.physical[a[0]:a[0] + a[1]]))
            else:
                assert a[0] // self.page == (a[0] + a[1] - 1) // self.page
                self.writes.append(a[:2])
                if len(self.writes) in self.fail_writes:
                    if self.partial_failure:
                        self.physical[a[0]] = uc.mem_read(a[2], 1)[0]
                    result = -1
                elif len(self.writes) not in self.corrupt_writes:
                    self.physical[a[0]:a[0] + a[1]] = uc.mem_read(a[2], a[1])
        elif address == 0x40AB3998:
            result = 0 if uc.mem_read(a[0], a[2]) == uc.mem_read(a[1], a[2]) else 1
        elif address == 0x40AB3A48:
            assert a[2] <= 0x8000
            uc.mem_write(a[0], bytes(uc.mem_read(a[1], a[2])))
            result = a[0]
        elif address == 0x40A9A28E:
            assert not self.locked and a[0] == 17 and a[2] == 10
            self.takes.append(a[:3])
            result = -1 if self.lock_error else 0
            self.locked = not self.lock_error
        elif address == 0x40A9A31C:
            assert self.locked and a[0] == 17
            self.gives.append(a[0])
            result = -1 if self.unlock_error else 0
            if not self.unlock_error:
                self.locked = False
        uc.reg_write(UC_ARM_REG_R0, result & 0xFFFFFFFF)
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    def call(self, function, *args):
        from unicorn.arm_const import UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0
        self.u.reg_write(UC_ARM_REG_SP, STACK)
        self.u.reg_write(UC_ARM_REG_LR, STOP | 1)
        if isinstance(function, str):
            args = (('bh17_eeprom_begin', 'bh17_eeprom_commit',
                     'bh17_eeprom_restore', 'bh17_eeprom_end', 'bh17_eeprom_calibrate').index(function), *args)
            entry = self.entries
        else:
            entry = function | 1
        for register, value in zip(self.registers, args):
            self.u.reg_write(register, value)
        self.u.emu_start(entry, STOP, count=100000)
        assert self.u.reg_read(UC_ARM_REG_PC) == STOP
        return self.u.reg_read(UC_ARM_REG_R0)

    def begin(self, color=0):
        return self.call('bh17_eeprom_begin', SESSION, color)

    def commit(self, value=b'\x73' * 9):
        self.u.mem_write(DATA, value)
        return self.call('bh17_eeprom_commit', SESSION, DATA)

    def end(self):
        return self.call('bh17_eeprom_end', SESSION)

    def calibrate(self, near=0, value=b'\x73' * 9):
        self.u.mem_write(DATA, value)
        return self.call('bh17_eeprom_calibrate', SESSION, DATA, near)


class PatchSourceTests(unittest.TestCase):
    def test_reject_wrong_image(self):
        with self.assertRaisesRegex(ValueError, 'original ZA'):
            guard_eeprom_locks(b'wrong source')


@unittest.skipUnless(IMAGE and DEPENDENCIES, 'Requires BROTHER_BH17_IMAGE, ziglang and unicorn')
class EepromTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import ziglang
        sections, _ = inspect(Path(IMAGE).read_bytes())
        cls.application = guard_eeprom_locks(sections['ZlibRo'])
        cls.directory = tempfile.TemporaryDirectory(prefix='bh17-eeprom-')
        cls.addClassCleanup(cls.directory.cleanup)
        directory = Path(cls.directory.name)
        linker = directory / 'payload.ld'
        linker.write_text(f'''ENTRY(eeprom_test)
PHDRS {{ payload PT_LOAD FLAGS(5); }}
SECTIONS {{ . = {PAYLOAD_BASE:#x};
.text : {{ *(.text*) *(.rodata*) }} :payload
.data : {{ *(.data*) *(.bss*) *(COMMON) }} :payload
ASSERT(SIZEOF(.data) == 0, "Writable state")
/DISCARD/ : {{ *(.ARM.exidx*) *(.ARM.extab*) *(.comment*) *(.note*) }} }}
''')
        elf = directory / 'payload.elf'
        dispatch = directory / 'dispatch.c'
        dispatch.write_text('''#include "eeprom.h"
int eeprom_test(unsigned operation, struct bh17_eeprom_transaction *transaction, uintptr_t value, unsigned near)
{
    switch (operation) {
    case 0: return bh17_eeprom_begin(transaction, value);
    case 1: return bh17_eeprom_commit(transaction, (const uint8_t *)value);
    case 2: return bh17_eeprom_restore(transaction);
    case 3: return bh17_eeprom_end(transaction);
    case 4: return bh17_eeprom_calibrate(transaction, (const uint8_t *)value, near);
    default: return BH17_EEPROM_INVALID;
    }
}
''')
        zig = Path(ziglang.__file__).parent / 'zig'
        subprocess.run([str(zig), 'cc', '-target', 'thumb-freestanding-eabi',
                        '-mcpu=generic+v7a-neon-vfp2-vfp3-vfp4', '-mthumb', '-mfloat-abi=soft',
                        '-ffreestanding', '-fno-builtin', '-fno-stack-protector', '-Oz',
                        '-Wall', '-Wextra', '-Werror', '-nostdlib', '-Wl,-T,' + str(linker),
                        '-Wl,--entry=eeprom_test', '-I', str(ROOT / 'profiles/mfc-j5730dw-za'),
                        str(ROOT / 'profiles/mfc-j5730dw-za/eeprom.c'), str(dispatch), '-o', str(elf)], check=True,
                       env=dict(os.environ, ZIG_GLOBAL_CACHE_DIR=str(directory / 'global'),
                                ZIG_LOCAL_CACHE_DIR=str(directory / 'local')))
        raw = elf.read_bytes()
        cls.payload, cls.entries = read_payload(raw)
        report_directory = os.environ.get('BROTHER_BH17_TEST_ARTIFACTS')
        if report_directory:
            output = Path(report_directory)
            output.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(elf, output / 'eeprom.elf')
            (output / 'payload.sha256').write_text(hashlib.sha256(cls.payload).hexdigest() + '\n')

    def machine(self, **options):
        return Machine(self.application, self.payload, self.entries, **options)

    def test_all_colors_and_page_sizes(self):
        for page in (1, 4, 32):
            for color in range(4):
                with self.subTest(page=page, color=color):
                    m = self.machine(page=page)
                    self.assertEqual(m.begin(color), OK)
                    self.assertEqual(m.u.mem_read(SESSION + 8, 9),
                                     m.before[TOTALS[color]:TOTALS[color] + 5] +
                                     m.before[SENSORS[color]:SENSORS[color] + 4])
                    self.assertEqual(m.commit(), OK)
                    expected = bytearray(m.before)
                    for address, size in ((TOTALS[color], 5), (SENSORS[color], 4)):
                        expected[address:address + size] = b'\x73' * size
                        self.assertEqual(m.u.mem_read(CACHE + address, size), b'\x73' * size)
                    self.assertEqual(m.physical, expected)
                    self.assertTrue(m.locked)
                    self.assertEqual(m.end(), OK)
                    self.assertFalse(m.locked)
                    self.assertEqual(m.takes, [[17, 0, 10]])

    def test_noop_uses_physical_snapshot_and_repairs_stale_cache(self):
        m = self.machine()
        self.assertEqual(m.begin(), OK)
        old = m.before[0x9f:0xa4] + m.before[0xb3:0xb7]
        self.assertEqual(m.commit(old), OK)
        self.assertEqual(m.writes, [])
        self.assertEqual(m.u.mem_read(CACHE + 0x9f, 5), old[:5])
        self.assertEqual(m.u.mem_read(CACHE + 0xb3, 4), old[5:])
        self.assertEqual(m.end(), OK)

    def test_calibration_changes_selected_counter_and_persistent_state_only(self):
        for color in range(4):
            for near in (0, 1):
                with self.subTest(color=color, near=near):
                    m = self.machine()
                    self.assertEqual(m.begin(color), OK)
                    self.assertEqual(m.calibrate(near), OK)
                    expected = bytearray(m.before)
                    expected[TOTALS[color]:TOTALS[color] + 5] = b'\x73' * 5
                    expected[SENSORS[color]:SENSORS[color] + 4] = b'\x73' * 4
                    physical = (0, 2, 1, 3)[color]
                    expected[0x596] = (expected[0x596] & ~(1 << physical)) | (0 if near else 1 << physical)
                    expected[0x515] = (expected[0x515] & ~(3 << (2 * physical))) | (near << (2 * physical))
                    self.assertEqual(m.physical, expected)
                    for address, size in ((TOTALS[color], 5), (SENSORS[color], 4), (0x596, 1), (0x515, 1)):
                        self.assertEqual(m.u.mem_read(CACHE + address, size), expected[address:address + size])
                    self.assertEqual(m.call('bh17_eeprom_restore', SESSION), RESTORED)
                    self.assertEqual(m.physical, m.before)
                    self.assertEqual(m.end(), OK)

    def test_calibration_restores_after_each_physical_io_failure(self):
        for color in range(4):
            for near in (0, 1):
                reference = self.machine()
                self.assertEqual(reference.begin(color), OK)
                self.assertEqual(reference.calibrate(near), OK)
                for kind, count in (('reads', len(reference.reads)), ('writes', len(reference.writes))):
                    for position in range(1, count + 1):
                        with self.subTest(color=color, near=near, kind=kind, position=position):
                            m = self.machine(**{'fail_' + kind: (position,)}, partial_failure=True)
                            result = m.begin(color)
                            if result == OK:
                                self.assertIn(m.calibrate(near), (RESTORED, IO))
                                self.assertEqual(m.end(), OK)
                            else:
                                self.assertEqual(result, IO)
                            self.assertEqual(m.physical, m.before)
                            self.assertFalse(m.locked)

    def test_every_success_path_read_and_write_failure(self):
        for page in (1, 4, 32):
            reference = self.machine(page=page)
            self.assertEqual(reference.begin(), OK)
            self.assertEqual(reference.commit(), OK)
            for kind, count in (('reads', len(reference.reads)), ('writes', len(reference.writes))):
                for position in range(1, count + 1):
                    with self.subTest(page=page, kind=kind, position=position):
                        m = self.machine(page=page, **{'fail_' + kind: (position,)}, partial_failure=True)
                        result = m.begin()
                        if result == OK:
                            self.assertEqual(m.commit(), RESTORED)
                            self.assertEqual(m.end(), OK)
                        else:
                            self.assertEqual(result, IO)
                        self.assertEqual(m.physical, m.before)
                        self.assertFalse(m.locked)

    def test_rollback_failure_is_uncertain_and_disables_cache(self):
        m = self.machine(fail_writes=(2, 3), partial_failure=True)
        self.assertEqual(m.begin(), OK)
        self.assertEqual(m.commit(), UNCERTAIN)
        self.assertEqual(m.u.mem_read(STATE + 2, 1), b'\0')
        self.assertNotEqual(m.physical, m.before)
        self.assertEqual(m.commit(), INVALID)
        self.assertEqual(m.end(), OK)

    def test_success_can_be_restored_after_ram_validation_failure(self):
        m = self.machine()
        self.assertEqual(m.begin(), OK)
        self.assertEqual(m.commit(), OK)
        self.assertEqual(m.call('bh17_eeprom_restore', SESSION), RESTORED)
        self.assertEqual(m.physical, m.before)
        self.assertEqual(m.u.mem_read(CACHE + 0x9f, 5), m.before[0x9f:0xa4])
        self.assertEqual(m.u.mem_read(CACHE + 0xb3, 4), m.before[0xb3:0xb7])
        self.assertEqual(m.end(), OK)

    def test_lock_failure_and_invalid_lifecycle_make_no_physical_calls(self):
        m = self.machine(lock_error=True)
        self.assertEqual(m.begin(), BUSY)
        self.assertEqual(m.commit(), INVALID)
        self.assertEqual(m.end(), INVALID)
        self.assertEqual(m.reads + m.writes + m.gives, [])
        m = self.machine()
        self.assertEqual(m.begin(4), INVALID)
        self.assertEqual(m.begin(), OK)
        before = len(m.reads)
        self.assertEqual(m.begin(), INVALID)
        self.assertEqual(len(m.reads), before)
        self.assertEqual(m.end(), OK)
        self.assertEqual(m.end(), INVALID)

    def test_unlock_error_is_explicit_and_prevents_further_commit(self):
        m = self.machine(unlock_error=True)
        self.assertEqual(m.begin(), OK)
        self.assertEqual(m.commit(), OK)
        self.assertEqual(m.end(), UNLOCK_FAILED)
        self.assertEqual(m.commit(), INVALID)

    def test_snapshot_failure_also_reports_unlock_failure(self):
        m = self.machine(fail_reads=(1,), unlock_error=True)
        self.assertEqual(m.begin(), UNLOCK_FAILED)
        self.assertEqual(m.physical, m.before)
        self.assertEqual(m.writes, [])
        self.assertEqual(m.commit(), INVALID)

    def test_retry_after_verified_restore(self):
        m = self.machine(fail_writes=(1,), partial_failure=True)
        self.assertEqual(m.begin(), OK)
        self.assertEqual(m.commit(), RESTORED)
        self.assertEqual(m.physical, m.before)
        self.assertEqual(m.commit(), OK)
        self.assertEqual(m.physical[0x9f:0xa4], b'\x73' * 5)
        self.assertEqual(m.physical[0xb3:0xb7], b'\x73' * 4)
        self.assertEqual(m.end(), OK)

    def test_invalid_layout_does_not_access_physical_storage(self):
        for address, value in ((STATE, b'\0'), (BANK + 8, b'\xff'),
                               (STATE + 20, struct.pack('<I', 0x8001)),
                               (BANK + 4, struct.pack('<I', 1)),
                               (STATE + 24, struct.pack('<I', 0xffffffff))):
            with self.subTest(address=hex(address)):
                m = self.machine()
                m.u.mem_write(address, value)
                self.assertEqual(m.begin(), INVALID)
                self.assertEqual(m.reads + m.writes, [])
                self.assertFalse(m.locked)

    def test_patched_native_callbacks_do_not_access_storage_after_lock_failure(self):
        for entry in (0x40473CA4, 0x40473D98):
            m = self.machine(lock_error=True)
            m.u.mem_write(DATA, struct.pack('<HHI', 0xa4, 5, DATA + 16))
            self.assertEqual(m.call(entry, CONTEXT, DATA, 0), 0xFFFFFFFF)
            self.assertEqual(m.reads + m.writes + m.gives, [])

    def test_native_callbacks_retain_locked_success_path(self):
        m = self.machine()
        m.u.mem_write(DATA, struct.pack('<HHI', 0xa4, 5, DATA + 16))
        m.u.mem_write(DATA + 16, b'\x73' * 5)
        self.assertEqual(m.call(0x40473CA4, CONTEXT, DATA, 0), 0)
        self.assertEqual(m.physical[0xa4:0xa9], b'\x73' * 5)
        self.assertEqual(m.call(0x40473D98, CONTEXT, DATA, 0), 0)
        self.assertEqual(m.u.mem_read(DATA + 16, 5), b'\x73' * 5)
        self.assertFalse(m.locked)


if __name__ == '__main__':
    unittest.main()
