"""Compiled maintenance requests with the original ZA queue and scheduler."""
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import unittest

from test_bh17_eeprom import Machine, IMAGE, DEPENDENCIES, ROOT, DATA, STACK
from build_bh17_diagnostic import PAYLOAD_BASE, read_payload, function_symbol
from extract_bh17 import inspect

TOKEN, QUEUE, RING = 0x41c00d9c, 0x428675e0, 0x423662b4


class MaintenanceMachine(Machine):
    def __init__(self, application, payload, entry, **options):
        self.options = options
        self.events, self.launched, self.resources = [], [], []
        self.scheduler_locked = False
        super().__init__(application, payload, entry)
        self.u.mem_write(QUEUE, struct.pack('<HHIII', options.get('head', 0),
                                           options.get('count', 0), 91, options.get('active', 0), 72))
        self.u.mem_write(0x42867638, struct.pack('<I', 72))
        self.u.mem_write(0x42867648, struct.pack('<I', options.get('mutex', 51)))
        self.u.mem_write(0x4283b8b0, struct.pack('<I', 0x1122))
        self.u.mem_write(0x4283b940, struct.pack('<I', 0x3344))
        self.u.mem_write(TOKEN, struct.pack('<I', options.get('token', 0)))

    def write(self, uc, access, address, size, value, data):
        if (QUEUE <= address < QUEUE + 12 or RING <= address < RING + 128):
            assert self.scheduler_locked, 'Queue mutation without scheduler lock'
        elif address == TOKEN:
            pass
        elif not STACK - 0x4000 <= address < STACK + 8:
            raise AssertionError(f'Unexpected write {address:#x}')

    def code(self, uc, address, size, data):
        from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_PC, UC_ARM_REG_LR
        a = [uc.reg_read(r) for r in self.registers]
        result = 0
        if address == 0x40f8b0e4:
            assert a[:2] == [51, 0] and not self.scheduler_locked
            result = -1 if self.options.get('lock_error') else 0
            self.scheduler_locked = result == 0
        elif address == 0x40f8b10c:
            assert self.scheduler_locked and a[0] == 51
            if self.options.get('rollback_error'):
                assert self.value(TOKEN) == 0xffffffff, 'Uncertain queue must be blocked before unlocking'
            result = -1 if self.options.get('unlock_error') else 0
            self.scheduler_locked = result != 0
        elif address == 0x407dd650:
            assert self.scheduler_locked and a[0] == 0x3520
            result = self.options.get('group', 1)
        elif address == 0x40aab1ba:
            assert self.scheduler_locked and a[:2] == [0x3520, 0x1122 if self.options.get('group', 1) == 1 else 0x3344]
            uc.mem_write(a[2], struct.pack('<I', self.options.get('blocked', 0)))
            result = self.options.get('fault_error', 0)
        elif address == 0x40505eae:
            assert self.scheduler_locked
            self.resources.append(a[0])
            result = 99 if self.options.get('busy_resource') == a[0] else -41
        elif address == 0x40a8d2a8:
            assert self.scheduler_locked and a[0] == 72 and a[2:4] == [4, 0]
            self.events.append(bytes(uc.mem_read(a[1], 4)))
            result = -1 if self.options.get('event_error') else 0
        elif address == 0x40771e9c:
            assert self.scheduler_locked and a[:2] == [91, 1] and a[3] == 4
            self.launched.append(struct.unpack('<I', uc.mem_read(a[2], 4))[0])
            result = self.options.get('launch_error', 0)
        elif address == 0x40a895a0:
            assert self.scheduler_locked and a[0] == 72 and a[2] == 500
            result = 1
        elif address == 0x40a7e464:
            pass
        elif address == 0x407738f6 and self.options.get('rollback_error'):
            result = -1
        elif (PAYLOAD_BASE <= address < PAYLOAD_BASE + self.payload_size or
              0x4077375c <= address < 0x40773aae or 0x40777142 <= address < 0x407771ce):
            return
        else:
            raise AssertionError(f'Unexpected native execution {address:#x}')
        uc.reg_write(UC_ARM_REG_R0, result & 0xffffffff)
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    def submit(self, job=2, token=0):
        self.u.mem_write(DATA, struct.pack('<II', job, token))
        return self.call(self.entries, DATA)

    def value(self, address):
        return struct.unpack('<I', self.u.mem_read(address, 4))[0]


@unittest.skipUnless(IMAGE and DEPENDENCIES, 'Requires private ZA image, ziglang and unicorn')
class MaintenanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import ziglang
        cls.application = inspect(Path(IMAGE).read_bytes())[0]['ZlibRo']
        cls.directory = tempfile.TemporaryDirectory(prefix='bh17-maintenance-')
        cls.addClassCleanup(cls.directory.cleanup)
        directory = Path(cls.directory.name)
        linker = directory / 'maintenance.ld'
        linker.write_text(f'''ENTRY(bh17_maintenance_run)
PHDRS {{ payload PT_LOAD FLAGS(5); }}
SECTIONS {{ . = {PAYLOAD_BASE:#x};
.text : {{ *(.text*) *(.rodata*) }} :payload
.data : {{ *(.data*) *(.bss*) *(COMMON) }} :payload
ASSERT(SIZEOF(.data) == 0, "Writable state")
/DISCARD/ : {{ *(.ARM.exidx*) *(.ARM.extab*) *(.comment*) *(.note*) }} }}
''')
        elf = directory / 'maintenance.elf'
        subprocess.run([str(Path(ziglang.__file__).parent / 'zig'), 'cc', '-target', 'thumb-freestanding-eabi',
                        '-mcpu=generic+v7a-neon-vfp2-vfp3-vfp4', '-mthumb', '-mfloat-abi=soft',
                        '-ffreestanding', '-fno-builtin', '-fno-stack-protector', '-Oz', '-g',
                        '-Wall', '-Wextra', '-Werror', '-nostdlib', '-Wl,-T,' + str(linker),
                        '-Wl,--entry=bh17_maintenance_run',
                        '-I', str(ROOT / 'patches/common'), str(ROOT / 'patches/common/web_request.c'),
                        str(ROOT / 'patches/mfc-j5730dw-za/maintenance.c'), '-o', str(elf)], check=True,
                       env=dict(os.environ, ZIG_GLOBAL_CACHE_DIR=str(directory / 'global'),
                                ZIG_LOCAL_CACHE_DIR=str(directory / 'local')))
        cls.payload, cls.entry = read_payload(elf.read_bytes())
        cls.variants = [(cls.payload, cls.entry)]
        if os.environ.get('BROTHER_BH17_CONTROL_DIR'):
            production = (Path(os.environ['BROTHER_BH17_CONTROL_DIR']) / 'diagnostic.elf').read_bytes()
            cls.variants.append((read_payload(production)[0], function_symbol(production, 'bh17_maintenance_run')))

    def machines(self, **options):
        for payload, entry in self.variants:
            yield MaintenanceMachine(self.application, payload, entry, **options)

    def test_catalogue_matches_all_standard_native_handlers(self):
        header = (ROOT / 'patches/mfc-j5730dw-za/service_codes.h').read_text()
        listed = [int(code) for code in re.findall(r'^    \{(\d+),', header, re.MULTILINE)]
        native = [code for code in range(100) if struct.unpack_from(
            '<I', self.application, 0x4102f7e0 - 0x40433e00 + code * 12)[0]]
        self.assertEqual(listed, native)
        sections, metadata = inspect(Path(IMAGE).read_bytes())
        data = sections['Zlib2Rw']
        offset = 0x428334f8 - metadata['section_table']['Zlib2RwDstAdr']
        special = [f'{code:02d}' for code in range(100) if struct.unpack_from(
            '<I', data, offset + code * 8)[0]]
        control = (ROOT / 'patches/mfc-j5730dw-za/control.c').read_text()
        catalogue = re.search(r'Special Maintenance \(00\), 36 internal entries: "\s*"([0-9, ]+)\.', control)
        self.assertIsNotNone(catalogue)
        self.assertEqual(catalogue[1].split(', '), special)

    def test_all_jobs_execute_native_ring_and_scheduler_once(self):
        for job in range(1, 10):
            for head in (0, 31):
                for m in self.machines(head=head):
                    self.assertEqual(m.submit(job), 0)
                    self.assertEqual(m.value(RING + head * 4), job)
                    self.assertEqual(m.events, [b'\x07\0\0\0'])
                    self.assertEqual(m.submit(job), 2)
                    m.scheduler_locked = True
                    self.assertEqual(m.call(0x407739ac), 0)
                    m.scheduler_locked = False
                    self.assertEqual(m.launched, [job])
                    self.assertEqual(m.value(QUEUE), (head + 1) % 32)
                    self.assertEqual(m.value(TOKEN), 1)

    def test_busy_fault_stale_and_unavailable_do_not_enqueue(self):
        cases = [({'count': 1}, 1), ({'count': 32}, 1), ({'active': 1}, 1),
                 ({'lock_error': True}, 1), ({'blocked': 1}, 3), ({'fault_error': -1}, 3),
                 ({'token': 4}, 2), ({'token': 0xffffffff}, 4), ({'mutex': 0}, 4), ({'head': 32}, 4)]
        cases += [({'busy_resource': r}, 1) for r in (0x24, 0x1f, 0x1a)]
        for options, expected in cases:
            for m in self.machines(**options):
                with self.subTest(options=options):
                    self.assertEqual(m.submit(), expected)
                    self.assertEqual(m.events, [])
                    self.assertEqual(m.value(TOKEN), options.get('token', 0))
        for job in (0, 10, 0xffffffff):
            for m in self.machines():
                self.assertEqual(m.submit(job), 4)
                self.assertEqual(m.events, [])

    def test_event_failure_removes_only_new_request_and_consumes_token(self):
        for m in self.machines(event_error=True, head=31):
            self.assertEqual(m.submit(), 4)
            self.assertEqual(m.value(QUEUE), 0)
            self.assertEqual(m.value(RING + 31 * 4), 0)
            self.assertEqual(m.value(TOKEN), 1)
            self.assertEqual(m.submit(), 2)

    def test_failed_rollback_or_unlock_blocks_further_changes(self):
        for options in ({'event_error': True, 'rollback_error': True}, {'unlock_error': True}):
            for m in self.machines(**options):
                self.assertEqual(m.submit(), 5)
                self.assertEqual(m.value(TOKEN), 0xffffffff)
                self.assertEqual(m.submit(token=0xffffffff), 4)

    def test_scheduler_rechecks_fault_and_resources_after_enqueue(self):
        for options in ({'blocked': 1}, {'busy_resource': 0x24}, {'launch_error': -0x133}):
            for m in self.machines(group=0):
                self.assertEqual(m.submit(), 0)
                m.options.update(options)
                m.scheduler_locked = True
                self.assertEqual(m.call(0x407739ac), 0)
                self.assertEqual(m.value(QUEUE) >> 16, 1)
                self.assertEqual(m.launched, [2] if 'launch_error' in options else [])


if __name__ == '__main__':
    unittest.main()
