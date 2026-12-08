"""Compiled rule storage, web requests and recovery with a modeled flash API."""
import json
import os
from pathlib import Path
import struct
import unittest
import zlib

from test_bh17_web_integration import WebMachine
from test_bh17_backend import IMAGE, DEPENDENCIES, DATA
from build_bh17_diagnostic import read_payload, function_symbol
from bh17_patches import POLICY_STATE, POLICY_STATE_SIZE


def record(revision, packed):
    raw = struct.pack('<III', 0x31524349, revision, packed)
    return raw + struct.pack('<I', zlib.crc32(raw))


class RuleMachine(WebMachine):
    def __init__(self, *args, files=None, **options):
        super().__init__(*args, **options)
        self.files = dict(files or {})
        self.durable_files = dict(self.files)
        self.handles = {}
        self.fs_locks, self.file_ops = set(), []
        self.error = 0
        self.native_counter_calls = self.sample_calls = 0
        self.u.mem_write(POLICY_STATE, bytes(POLICY_STATE_SIZE))
        self.u.mem_write(0x4282f880, struct.pack('<4I', 21, 0, 0, 22))
        self.u.mem_write(0x428546d4, struct.pack('<I', not options.get('unmounted', False)))

    def write(self, uc, access, address, size, value, data):
        if POLICY_STATE <= address and address + size <= POLICY_STATE + POLICY_STATE_SIZE:
            return
        if 0x4282ed84 <= address < 0x4282ed88 and size == 1:
            return
        super().write(uc, access, address, size, value, data)

    def code(self, uc, address, size, data):
        from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_PC, UC_ARM_REG_LR
        a = [uc.reg_read(r) for r in self.registers]
        result = 0
        if 0x40933df6 <= address < 0x40933dfc or 0x404d30d4 <= address < 0x404d30dc:
            return
        if address == 0x404d2f6c:
            self.native_counter_calls += 1
            result = 255
        elif address == 0x40a6f3e2:
            result = 0
        elif address == 0x40a704b6:
            self.sample_calls += 1
            result = 200
        elif address == 0x40a9a28e and a[0] in (21, 22):
            assert a[1:3] == [0, 10]
            assert a[0] not in self.fs_locks
            assert a[0] == 22 or 22 in self.fs_locks
            result = -1 if self.options.get('take_failure') == a[0] else 0
            if result == 0:
                self.fs_locks.add(a[0])
        elif address == 0x40a9a31c and a[0] in (21, 22):
            assert a[0] in self.fs_locks
            result = -1 if self.options.get('give_failure') == a[0] else 0
            if result == 0:
                self.fs_locks.remove(a[0])
        elif address == 0x40a00184:
            assert self.fs_locks == {21, 22}
            assert not self.handles, 'Close the record before committing it'
            name = self.text(a[0])
            assert name in ('A:\\inkrule0.dat', 'A:\\inkrule1.dat')
            slot = int(name[-5])
            self.file_ops.append(address)
            if not self.options.get('commit_error'):
                self.durable_files[slot] = self.files[slot]
            if self.options.get('read_error_after_commit'):
                self.options['read_error'] = True
            result = -1 if self.options.get('commit_error') or self.options.get('commit_error_after_write') else 0
        elif address in (0x404feada, 0x404ff0a2, 0x404ff02c, 0x404fea70, 0x409ff776):
            assert self.fs_locks == {21, 22}, 'File access without both native SPI locks'
            self.file_ops.append(address)
            if address == 0x409ff776:
                result = self.error
            elif address == 0x404feada:
                name = self.text(a[0])
                assert name in ('A:\\inkrule0.dat', 'A:\\inkrule1.dat')
                slot = int(name[-5])
                assert a[1] in (0, 0x19)
                if self.options.get('open_error') or (a[1] == 0 and slot not in self.files):
                    self.error = self.options.get('open_error', 2)
                    result = -1
                else:
                    if a[1] == 0x19:
                        self.files[slot] = b''
                    result = 30 + slot
                    self.handles[result] = [slot, 0, a[1]]
            elif address == 0x404fea70:
                del self.handles[a[0]]
                result = -1 if self.options.get('close_error') else 0
            else:
                slot, position, mode = self.handles[a[0]]
                if address == 0x404ff0a2:
                    raw = self.files[slot][position:position + a[2]]
                    uc.mem_write(a[1], raw)
                    result = -1 if self.options.get('read_error') else len(raw)
                else:
                    assert mode == 0x19
                    raw = bytes(uc.mem_read(a[1], a[2]))
                    result = min(a[2], self.options.get('short_write', a[2]))
                    self.files[slot] = raw[:result]
                    if self.options.get('corrupt_write'):
                        self.files[slot] = bytes([raw[0] ^ 1]) + raw[1:]
                self.handles[a[0]][1] += max(result, 0)
        else:
            return super().code(uc, address, size, data)
        uc.reg_write(UC_ARM_REG_R0, result & 0xffffffff)
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))


@unittest.skipUnless(IMAGE and DEPENDENCIES and os.environ.get('BROTHER_BH17_CONTROL_DIR'),
                     'Requires a generated calibration artifact and private ZA source')
class RuleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = Path(os.environ['BROTHER_BH17_CONTROL_DIR'])
        cls.application = (directory / 'patched-ZlibRo.bin').read_bytes()
        elf = (directory / 'diagnostic.elf').read_bytes()
        cls.payload, cls.entry = read_payload(elf)
        cls.get = function_symbol(elf, 'bh17_rules_get')
        cls.save = function_symbol(elf, 'bh17_rules_save')
        cls.default = json.loads((directory / 'manifest.json').read_text())['ink_policies']
        cls.default = cls.default['count_based_low_mask'] | cls.default['continue_empty_mask'] << 4

    def machine(self, **options):
        return RuleMachine(self.application, self.payload, self.entry, **options)

    def get_rules(self, machine):
        machine.call(self.get, DATA)
        return struct.unpack('<II', machine.u.mem_read(DATA, 8))

    def save_rules(self, machine, color, low, empty, expected=None):
        expected = expected or self.get_rules(machine)
        machine.u.mem_write(DATA, struct.pack('<5I', color, low, empty, *expected))
        return machine.call(self.save, DATA)

    def test_save_each_color_preserves_other_rules_and_counters_across_reboot(self):
        for color in range(4):
            for low in range(2):
                for empty in range(2):
                    with self.subTest(color=color, low=low, empty=empty):
                        m = self.machine(files={0: record(7, 0xa5)})
                        before = bytes(m.physical)
                        self.assertEqual(self.get_rules(m), (0xa5, 7))
                        self.assertEqual(self.save_rules(m, color, low, empty), 0)
                        desired = (0xa5 & ~(17 << color)) | (low << color) | (empty << (color + 4))
                        self.assertEqual(self.get_rules(m)[0], desired)
                        self.assertEqual(m.physical, before)
                        self.assertFalse(m.writes or m.fs_locks or m.handles)
                        reboot = self.machine(files=m.durable_files)
                        self.assertEqual(self.get_rules(reboot), self.get_rules(m))
                        reads = len(reboot.file_ops)
                        self.get_rules(reboot)
                        self.assertEqual(len(reboot.file_ops), reads, 'Cached read must avoid filesystem I/O')

    def test_no_files_defaults_and_invalid_slot_recovery(self):
        cases = (({}, (self.default, 0)), ({0: b'partial'}, (0, 0)),
                 ({0: record(2, 3), 1: b'partial'}, (3, 2)),
                 ({0: record(2, 3), 1: record(3, 7)}, (7, 3)),
                 ({0: record(2, 3) + b'extra'}, (0, 0)))
        for files, expected in cases:
            with self.subTest(files=files):
                m = self.machine(files=files)
                self.assertEqual(self.get_rules(m), expected)
                self.assertEqual(m.files, files)
                self.assertFalse(m.fs_locks or m.handles)

    def test_unreadable_settings_use_native_rules_until_loaded(self):
        for options in ({'unmounted': True}, {'open_error': 5}, {'take_failure': 21}):
            m = self.machine(files={0: record(4, 16)}, **options)
            self.assertEqual(self.get_rules(m), (0, 0))
            m.options.clear()
            m.u.mem_write(0x428546d4, struct.pack('<I', 1))
            self.assertEqual(self.get_rules(m), (16, 4))

    def test_saving_defaults_creates_a_persistent_record(self):
        m = self.machine()
        self.assertEqual(self.save_rules(m, 0, self.default & 1, (self.default >> 4) & 1), 0)
        self.assertEqual(m.files, {0: record(1, self.default)})
        self.assertEqual(self.get_rules(self.machine(files=m.durable_files)), (self.default, 1))

    def test_commit_is_required_even_when_closed_record_reads_back(self):
        m = self.machine()
        self.assertEqual(self.save_rules(m, 2, 0, 0), 0)
        self.assertIn(0x40a00184, m.file_ops)
        self.assertEqual(self.get_rules(self.machine(files=m.durable_files)), (187, 1))

    def test_failed_commit_keeps_active_rules_and_blocks_further_rule_writes(self):
        for option in ('commit_error', 'commit_error_after_write', 'close_error', 'read_error_after_commit'):
            m = self.machine(files={0: record(1, 255)})
            self.get_rules(m)
            m.options[option] = True
            self.assertEqual(self.save_rules(m, 2, 0, 0), 5)
            self.assertEqual(self.get_rules(m), (255, 1))
            operations = len(m.file_ops)
            m.options.clear()
            self.assertEqual(self.save_rules(m, 2, 0, 0), 5)
            self.assertEqual(len(m.file_ops), operations)
            self.assertFalse(m.fs_locks or m.handles)
            expected = (187, 2) if option in ('commit_error_after_write', 'read_error_after_commit') else (255, 1)
            self.assertEqual(self.get_rules(self.machine(files=m.durable_files)), expected)

    def test_stale_forms_invalid_fields_and_unavailable_storage_do_not_write(self):
        for options, args, result in (({}, (0, 0, 0, (255, 3)), 2),
                                     ({}, (4, 0, 0, (255, 4)), 4),
                                     ({'open_error': 5}, (0, 0, 0, (255, 4)), 3),
                                     ({'unmounted': True}, (0, 0, 0, (255, 4)), 3),
                                     ({'take_failure': 21}, (0, 0, 0, (255, 4)), 1),
                                     ({'take_failure': 22}, (0, 0, 0, (255, 4)), 1)):
            m = self.machine(files={0: record(4, 255)}, **options)
            self.assertEqual(self.save_rules(m, *args), result)
            self.assertEqual(m.files, {0: record(4, 255)})
            self.assertFalse(m.fs_locks or m.handles)

    def test_torn_write_retains_previous_record_and_reports_uncertainty(self):
        for amount in range(16):
            m = self.machine(files={0: record(1, 255)}, short_write=amount)
            self.assertEqual(self.save_rules(m, 2, 0, 0), 5)
            self.assertEqual(m.files[0], record(1, 255))
            reboot = self.machine(files=m.durable_files)
            self.assertEqual(self.get_rules(reboot), (255, 1))
        m = self.machine(files={0: record(1, 255)}, corrupt_write=True)
        self.assertEqual(self.save_rules(m, 2, 0, 0), 5)
        self.assertEqual(self.get_rules(self.machine(files=m.durable_files)), (255, 1))

    def test_unlock_failures_block_further_storage_access(self):
        for sem in (21, 22):
            m = self.machine(files={0: record(1, 255)})
            self.get_rules(m)
            m.options['give_failure'] = sem
            self.assertEqual(self.save_rules(m, 2, 0, 0), 5)
            count = len(m.file_ops)
            self.assertEqual(self.save_rules(m, 1, 0, 0), 5)
            self.assertEqual(len(m.file_ops), count)
        m = self.machine(take_failure=21, give_failure=22)
        self.assertEqual(self.save_rules(m, 0, 0, 0, (255, 0)), 5)
        self.assertEqual(m.file_ops, [])

    def test_uncertain_rule_locks_skip_native_rendering_and_counter_access(self):
        body = b'cfw_action=set_rules&cfw_color=2&cfw_low=0&cfw_empty=0&cfw_rules=255&cfw_revision=1'
        for method in ('GET', 'POST'):
            for sem in (21, 22):
                m = self.machine(files={0: record(1, 255)}, method=method, body=body, give_failure=sem)
                self.assertIn('uncertain', m.render())
                self.assertEqual(m.rendered_levels, [])
                self.assertEqual(m.reads, [])
                operations = len(m.file_ops)
                m.output.clear()
                self.assertIn('uncertain', m.render())
                self.assertEqual(len(m.file_ops), operations)

                for physical in range(4):
                    m.call(0x40933df6, physical)
                m.call(0x404d30d4, DATA)
                self.assertEqual(m.native_counter_calls, 0)
                self.assertEqual(m.sample_calls, 0)
                self.assertEqual(m.reads, [])
                self.assertEqual(len(m.file_ops), operations)

    def test_lazy_hook_load_failure_does_not_reach_counter_io(self):
        for sem in (21, 22):
            for hook, arg in ((0x40933df6, 0), (0x404d30d4, DATA)):
                m = self.machine(files={0: record(1, 255)}, give_failure=sem)
                m.call(hook, arg)
                self.assertEqual(m.reads, [])
                self.assertEqual(m.native_counter_calls, 0)

    def test_native_commit_wrapper_forwards_path_and_propagates_errors(self):
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
        from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2
        from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_LR, UC_ARM_REG_SP
        for disabled, failure in ((False, False), (False, True), (True, False)):
            u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
            u.mem_map(0x40433000, 0x43000000 - 0x40433000)
            u.mem_map(0x100000, 0x20000)
            u.mem_write(0x40433e00, self.application)
            u.mem_write(0x42832e41, bytes([disabled]))
            u.mem_write(0x4283ac74, struct.pack('<I', 0x2001))
            u.mem_write(DATA, b'A:\\inkrule0.dat\0')
            calls = []

            def hook(uc, address, size, data):
                if address in (0x404fdef4, 0x40ab2d5e, 0x409ff78a):
                    calls.append(address)
                    if address == 0x404fdef4:
                        self.assertEqual([uc.reg_read(r) for r in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2)],
                                         [0x2001, DATA, 0xffffffff])
                    elif address == 0x409ff78a:
                        self.assertEqual(uc.reg_read(UC_ARM_REG_R0), 1)
                    uc.reg_write(UC_ARM_REG_R0, int(failure))
                    uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
                else:
                    self.assertTrue(0x40a00184 <= address < 0x40a001b8, hex(address))

            u.hook_add(UC_HOOK_CODE, hook)
            u.reg_write(UC_ARM_REG_SP, 0x11f000)
            u.reg_write(UC_ARM_REG_LR, 0x100001)
            u.reg_write(UC_ARM_REG_R0, DATA)
            u.emu_start(0x40a00185, 0x100000, count=1000)
            self.assertEqual(u.reg_read(UC_ARM_REG_PC), 0x100000)
            self.assertEqual(u.reg_read(UC_ARM_REG_R0), 0xffffffff if failure else 0)
            self.assertEqual(calls, [] if disabled else
                             [0x404fdef4, 0x40ab2d5e, 0x409ff78a] if failure else [0x404fdef4])

    def test_native_file_api_registers_a_new_task_after_global_initialization(self):
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
        from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_PC, UC_ARM_REG_LR, UC_ARM_REG_SP
        for initialized in (False, True):
            u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
            u.mem_map(0x40433000, 0x43000000 - 0x40433000)
            u.mem_map(0x100000, 0x20000)
            u.mem_write(0x40433e00, self.application)
            u.mem_write(0x428546d4, struct.pack('<4I', initialized, 29, DATA, 15))
            calls = []

            def hook(uc, address, size, data):
                if address in (0x407628a8, 0x40762920, 0x407635d8, 0x4061d60a):
                    calls.append(address)
                    value = 7 if address == 0x407635d8 else 0 if address == 0x4061d60a else 1
                    uc.reg_write(UC_ARM_REG_R0, value)
                    uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
                else:
                    self.assertTrue(0x404fe274 <= address < 0x404fe288 or
                                    0x4061f326 <= address < 0x4061f458, hex(address))

            u.hook_add(UC_HOOK_CODE, hook)
            u.reg_write(UC_ARM_REG_SP, 0x11f000)
            u.reg_write(UC_ARM_REG_LR, 0x100001)
            u.emu_start(0x404fe275, 0x100000, count=10000)
            self.assertEqual(u.reg_read(UC_ARM_REG_PC), 0x100000)
            result = u.reg_read(UC_ARM_REG_R0)
            if initialized:
                self.assertEqual(result, 0)
                self.assertEqual(bytes(u.mem_read(DATA, 4)), struct.pack('<I', 7))
                self.assertIn(0x4061d60a, calls)
            else:
                self.assertNotEqual(result, 0)
                self.assertEqual(calls, [])

    def test_authenticated_web_rules_save_and_rejected_requests(self):
        body = b'cfw_action=set_rules&cfw_color=2&cfw_low=0&cfw_empty=0&cfw_rules=255&cfw_revision=1'
        m = self.machine(files={0: record(1, 255)}, body=body)
        self.assertIn('Cyan: Rules saved and read back.', m.render())
        self.assertEqual(self.get_rules(m), (187, 2))
        self.assertEqual(m.writes, [])
        for options in ({'logged': 0}, {'origin': 'http://other.local'}, {'method': 'GET'},
                        {'body': body + b'&cfw_low=1'}, {'body': body + b'&'},
                        {'body': body.replace(b'cfw_revision=1', b'cfw_revision=4294967296')},
                        {'body': body.replace(b'cfw_color=2', b'cfw_color=4')},
                        {'body': body.replace(b'cfw_low=0', b'cfw_low=2')}):
            m = self.machine(files={0: record(1, 255)}, body=body, **{k: v for k, v in options.items() if k != 'body'})
            if 'body' in options:
                m = self.machine(files={0: record(1, 255)}, **options)
            m.render()
            self.assertEqual(m.files, {0: record(1, 255)})
            self.assertEqual(m.writes, [])

    def test_saved_rules_drive_native_sensor_and_empty_hooks_per_color(self):
        for color in range(4):
            with self.subTest(color=color):
                m = self.machine(files={0: record(1, 255)})
                self.assertEqual(self.save_rules(m, color, 0, 0), 0)
                for logical, physical in enumerate((0, 2, 1, 3)):
                    self.assertEqual(m.call(0x40933df6, physical), int(logical == color))
                m.u.mem_write(DATA, b'\xab' * 8)
                m.call(0x404d30d4, DATA)
                self.assertEqual(bytes(m.u.mem_read(DATA, 8)),
                                 b'\xab\xab' + bytes([1 << color, 15 ^ (1 << color)]) + b'\xab' * 4)
                self.assertEqual(m.writes, [])


if __name__ == '__main__':
    unittest.main()
