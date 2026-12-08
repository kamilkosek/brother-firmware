"""Execute ZA chip-count checks and fault aggregation through the emitted hooks."""
import importlib.util
import json
import os
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from bh17_patches import BASE, CHIP_COUNT_ENTRY, CHIP_FAULT_ENTRY, CHIP_RESPONSE_ENTRY, CHIP_STATE, POLICY_STATE
from build_bh17_diagnostic import PAYLOAD_BASE
from extract_bh17 import inspect

IMAGE = os.environ.get('BROTHER_BH17_IMAGE')
DIRECTORY = os.environ.get('BROTHER_BH17_CONTROL_DIR')
DEPENDENCIES = importlib.util.find_spec('unicorn') is not None
STOP, STACK, RESPONSE, FLAGS, EMPTY, EXTRA = 0x100000, 0x11f000, 0x101000, 0x102000, 0x103000, 0x104000
COLORS = (0, 0x11, 0x12, 0x13)


class ChipMachine:
    def __init__(self, application):
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
        from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3
        self.registers = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
        self.u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        self.u.mem_map(BASE & ~4095, 0x43000000 - (BASE & ~4095))
        self.u.mem_map(STOP, 0x20000)
        self.u.mem_write(BASE, application)
        self.end = BASE + len(application)
        self.icerr, self.exhausted = [], []
        self.cart_errors = [0] * 4
        self.used = 101
        self.u.hook_add(UC_HOOK_CODE, self.code)
        self.u.hook_add(UC_HOOK_MEM_WRITE, self.write)

    def write(self, uc, access, address, size, value, data):
        ranges = ((STACK - 1024, STACK), (FLAGS, FLAGS + 4), (EMPTY, EMPTY + 1),
                  (EXTRA, EXTRA + 4))
        if not any(lo <= address and address + size <= hi for lo, hi in ranges):
            raise AssertionError(f'Unexpected write {address:#x}+{size}')

    def code(self, uc, address, size, data):
        from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_LR, UC_ARM_REG_PC
        args = [uc.reg_read(r) for r in self.registers]
        if (0x4062ecae <= address < 0x4062ef28 or
                0x4062f2ce <= address < 0x4062f800 or PAYLOAD_BASE <= address < self.end):
            return
        if address == 0x40a673b6:
            result = 1
        elif address == 0x40a67426:
            self.icerr.append(tuple(args[:2]))
            self.cart_errors[COLORS.index(args[0])] = args[1]
            result = 0
        elif address == 0x40a6949c:
            assert args[1] == 1
            color = (0x5d1, 0x5d3, 0x5d2, 0x5d4).index(args[0])
            uc.mem_write(args[2], bytes([self.cart_errors[color]]))
            result = 0
        elif address == 0x40a01dda:
            self.exhausted.append(args[0])
            result = 0
        elif address == 0x40a0271c:
            result = self.used
        elif address == 0x40a673ee:
            result = 0
        else:
            raise AssertionError(f'Unexpected native call {address:#x}')
        uc.reg_write(UC_ARM_REG_R0, result)
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    def prepare(self, mask=15, status=0, remaining=0, flags=b'\0' * 4, empty=0, blocked=False):
        raw = bytearray(0xc0)
        raw[8:12] = bytes([status] * 4)
        raw[12] = 0xff
        for i in range(4):
            struct.pack_into('<Q', raw, 0x20 + 8 * i, remaining)
        self.u.mem_write(RESPONSE, bytes(raw))
        self.u.mem_write(FLAGS, flags)
        self.u.mem_write(EMPTY, bytes([empty]))
        self.u.mem_write(EXTRA, b'\0' * 4)
        self.u.mem_write(POLICY_STATE, struct.pack('<5I', mask << 4, 4, 0, 1, 6 if blocked else 0))
        self.icerr.clear()
        self.exhausted.clear()

    def call(self, address, *args):
        from unicorn.arm_const import UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R4
        self.u.reg_write(UC_ARM_REG_SP, STACK)
        self.u.reg_write(UC_ARM_REG_LR, STOP | 1)
        for reg, value in zip(self.registers, args):
            self.u.reg_write(reg, value)
        self.u.reg_write(UC_ARM_REG_R4, 0xabcdef01)
        if len(args) > 4:
            self.u.mem_write(STACK, struct.pack('<I', args[4]))
        self.u.emu_start(address | 1, STOP, count=10000)
        assert self.u.reg_read(UC_ARM_REG_PC) == STOP
        assert self.u.reg_read(UC_ARM_REG_SP) == STACK
        assert self.u.reg_read(UC_ARM_REG_R4) == 0xabcdef01
        return bytes(self.u.mem_read(FLAGS, 4)), self.u.mem_read(EMPTY, 1)[0]


class ResponseMachine(ChipMachine):
    def __init__(self, application):
        super().__init__(application)
        self.messages = []

    def write(self, uc, access, address, size, value, data):
        if (RESPONSE + 0x18 <= address and address + size <= RESPONSE + 0x38 or
                RESPONSE <= address and address + size <= RESPONSE + 4 or
                CHIP_STATE <= address and address + size <= CHIP_STATE + 16):
            return
        super().write(uc, access, address, size, value, data)

    def code(self, uc, address, size, data):
        from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_LR, UC_ARM_REG_PC
        args = [uc.reg_read(r) for r in self.registers]
        if 0x4094047a <= address < 0x409404e8 or 0x409405bc <= address < 0x409405ce:
            return
        if address == 0x40ab3a48:
            assert args[2] in (4, 0xb8)
            uc.mem_write(args[0], bytes(uc.mem_read(args[1], args[2])))
        elif address == 0x40ab0222:
            assert args[2:] == [0xc0, 0]
            self.messages.append(bytes(uc.mem_read(args[1], args[2])))
        elif address != 0x40ab2d5e:
            return super().code(uc, address, size, data)
        uc.reg_write(UC_ARM_REG_R0, 0)
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    def dispatch(self, kind, raw, mask=15, blocked=False):
        self.prepare(mask=mask, blocked=blocked)
        self.u.mem_write(RESPONSE, raw)
        self.messages.clear()
        self.call(CHIP_RESPONSE_ENTRY, kind, RESPONSE)
        assert len(self.messages) == 1
        header, payload = self.messages[0][:4], self.messages[0][8:]
        assert header == struct.pack('<HH', 0x1a5, kind)
        assert bytes(self.u.mem_read(RESPONSE, len(raw))) == payload
        return payload


class ClassificationMachine(ResponseMachine):
    def write(self, uc, access, address, size, value, data):
        if 0x42835a78 <= address and address + size <= 0x42835a7c:
            return
        if address in (0x428358e6, 0x428358e7, 0x428358e8, 0x428358e9, 0x428358f9) and size == 1:
            return
        super().write(uc, access, address, size, value, data)

    def code(self, uc, address, size, data):
        from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_LR, UC_ARM_REG_PC
        if (0x404d9820 <= address < 0x404d999c or 0x404d89de <= address < 0x404d8ab2 or
                0x404d8b9c <= address < 0x404d8bd4 or address == 0x40a69656):
            return
        if address in (0x405ed0ce, 0x404d73b2, 0x404d8972, 0x40ab1138):
            uc.reg_write(UC_ARM_REG_R0, 0)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
            return
        super().code(uc, address, size, data)

    def classify(self, payload, near, empty):
        self.u.mem_write(RESPONSE + 8, payload)
        self.u.mem_write(0x42835a70, bytes([0, 0, near, empty]))
        flags, _ = self.call(0x4062f6de, RESPONSE, EMPTY, EXTRA, FLAGS, EXTRA)
        self.u.mem_write(0x42835b38, flags)
        self.u.mem_write(0x42835a70, bytes([0, 0, near, empty]))
        self.u.mem_write(0x42835a78, bytes([1] * 4))
        previous = struct.unpack('<I', self.u.mem_read(0x404d9b50, 4))[0]
        self.u.mem_write(previous, bytes([1] * 4))
        self.call(0x404d9820, RESPONSE)
        return bytes(self.u.mem_read(0x42835a78, 4))[::-1]

    def restore_boot_errors(self):
        self.u.mem_write(0x42835b40, bytes(self.u.mem_read(0x42835a78, 4)))
        self.call(0x404d89de, 0, 0, 0, 0)
        return bytes(self.u.mem_read(0x42835a78, 4))[::-1]


@unittest.skipUnless(IMAGE and DIRECTORY and DEPENDENCIES,
                     'Requires private ZA source, generated calibration build and Unicorn')
class ChipPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original = ChipMachine(inspect(Path(IMAGE).read_bytes())[0]['ZlibRo'])
        cls.patched = ChipMachine((Path(DIRECTORY) / 'patched-ZlibRo.bin').read_bytes())
        manifest = json.loads((Path(DIRECTORY) / 'manifest.json').read_text())
        assert {CHIP_COUNT_ENTRY, CHIP_FAULT_ENTRY, CHIP_RESPONSE_ENTRY} <= {
            patch['address'] for patch in manifest['instruction_patches']}

    def test_zero_boundary_and_large_chip_counts_for_every_color_mask(self):
        for mask in range(16):
            suppressed = sum((0x80 >> i) for i in range(4) if mask & (1 << i))
            for remaining in (0, 1, 5, 6, 0xffffffff, 0x100000000, 0xffffffffff):
                for m in (self.original, self.patched):
                    m.prepare(mask=mask, remaining=remaining, flags=b'\xa5\x5a\xaf\xc3')
                expected, _ = self.original.call(CHIP_COUNT_ENTRY, RESPONSE, FLAGS)
                actual, _ = self.patched.call(CHIP_COUNT_ENTRY, RESPONSE, FLAGS)
                with self.subTest(mask=mask, remaining=remaining):
                    self.assertEqual(expected[2], 0xff if remaining <= 5 else 0x0f)
                    self.assertEqual(actual, expected[:2] + bytes([expected[2] & ~suppressed]) + expected[3:])

    def test_native_response_decoder_count_check_and_fault_aggregation(self):
        for mask in range(16):
            empty = sum(8 >> i for i in range(4) if not mask & (1 << i))
            for m in (self.original, self.patched):
                m.prepare(mask=mask)
            _, native_empty = self.original.call(0x4062f6b6, RESPONSE, EMPTY, EXTRA, FLAGS, EXTRA)
            _, patched_empty = self.patched.call(0x4062f6b6, RESPONSE, EMPTY, EXTRA, FLAGS, EXTRA)
            self.assertEqual(native_empty, 15)
            self.assertEqual(patched_empty, empty)
            self.assertEqual(dict(self.patched.icerr), {
                color: int(not mask & (1 << i)) for i, color in enumerate(COLORS)})
            self.assertEqual(self.patched.exhausted, [c for i, c in enumerate(COLORS) if not mask & (1 << i)])

    def test_reinsertion_clears_old_exhaustion_without_clearing_other_faults(self):
        for mask in range(16):
            selected = sum(8 >> i for i in range(4) if mask & (1 << i))
            for status in (0, 0x46):
                for byte, bit in ((0, 0), (0, 2), (1, 2), (2, 2), (3, 2), (3, 0x20)):
                    flags = bytearray(b'\0\0\xf0\0')
                    flags[byte] |= bit
                    self.patched.prepare(mask=mask, status=status, flags=bytes(flags), empty=15)
                    actual, empty = self.patched.call(CHIP_FAULT_ENTRY, RESPONSE, EMPTY, FLAGS)
                    self.assertEqual(actual[2], flags[2] & ~(selected << 4))
                    self.assertEqual(empty, (15 & ~selected) | (2 if bit else 0))

    def test_unreadable_and_other_chip_statuses_retain_native_behavior(self):
        for status in range(256):
            if status in (0, 0x46):
                continue
            for m in (self.original, self.patched):
                m.prepare(status=status, flags=b'\xff' * 4, empty=15)
            expected = self.original.call(0x4062f6b6, RESPONSE, EMPTY, EXTRA, FLAGS, EXTRA)
            actual = self.patched.call(0x4062f6b6, RESPONSE, EMPTY, EXTRA, FLAGS, EXTRA)
            self.assertEqual(actual, expected, f'status {status:#x}')
            self.assertEqual(self.patched.icerr, self.original.icerr)
            self.assertEqual(self.patched.exhausted, self.original.exhausted)

    def test_blocked_storage_preserves_native_checks(self):
        for m in (self.original, self.patched):
            m.prepare(blocked=True)
        expected = self.original.call(0x4062f6b6, RESPONSE, EMPTY, EXTRA, FLAGS, EXTRA)
        self.assertEqual(self.patched.call(0x4062f6b6, RESPONSE, EMPTY, EXTRA, FLAGS, EXTRA), expected)

    def test_alternate_status_and_initialization_caller_obey_color_rules(self):
        for address in (0x4062f6b6, 0x4062f6de):
            for mask in range(16):
                selected = sum(0x80 >> i for i in range(4) if mask & (1 << i))
                for used in (0, 0xffffffff):
                    for m in (self.original, self.patched):
                        m.prepare(mask=mask, status=0x46, flags=b'\0\0\xf0\0')
                        m.used = used
                    expected, _ = self.original.call(address, RESPONSE, EMPTY, EXTRA, FLAGS, EXTRA)
                    actual, _ = self.patched.call(address, RESPONSE, EMPTY, EXTRA, FLAGS, EXTRA)
                    self.assertEqual(expected[2] & 0xf0, 0xf0 if used else 0)
                    self.assertEqual(actual, expected[:2] + bytes([expected[2] & ~selected]) + expected[3:])


@unittest.skipUnless(IMAGE and DIRECTORY and DEPENDENCIES,
                     'Requires private ZA source, generated calibration build and Unicorn')
class ChipResponseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original = ResponseMachine(inspect(Path(IMAGE).read_bytes())[0]['ZlibRo'])
        cls.patched = ResponseMachine((Path(DIRECTORY) / 'patched-ZlibRo.bin').read_bytes())

    @staticmethod
    def response(counts, statuses=(0, 0, 0, 0)):
        raw = bytearray((i * 17 + 3) & 255 for i in range(0xb8))
        raw[:4] = bytes(statuses)
        for color, count in enumerate(counts):
            struct.pack_into('<Q', raw, 0x18 + 8 * color, count)
        return bytes(raw)

    def test_shared_response_floor_and_native_stop_for_each_color(self):
        for kind in (2, 5):
            for mask in range(16):
                for count in (0, 1, 5, 6, 255, 256, 0xffffffff, 0x100000000, 0xffffffffffffffff):
                    raw = self.response([count] * 4)
                    expected = bytearray(raw)
                    for color in range(4):
                        if mask & (1 << color) and count < 6:
                            struct.pack_into('<Q', expected, 0x18 + 8 * color, 6)
                    self.assertEqual(self.original.dispatch(kind, raw, mask), raw)
                    self.assertEqual(self.patched.dispatch(kind, raw, mask), expected)

    def test_errors_inactive_colors_and_unrelated_messages_are_unchanged(self):
        for status in range(1, 256):
            if status in (2, 0x21):
                continue
            raw = self.response([0, 1, 5, 6], [status] * 4)
            for kind in (2, 5):
                self.assertEqual(self.patched.dispatch(kind, raw), raw)
        raw = self.response([0, 1, 5, 6])
        for kind in (0, 1, 3, 4, 6, 0xffff):
            self.assertEqual(self.patched.dispatch(kind, raw), raw)
        for kind in (2, 5):
            self.assertEqual(self.patched.dispatch(kind, raw, blocked=True), raw)

    def test_response_floor_feeds_unmodified_native_count_check(self):
        raw = self.response([0, 1, 5, 0], [0, 2, 0, 0])
        for kind in (2, 5):
            payload = self.patched.dispatch(kind, raw, mask=7)
            self.assertEqual(struct.unpack_from('<4Q', payload, 0x18), (6, 1, 6, 0))
            self.assertEqual(payload[:4], bytes([0, 0x46, 0, 0]))
            self.original.prepare()
            self.original.u.mem_write(RESPONSE + 8, payload)
            flags, _ = self.original.call(CHIP_COUNT_ENTRY, RESPONSE, FLAGS)
            self.assertEqual(flags[2], 0x10)

    def test_no_ack_uses_native_counter_mode_and_retains_original_observation(self):
        raw = self.response([0, 1, 5, 6], [2] * 4)
        for kind in (1, 2, 3, 5):
            for mask in range(16):
                actual = self.patched.dispatch(kind, raw, mask)
                self.assertEqual(actual[:4], bytes(0x46 if mask & (1 << c) else 2 for c in range(4)))
                self.assertEqual(actual[4:], raw[4:])
                self.assertEqual(struct.unpack('<4I', self.patched.u.mem_read(CHIP_STATE, 16)),
                                 (0x10002 | kind << 8,) * 4)
            self.assertEqual(self.patched.dispatch(kind, raw, blocked=True), raw)
        for kind in (0, 4, 6, 0xffff):
            self.assertEqual(self.patched.dispatch(kind, raw), raw)

    def test_inactive_reply_preserves_last_observation_and_mixed_statuses(self):
        raw = self.response([0] * 4, [0, 2, 0x40, 0x4b])
        actual = self.patched.dispatch(1, raw)
        self.assertEqual(actual[:4], bytes([0, 0x46, 0x40, 0x4b]))
        before = bytes(self.patched.u.mem_read(CHIP_STATE, 16))
        self.patched.dispatch(5, self.response([0] * 4, [0xff] * 4))
        self.assertEqual(bytes(self.patched.u.mem_read(CHIP_STATE, 16)), before)

    def test_activation_error_33_uses_counter_mode_without_changing_metadata(self):
        raw = self.response([0, 1, 5, 6], [0x21] * 4)
        for kind in (1, 2, 3, 5):
            for mask in range(16):
                actual = self.patched.dispatch(kind, raw, mask)
                self.assertEqual(actual[:4], bytes(0x46 if mask & (1 << c) else 0x21 for c in range(4)))
                self.assertEqual(actual[4:], raw[4:])
                self.assertEqual(struct.unpack('<4I', self.patched.u.mem_read(CHIP_STATE, 16)),
                                 (0x10021 | kind << 8,) * 4)
            self.assertEqual(self.patched.dispatch(kind, raw, blocked=True), raw)
        for kind in (0, 4, 6, 0xffff):
            self.assertEqual(self.patched.dispatch(kind, raw), raw)

    def test_activation_error_33_decoder_and_fault_aggregation(self):
        for color in range(4):
            for mask in (0, 1 << color):
                statuses = [0xff] * 4
                statuses[color] = 0x21
                raw = self.response([0] * 4, statuses)
                bit = 8 >> color
                for machine in (self.original, self.patched):
                    payload = machine.dispatch(1, raw, mask)
                    machine.prepare(mask=mask, empty=bit)
                    machine.cart_errors = [0] * 4
                    machine.cart_errors[color] = 1
                    machine.u.mem_write(RESPONSE + 8, payload)
                    machine.call(0x4062f2ce, RESPONSE, EMPTY, FLAGS, EXTRA)
                    machine.call(CHIP_COUNT_ENTRY, RESPONSE, FLAGS)
                    flags, empty = machine.call(CHIP_FAULT_ENTRY, RESPONSE, EMPTY, FLAGS)
                    resolved = machine is self.patched and mask != 0
                    self.assertEqual(bool(flags[2] & bit), not resolved)
                    self.assertEqual(bool(empty & bit), not resolved)
                    self.assertEqual(machine.cart_errors[color], 0 if resolved else 1)

    def test_native_startup_no_cartridge_classification_uses_counter_fallback(self):
        original = ClassificationMachine(inspect(Path(IMAGE).read_bytes())[0]['ZlibRo'])
        patched = ClassificationMachine((Path(DIRECTORY) / 'patched-ZlibRo.bin').read_bytes())
        for color in range(4):
            statuses = [0xff] * 4
            statuses[color] = 2
            raw = self.response([0] * 4, statuses)
            bit = 8 >> color
            for near in (0, bit):
                for empty in (0, bit):
                    for mask in (0, 1 << color):
                        native = original.classify(original.dispatch(5, raw), near, empty)
                        actual = patched.classify(patched.dispatch(5, raw, mask), near, empty)
                        expected = bytearray(native)
                        if mask and not near:
                            expected[color] = 2
                        self.assertEqual(native[color], 0 if empty else 5)
                        self.assertEqual(actual, expected)

    def test_startup_does_not_restore_resolved_counter_error_as_unknown_cartridge(self):
        original = ClassificationMachine(inspect(Path(IMAGE).read_bytes())[0]['ZlibRo'])
        patched = ClassificationMachine((Path(DIRECTORY) / 'patched-ZlibRo.bin').read_bytes())
        for color in range(4):
            for mask in (0, 1 << color):
                statuses = [0xff] * 4
                statuses[color] = 0x46
                payload = self.response([0] * 4, statuses)
                for machine in (original, patched):
                    machine.prepare(mask=mask)
                    machine.used = 0
                    machine.cart_errors = [0] * 4
                    machine.cart_errors[color] = 1
                    self.assertEqual(machine.classify(payload, 0, 0)[color], 2)
                with self.subTest(color=color, mask=mask):
                    self.assertEqual(original.restore_boot_errors()[color], 5)
                    self.assertEqual(patched.restore_boot_errors()[color], 2 if mask else 5)
                    self.assertEqual(patched.cart_errors[color], 0 if mask else 1)

    def test_stored_fault_is_preserved_for_other_errors_absence_and_native_stop(self):
        machine = self.patched
        for color in range(4):
            bit = 8 >> color
            for byte, flag in ((0, bit), (1, bit), (2, bit), (3, bit), (3, bit << 4)):
                machine.prepare(mask=1 << color, status=0x46)
                machine.cart_errors = [1] * 4
                machine.u.mem_write(0x42835a72, b'\0')
                flags = bytearray(4)
                flags[byte] = flag
                machine.u.mem_write(FLAGS, bytes(flags))
                machine.call(CHIP_COUNT_ENTRY, RESPONSE, FLAGS)
                self.assertEqual(machine.cart_errors, [1] * 4)
            machine.prepare(mask=1 << color, status=0x46)
            machine.cart_errors = [1] * 4
            machine.u.mem_write(0x42835a72, bytes([bit]))
            machine.call(CHIP_COUNT_ENTRY, RESPONSE, FLAGS)
            self.assertEqual(machine.cart_errors, [1] * 4)
        machine.cart_errors = [0] * 4
        machine.u.mem_write(0x42835a72, b'\0')
