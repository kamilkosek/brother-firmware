"""Exercise profile guards and the shared patch on a relocated synthetic target."""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from cartridge_profile import CartridgeProfile, HOOK_SYMBOLS

PROFILE = ROOT / 'patches/mfc-j5730dw-za/cartridge.json'
BASE, PAYLOAD, RAM, STOP, STACK = 0x200000, 0x202000, 0x220000, 0x100000, 0x11f000
RESPONSE, FLAGS, EMPTY = 0x221000, 0x222000, 0x222100
DEPENDENCIES = all(importlib.util.find_spec(name) for name in ('ziglang', 'unicorn'))


def target():
    data = json.loads(PROFILE.read_text())
    data.update(application_base=BASE, application_limit=BASE + 0x10000,
                observations_address=RAM + 0x40, absent_colors_address=RAM + 8,
                native_colors=[5, 6, 7, 8], native_bits=[1, 2, 4, 8], error_keys=[32, 33, 34, 35])
    data['protocol'].update(active_kinds=[7, 9], count_kinds=[7], fallback_statuses=[33],
                            message_status_offset=12, count_offset=32, count_stride=12)
    image = bytearray(4096)
    offsets = {'response': 0x102, 'count': 0x200, 'faults': 0x302}
    returns = {'response': '30b010bd', 'count': '70bd', 'faults': 'bde8f081'}
    for name, hook in data['hooks'].items():
        hook['address'] = BASE + offsets[name]
        code = bytes.fromhex(hook['expected'] + returns[name])
        image[offsets[name]:offsets[name] + len(code)] = code
    for name, offset in (('read_error', 0x800), ('set_error', 0x900)):
        data[name]['address'] = BASE + offset + 1
        code = bytes.fromhex(data[name]['expected'])
        image[offset:offset + len(code)] = code
    data['application_sha256'] = hashlib.sha256(image).hexdigest()
    return data, bytes(image)


class ProfileTests(unittest.TestCase):
    def test_guards_reject_foreign_bytes_and_wrong_bindings(self):
        data, application = target()
        profile = CartridgeProfile(data)
        profile.verify_source(application)
        with self.assertRaisesRegex(ValueError, 'exact original'):
            profile.verify_source(application + b'changed')
        changed = bytearray(application)
        changed[0x102] ^= 1
        data['application_sha256'] = hashlib.sha256(changed).hexdigest()
        with self.assertRaisesRegex(ValueError, 'binding'):
            CartridgeProfile(data).verify_source(changed)

    def test_invalid_layouts_statuses_and_position_dependent_replays_fail(self):
        data, _ = target()
        cases = [
            ('abi', None, 'arm-be32'), ('application_base', None, True),
            ('native_bits', None, [1, 2, 4, 4]), ('observations_address', None, BASE),
            ('protocol', 'fallback_statuses', [0]), ('protocol', 'count_kinds', [6]),
            ('protocol', 'count_offset', 180), ('protocol', 'count_size', 9),
        ]
        for key, nested, value in cases:
            current = copy.deepcopy(data)
            if nested is None:
                current[key] = value
            else:
                current[key][nested] = value
            with self.subTest(key=key, nested=nested), self.assertRaises(ValueError):
                CartridgeProfile(current)
        for instruction in ('ldr r0, [pc, #4]', 'bl 0x200100', 'mov pc, r0', 'pop {pc}'):
            current = copy.deepcopy(data)
            current['hooks']['count']['replay'] = [instruction]
            with self.subTest(instruction=instruction), self.assertRaisesRegex(ValueError, 'position-independent'):
                CartridgeProfile(current)

    def test_all_hooks_and_bounded_thumb_destinations_are_required(self):
        data, application = target()
        profile = CartridgeProfile(data)
        entries = {name: PAYLOAD + 1 + i * 16 for i, name in enumerate(HOOK_SYMBOLS)}
        changes = profile.patches(application, entries, PAYLOAD, PAYLOAD + 128)
        self.assertEqual(len(changes), 3)
        for name, (address, before, after) in zip(HOOK_SYMBOLS, changes):
            self.assertEqual(address, data['hooks'][name]['address'])
            self.assertEqual(len(before), len(after))
            self.assertEqual(int.from_bytes(after[-4:], 'little'), entries[name])
        for current in ({}, {**entries, 'response': PAYLOAD}, {**entries, 'count': PAYLOAD + 129}):
            with self.subTest(entries=current), self.assertRaises(ValueError):
                profile.patches(application, current, PAYLOAD, PAYLOAD + 128)

    def test_generated_header_uses_profile_and_replays_are_checked(self):
        data, _ = target()
        profile = CartridgeProfile(data)
        with tempfile.TemporaryDirectory() as directory:
            header = Path(directory) / 'cartridge_target.h'
            profile.write_header(header)
            text = header.read_text()
        self.assertIn('CFW_CHIP_COUNT_OFFSET 0x20u', text)
        self.assertIn('1: .word 0x20010d', text)
        with self.assertRaisesRegex(ValueError, 'replay differs'):
            profile.verify_replays(b'wrong', PAYLOAD, lambda name: PAYLOAD | 1)

    def test_extra_replay_instructions_and_wrong_resume_are_rejected(self):
        data, _ = target()
        profile = CartridgeProfile(data)
        for name, (address, expected, _) in list(profile.hooks.items()):
            profile.hooks = {name: (address, expected, [])}
            for alignment in (0, 2):
                # Thumb literal jumps with and without alignment padding.
                jump = bytes.fromhex('dff804f000bf' if (alignment + len(expected)) % 4 else 'dff800f0')
                resume = ((address + len(expected)) | 1).to_bytes(4, 'little')
                payload = expected + jump + resume
                base = PAYLOAD + alignment
                profile.verify_replays(payload, base, lambda _: base | 1)
                for malformed in (expected + bytes.fromhex('81b0') + jump + resume,
                                  payload[:-1], payload[:-4] + address.to_bytes(4, 'little')):
                    with self.subTest(hook=name, alignment=alignment), self.assertRaisesRegex(ValueError, 'immediately resume'):
                        profile.verify_replays(malformed, base, lambda _: base | 1)


@unittest.skipUnless(DEPENDENCIES, 'Requires ziglang and unicorn')
class PortablePatchTests(unittest.TestCase):
    fallback_statuses = [33]

    @classmethod
    def setUpClass(cls):
        import ziglang
        cls.directory = tempfile.TemporaryDirectory(prefix='cartridge-port-')
        cls.addClassCleanup(cls.directory.cleanup)
        output = Path(cls.directory.name)
        cls.data, original = target()
        cls.data['protocol']['fallback_statuses'] = cls.fallback_statuses
        cls.profile = CartridgeProfile(cls.data)
        cls.profile.write_header(output / 'cartridge_target.h')
        adapter = output / 'adapter.c'
        adapter.write_text('#include "cartridge.h"\nunsigned cfw_cartridge_continue_colors(void)\n'
                           '{ return *(volatile unsigned *)(uintptr_t)0x220000; }\n')
        linker = output / 'patch.ld'
        linker.write_text(f'ENTRY(cfw_chip_response)\nPHDRS {{ payload PT_LOAD FLAGS(5); }}\n'
                          f'SECTIONS {{ . = {PAYLOAD:#x}; .text : {{ *(.text*) *(.rodata*) }} :payload\n'
                          '.data : { *(.data*) *(.bss*) *(COMMON) } :payload\n'
                          'ASSERT(SIZEOF(.data) == 0, "Writable payload state")\n'
                          '/DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.comment*) *(.note*) } }\n')
        elf = output / 'patch.elf'
        command = [str(Path(ziglang.__file__).parent / 'zig'), 'cc', '-target', 'thumb-freestanding-eabi',
                   '-mcpu=generic+v7a-neon-vfp2-vfp3-vfp4', '-mthumb', '-mfloat-abi=soft',
                   '-ffreestanding', '-fno-builtin', '-fno-stack-protector', '-Oz', '-g', '-Wall', '-Wextra', '-Werror',
                   '-nostdlib', '-Wl,-T,' + str(linker), '-I', str(ROOT / 'patches/common'), '-I', str(output)]
        command += ['-Wl,-u,' + name for name in HOOK_SYMBOLS.values()]
        command += [str(ROOT / 'patches/common/cartridge.c'), str(adapter), '-o', str(elf)]
        subprocess.run(command, check=True, capture_output=True,
                       env=dict(os.environ, ZIG_GLOBAL_CACHE_DIR=str(output / 'global'),
                                ZIG_LOCAL_CACHE_DIR=str(output / 'local')))
        raw = elf.read_bytes()
        phoff = struct.unpack_from('<I', raw, 28)[0]
        _, offset, address, _, size, *_ = struct.unpack_from('<8I', raw, phoff)
        if address != PAYLOAD:
            raise AssertionError('Wrong synthetic payload address')
        payload = raw[offset:offset + size]
        shoff = struct.unpack_from('<I', raw, 32)[0]
        shsize, count = struct.unpack_from('<HH', raw, 46)
        sections = [struct.unpack_from('<10I', raw, shoff + i * shsize) for i in range(count)]
        symbols = {}
        for section in sections:
            if section[1] != 2:
                continue
            strings = sections[section[6]]
            names = raw[strings[4]:strings[4] + strings[5]]
            for pos in range(section[4], section[4] + section[5], 16):
                name, value, _, info, _, target_index = struct.unpack_from('<IIIBBH', raw, pos)
                if info & 15 == 2 and target_index:
                    symbols[names[name:].split(b'\0', 1)[0].decode()] = value
        cls.profile.verify_replays(payload, PAYLOAD, symbols.__getitem__)
        cls.application = bytearray(original)
        entries = {name: symbols[symbol] for name, symbol in HOOK_SYMBOLS.items()}
        for address, before, after in cls.profile.patches(original, entries, PAYLOAD, PAYLOAD + len(payload)):
            cls.application[address - BASE:address - BASE + len(before)] = after
        cls.application.extend(bytes(PAYLOAD - BASE - len(cls.application)))
        cls.application.extend(payload)

    def machine(self, enabled=4, absent=0):
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
        from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_LR, UC_ARM_REG_PC
        u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        u.mem_map(BASE, 0x10000)
        u.mem_map(RAM, 0x10000)
        u.mem_map(STOP, 0x20000)
        u.mem_write(BASE, bytes(self.application))
        u.mem_write(RAM, struct.pack('<I', enabled))
        u.mem_write(RAM + 8, bytes([absent]))
        self.writes = []

        def native(uc, address, size, context):
            if address == BASE + 0x800:
                self.assertEqual(uc.reg_read(UC_ARM_REG_R1), 1)
                self.assertEqual(uc.reg_read(UC_ARM_REG_R0), 34)
                uc.mem_write(uc.reg_read(UC_ARM_REG_R2), b'\1')
            elif address == BASE + 0x900:
                self.writes.append((uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1)))
            else:
                return
            uc.reg_write(UC_ARM_REG_R0, 0)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        u.hook_add(UC_HOOK_CODE, native)
        return u

    def call(self, u, name, *args):
        from unicorn.arm_const import UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC
        from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2
        u.reg_write(UC_ARM_REG_SP, STACK)
        u.reg_write(UC_ARM_REG_LR, STOP | 1)
        for register, value in zip((UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2), args):
            u.reg_write(register, value)
        u.emu_start(self.data['hooks'][name]['address'] | 1, STOP, count=20000)
        self.assertEqual(u.reg_read(UC_ARM_REG_PC), STOP)
        self.assertEqual(u.reg_read(UC_ARM_REG_SP), STACK)

    def test_response_fallback_and_count_layout_follow_only_the_new_profile(self):
        u = self.machine()
        raw = bytearray(184)
        raw[:4] = bytes([255, 255, 33, 255])
        u.mem_write(RESPONSE, bytes(raw))
        self.call(u, 'response', 9, RESPONSE)
        expected = bytearray(raw)
        expected[2] = 70
        self.assertEqual(bytes(u.mem_read(RESPONSE, 184)), expected)
        self.assertEqual(struct.unpack('<I', u.mem_read(RAM + 0x48, 4))[0], 0x10921)
        raw[2] = 0
        u.mem_write(RESPONSE, bytes(raw))
        self.call(u, 'response', 7, RESPONSE)
        expected = bytearray(raw)
        expected[32 + 12 * 2] = 6
        self.assertEqual(bytes(u.mem_read(RESPONSE, 184)), expected)

    def test_fault_storage_and_presence_use_the_new_profile_without_calibration(self):
        for enabled, absent in ((4, 0), (0, 0), (4, 4)):
            u = self.machine(enabled, absent)
            raw = bytearray(64)
            raw[12:16] = bytes([255, 255, 70, 255])
            u.mem_write(RESPONSE, bytes(raw))
            u.mem_write(FLAGS, b'\0\0\xf0\0')
            self.call(u, 'count', RESPONSE, FLAGS)
            self.assertEqual(self.writes, [(7, 0)] if enabled and not absent else [])
            self.assertEqual(bytes(u.mem_read(FLAGS, 4)), b'\0\0' + bytes([0xb0 if enabled else 0xf0]) + b'\0')
            u.mem_write(EMPTY, b'\x0f')
            self.call(u, 'faults', RESPONSE, EMPTY, FLAGS)
            self.assertEqual(u.mem_read(EMPTY, 1)[0], 11 if enabled else 15)


class NoFallbackPatchTests(PortablePatchTests):
    fallback_statuses = []

    def test_response_fallback_and_count_layout_follow_only_the_new_profile(self):
        u = self.machine()
        raw = bytearray(184)
        raw[:4] = bytes([255, 255, 33, 255])
        u.mem_write(RESPONSE, bytes(raw))
        self.call(u, 'response', 7, RESPONSE)
        self.assertEqual(bytes(u.mem_read(RESPONSE, 184)), raw)
        raw[2] = 0
        u.mem_write(RESPONSE, bytes(raw))
        self.call(u, 'response', 7, RESPONSE)
        raw[32 + 12 * 2] = 6
        self.assertEqual(bytes(u.mem_read(RESPONSE, 184)), raw)
