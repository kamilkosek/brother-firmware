"""Compiled ZA web adapter with the original parser and mocked backend."""
import importlib.util
from html.parser import HTMLParser
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
DEPENDENCIES = all(importlib.util.find_spec(name) for name in ('ziglang', 'unicorn'))


@unittest.skipUnless(DEPENDENCIES, 'Requires ziglang and unicorn')
class ControlTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import ziglang
        from build_bh17_diagnostic import PAYLOAD_BASE
        cls.directory = tempfile.TemporaryDirectory(prefix='bh17-control-')
        cls.addClassCleanup(cls.directory.cleanup)
        directory = Path(cls.directory.name)
        from bh17_patches import CARTRIDGE_PROFILE
        CARTRIDGE_PROFILE.write_header(directory / 'cartridge_target.h')
        linker = directory / 'control.ld'
        linker.write_text(f'''ENTRY(bh17_control_page)
PHDRS {{ payload PT_LOAD FLAGS(5); }}
SECTIONS {{ . = {PAYLOAD_BASE:#x};
.text : {{ *(.text*) *(.rodata*) }} :payload
.data : {{ *(.data*) *(.bss*) *(COMMON) }} :payload
ASSERT(SIZEOF(.data) == 0, "Writable state")
/DISCARD/ : {{ *(.ARM.exidx*) *(.ARM.extab*) *(.comment*) *(.note*) }} }}
''')
        backend = directory / 'backend.c'
        backend.write_text('''#include "native_backend.h"
#include "policies.h"
struct bh17_rules bh17_rules_get(void) { struct bh17_rules r = {255, 0}; return r; }
unsigned bh17_rules_status(void) { return BH17_RULES_OK; }
int bh17_rules_blocked(void) { return 0; }
enum bh17_rules_result bh17_rules_save(const struct bh17_rule_request *r)
{ return ((enum bh17_rules_result (*)(const struct bh17_rule_request *))(uintptr_t)0x10032001)(r); }
int cfw_read_state(unsigned color, struct cfw_native_level *state)
{ return ((int (*)(unsigned, struct cfw_native_level *))(uintptr_t)0x10030001)(color, state); }
enum cfw_save_result cfw_save_level(const struct cfw_level_request *request)
{ return ((enum cfw_save_result (*)(const struct cfw_level_request *))(uintptr_t)0x10031001)(request); }
''')
        elf = directory / 'control.elf'
        subprocess.run([str(Path(ziglang.__file__).parent / 'zig'), 'cc', '-target', 'thumb-freestanding-eabi',
                        '-mcpu=generic+v7a-neon-vfp2-vfp3-vfp4', '-mthumb', '-mfloat-abi=soft',
                        '-ffreestanding', '-fno-builtin', '-fno-stack-protector', '-Oz', '-g',
                        '-Wall', '-Wextra', '-Werror', '-nostdlib', '-Wl,-T,' + str(linker),
                        '-Wl,--entry=bh17_control_page', '-I', str(ROOT / 'patches/common'), '-I', str(ROOT / 'patches/mfc-j5730dw-za'),
                        '-I', str(directory), str(ROOT / 'patches/common/cartridge.c'),
                        str(ROOT / 'patches/common/web_request.c'), str(ROOT / 'patches/mfc-j5730dw-za/control.c'),
                        str(ROOT / 'patches/mfc-j5730dw-za/policy_request.c'),
                        str(ROOT / 'patches/mfc-j5730dw-za/maintenance.c'),
                        str(ROOT / 'patches/mfc-j5730dw-za/chip.c'),
                        str(backend), '-o', str(elf)], check=True,
                       env=dict(os.environ, ZIG_GLOBAL_CACHE_DIR=str(directory / 'global'),
                                ZIG_LOCAL_CACHE_DIR=str(directory / 'local')))
        cls.elf = elf.read_bytes()
        from build_bh17_diagnostic import function_symbol
        cls.maintenance_entry = function_symbol(cls.elf, 'bh17_maintenance_run') & ~1
        if os.environ.get('BROTHER_BH17_TEST_ARTIFACTS'):
            output = Path(os.environ['BROTHER_BH17_TEST_ARTIFACTS'])
            output.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(elf, output / 'control-web-only.elf')

    def machine(self, **options):
        from emulate_bh17_diagnostic import Diagnostic, CONTEXT, STOP, ORIGINAL, TOTALS, SENSORS, REGISTERS
        from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_PC, UC_ARM_REG_LR
        from unicorn import UC_HOOK_MEM_READ
        maintenance_entry = self.maintenance_entry
        class Control(Diagnostic):
            def __init__(self, elf, **options):
                super().__init__(elf, **options)
                self.saved = []
                self.saved_rules = []
                self.maintenance = []
                self.read = []
                self.render_saw_save = False
                self.u.mem_map(CONTEXT & ~4095, 4096)
                for address in (0x40DAE000, 0x10030000, 0x10031000, 0x10032000, 0x40F8A000, 0x4283B000, 0x42161000, 0x41C00000):
                    self.u.mem_map(address, 4096)
                self.u.mem_write(0x41c00da0, struct.pack('<4I', *options.get('chip_replies', [0] * 4)))
                self.unit, self.http, self.buffer = STOP + 0x3000, STOP + 0x4000, STOP + 0x6000
                self.u.mem_write(CONTEXT, struct.pack('<I', options.get('magic', 0x013106c1)))
                self.u.mem_write(CONTEXT + 32, struct.pack('<I', self.unit))
                self.u.mem_write(self.unit + 44, struct.pack('<I', self.http))
                body = options.get('body', b'cfw_action=set_levels&cfw_confirm=1&cfw_bk=100&cfw_y=50&cfw_c=80&cfw_m=100&cfw_mask=8&cfw_expect_m=9000')
                self.body_size = len(body)
                self.u.mem_write(self.buffer, body)
                self.u.mem_write(self.http + 72, struct.pack('<I', STOP + 0x5000))
                self.u.mem_write(self.http + 80, struct.pack('<I', self.buffer))
                self.u.mem_write(self.http + 88, struct.pack('<I', self.buffer + options.get('available', len(body))))
                self.headers = {'Content-Length': str(len(body)), 'Origin': 'http://printer.local',
                                'Host': 'printer.local', 'Content-Type': 'application/x-www-form-urlencoded'}
                self.headers.update(options.get('headers', {}))
                self.header_values = {}
                for index, (key, value) in enumerate(self.headers.items()):
                    address = STOP + 0x7000 + index * 512
                    if value is not None:
                        self.u.mem_write(address, value.encode() + b'\0')
                    self.header_values[key] = address if value is not None else 0
                self.u.hook_add(UC_HOOK_MEM_READ, self.check_read)

            def check_read(self, uc, access, address, size, value, data):
                if self.buffer <= address < self.buffer + 4096:
                    assert address + size <= self.buffer + self.body_size
                    assert self.options.get('logged', 1) == 1

            def code(self, uc, address, size, data):
                a = [uc.reg_read(r) for r in REGISTERS]
                result = 0
                if address == maintenance_entry:
                    self.maintenance.append(struct.unpack('<II', uc.mem_read(a[0], 8)))
                    result = self.options.get('maintenance_result', 0)
                elif address == 0x40F8AB94:
                    result = 7
                elif address == 0x10032000:
                    self.saved_rules.append(bytes(uc.mem_read(a[0], 20)))
                    result = self.options.get("rules_result", 0)
                elif address == 0x40DAE9B2:
                    assert a[0] == STOP + 0x5000
                    result = self.header_values[self.text(a[1])]
                elif address == 0x10030000:
                    self.read.append(a[0])
                    assert a[0] < 4
                    uc.mem_write(a[1], struct.pack('<QIIIIBB6x', TOTALS[a[0]], SENSORS[a[0]], 10000, 2000, 0, 0, 0))
                    result = int(self.options.get('read_failure') != a[0])
                elif address == 0x10031000:
                    self.saved.append(bytes(uc.mem_read(a[0], 48)))
                    result = self.options.get('save_result', 0)
                else:
                    if address == ORIGINAL:
                        self.render_saw_save = bool(self.saved)
                    return super().code(uc, address, size, data)
                uc.reg_write(UC_ARM_REG_R0, result & 0xFFFFFFFF)
                uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))
        return Control(self.elf, **options)

    def test_get_small_english_native_form(self):
        m = self.machine()
        html = m.run()
        self.assertEqual(m.saved, [])
        self.assertEqual(m.read, [0, 1, 2, 3])
        self.assertLess(len(html), 16384)
        self.assertNotIn('<script', html)
        self.assertNotIn('style=', html)
        for name in ('Black', 'Yellow', 'Cyan', 'Magenta', 'cfw_expect_m', 'cfw_confirm'):
            self.assertIn(name, html)
        for strength in ('Normal', 'Strong', 'Strongest'):
            for colors in ('Black', 'Colors', 'All'):
                self.assertIn(f'>{strength} / {colors}</option>', html)

    def test_native_chip_reply_diagnostics_preserve_original_status(self):
        m = self.machine(chip_replies=[0x10500, 0x1014b, 0x10502, 0])
        html = m.run()
        self.assertIn('Native chip replies (before policy): Black 0 (reply 5); '
                      'Yellow 75 (reply 1); Cyan 2 (reply 5); Magenta pending', html)
        self.assertEqual(m.saved, [])
        self.assertEqual(m.saved_rules, [])

    def test_maintenance_requires_auth_confirmation_and_strict_fields(self):
        form = dict(cfw_action='run_maintenance', cfw_job='2', cfw_token='0', cfw_confirm='1')
        for job in range(1, 10):
            m = self.machine(method='POST', body=urlencode(dict(form, cfw_job=str(job))).encode())
            self.assertIn('Cleaning requested.', m.run())
            self.assertEqual(m.maintenance, [(job, 0)])
            self.assertEqual(m.saved, [])
            self.assertEqual(m.saved_rules, [])
        body = urlencode(form).encode()
        cases = [dict(method='GET'), dict(logged=0), dict(logged=2),
                 dict(headers={'Origin': 'http://other.local'}), dict(headers={'Origin': None}),
                 dict(headers={'Content-Type': 'application/json'}), dict(available=len(body)-1)]
        cases += [dict(body=value) for value in (
            body.replace(b'cfw_confirm=1', b'cfw_confirm=0'), body.replace(b'&cfw_confirm=1', b''),
            body + b'&cfw_job=2', body + b'&extra=1', body + b'&',
            body.replace(b'cfw_job=2', b'cfw_job=0'), body.replace(b'cfw_job=2', b'cfw_job=10'),
            body.replace(b'cfw_token=0', b'cfw_token=4294967296'),
            body.replace(b'cfw_job=2', b'cfw_job=%32'))]
        for case in cases:
            with self.subTest(case=case):
                m = self.machine(**(dict(method='POST', body=body) | case))
                m.run()
                self.assertEqual(m.maintenance, [])
                self.assertEqual(m.saved, [])
                self.assertEqual(m.saved_rules, [])

    def test_each_rendered_form_saves_only_its_color_after_confirmation(self):
        class Forms(HTMLParser):
            def __init__(self, html):
                super().__init__()
                self.forms, self.current = [], None
                self.feed(html)

            def handle_starttag(self, tag, attrs):
                attrs = dict(attrs)
                if tag == 'form':
                    self.current = {}
                    self.forms.append(self.current)
                elif tag == 'input' and self.current is not None and attrs.get('type') != 'checkbox':
                    self.current[attrs['name']] = attrs['value']

            def handle_endtag(self, tag):
                if tag == 'form':
                    self.current = None

        forms = [f for f in Forms(self.machine().run()).forms if f["cfw_action"] == "set_levels"]
        self.assertEqual(len(forms), 4)
        for color, (field, form) in enumerate(zip(('bk', 'y', 'c', 'm'), forms)):
            with self.subTest(color=color):
                form['cfw_' + field] = '50'
                unconfirmed = self.machine(method='POST', body=urlencode(form).encode())
                unconfirmed.run()
                self.assertEqual(unconfirmed.saved, [])
                form['cfw_confirm'] = '1'
                confirmed = self.machine(method='POST', body=urlencode(form).encode())
                self.assertIn('Saved and read back.', confirmed.run())
                self.assertEqual(len(confirmed.saved), 1)
                self.assertEqual(confirmed.saved[0][color], 50)
                self.assertEqual(confirmed.saved[0][4:6], bytes([1 << color, 1]))

    def test_post_uses_original_parser_before_native_rendering(self):
        m = self.machine(method='POST')
        self.assertIn('Saved and read back', m.run())
        self.assertEqual(len(m.saved), 1)
        self.assertTrue(m.render_saw_save)
        self.assertEqual(m.saved[0][:6], bytes([100, 50, 80, 100, 8, 1]))
        self.assertEqual(struct.unpack_from('<Q', m.saved[0], 32)[0], 9000)

    def test_bad_method_auth_origin_headers_and_body_never_save(self):
        cases = [dict(method=method) for method in ('GET', 'POSTx', 'post', 'HEAD', '', 'P' * 40)]
        cases += [dict(logged=0), dict(logged=2), dict(auth_error=-1), dict(env_error=-1),
                  dict(magic=0), dict(available=0), dict(available=-1),
                  dict(headers={'Origin': 'http://other.local'}), dict(headers={'Origin': None}),
                  dict(headers={'Content-Type': 'application/json'}),
                  dict(headers={'Content-Length': '1025'}), dict(headers={'Content-Length': '0'}),
                  dict(headers={'Content-Length': '-1'}), dict(headers={'Content-Length': '999'}),
                  dict(body=b'cfw_action=set_levels'), dict(body=b'cfw_action=set_levels&cfw_action=set_levels')]
        for case in cases:
            with self.subTest(case=case):
                m = self.machine(**(dict(method='POST') | case))
                m.run()
                self.assertEqual(m.saved, [])

    def test_backend_outcomes_and_read_errors(self):
        for result in range(1, 7):
            m = self.machine(method='POST', save_result=result)
            html = m.run(original_calls=0 if result == 6 else 1)
            self.assertNotIn('Saved and read back', html)
            self.assertEqual(len(m.saved), 1)
        for color in range(4):
            m = self.machine(read_failure=color)
            html = m.run()
            self.assertIn('Cannot read counters', html)
            self.assertNotIn('<form', html)


if __name__ == '__main__':
    unittest.main()
