#!/usr/bin/env python3
"""Execute the compiled ZA diagnostic fragment with an allowlist of mocked APIs."""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_PC, UC_ARM_REG_SP, UC_ARM_REG_LR,
)
from build_bh17_diagnostic import read_payload, PAYLOAD_BASE

STOP = 0x10000000
STACK = 0x10010000
CONTEXT = 0x12345678
PAGE = 0x409D2E9A
ORIGINAL = 0x40E5E3BC
OUTPUT = 0x409F266E
AUTH = 0x409D2CE4
ENV = 0x40E820BE
TOTAL = 0x40A025C8
SENSOR = 0x40A02620
LEVEL = 0x40A66140
CALLS = {PAGE, ORIGINAL, OUTPUT, AUTH, ENV, TOTAL, SENSOR, LEVEL}
COLORS = (0, 0x11, 0x12, 0x13)
TOTALS = (0, 0x123456789A, 1481993160, 0xFFFFFFFFFF)
SENSORS = (0, 17, 0x12345678, 0xFFFFFFFF)
LEVELS = (100, 78, 1, 0)
REGISTERS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)


class Diagnostic:
    def __init__(self, elf, **options):
        self.payload, self.entry = read_payload(elf)
        self.options = options
        self.calls = []
        self.output = []
        self.read_colors = []
        self.emits = 0
        self.u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        start = PAYLOAD_BASE & ~4095
        self.u.mem_map(start, ((PAYLOAD_BASE - start + len(self.payload) + 4095) // 4096) * 4096)
        self.u.mem_write(PAYLOAD_BASE, self.payload)
        self.u.mem_map(STOP, 0x20000)
        for page in {address & ~4095 for address in CALLS}:
            self.u.mem_map(page, 4096)
        self.u.hook_add(UC_HOOK_CODE, self.code)
        self.u.hook_add(UC_HOOK_MEM_WRITE, self.write)

    def text(self, address, limit=2048):
        text = bytearray()
        for offset in range(limit):
            value = self.u.mem_read(address + offset, 1)[0]
            if not value:
                return text.decode('ascii')
            text.append(value)
        raise AssertionError('Unterminated string')

    def write(self, machine, access, address, size, value, data):
        if not STACK - 0x8000 <= address < address + size <= STACK + 8:
            raise AssertionError(f'Payload write outside stack: {address:#x}')

    def code(self, machine, address, size, data):
        if PAYLOAD_BASE <= address < PAYLOAD_BASE + len(self.payload):
            return
        if address == STOP:
            machine.emu_stop()
            return
        if address not in CALLS:
            raise AssertionError(f'Native call outside read-only allowlist: {address:#x}')
        self.calls.append(address)
        r0, r1, r2, r3 = (machine.reg_read(register) for register in REGISTERS)
        result = 0
        if address == PAGE:
            assert r0 == CONTEXT and r2 == 0x419E8874 and self.text(r3) == ''
            assert machine.mem_read(machine.reg_read(UC_ARM_REG_SP), 4) == struct.pack('<I', 1)
            assert PAYLOAD_BASE <= (r1 & ~1) < PAYLOAD_BASE + len(self.payload) and r1 & 1
            callback = r1
            self.callback = callback
            machine.reg_write(UC_ARM_REG_SP, STACK)
            machine.mem_write(STACK, struct.pack('<II', 1, 0))
            for register, value in zip(REGISTERS, (CONTEXT, 0x2222, 0x3333, 0x4444)):
                machine.reg_write(register, value)
            machine.reg_write(UC_ARM_REG_LR, STOP | 1)
            machine.reg_write(UC_ARM_REG_PC, callback)
            return
        if address == ORIGINAL:
            assert (r0, r1, r2, r3) == (CONTEXT, 0x2222, 0x3333, 0x4444)
            assert machine.mem_read(machine.reg_read(UC_ARM_REG_SP), 8) == struct.pack('<II', 1, 0)
            result = self.options.get('render_error', 0)
        elif address == OUTPUT:
            assert r0 == CONTEXT
            self.emits += 1
            if self.emits == self.options.get('output_failure'):
                result = -1
            else:
                self.output.append(self.text(r1))
        elif address == AUTH:
            assert r0 == CONTEXT
            result = self.options.get('auth_error', 0)
            if not result:
                machine.mem_write(r1, struct.pack('<I', self.options.get('logged', 1)))
        elif address == ENV:
            assert r0 == CONTEXT and self.text(r1) == 'REQUEST_METHOD' and r3 == 16
            result = self.options.get('env_error', 0)
            if not result:
                value = self.options.get('method', 'GET').encode() + b'\0'
                machine.mem_write(r2, value[:r3])
        else:
            assert r0 in COLORS
            color = COLORS.index(r0)
            if address == TOTAL:
                assert r2 == 5
                self.read_colors.append(color)
                result = -1 if self.options.get('total_failure') == color else 5
                if result == 5:
                    machine.mem_write(r1, TOTALS[color].to_bytes(5, 'big'))
            elif address == SENSOR:
                result = SENSORS[color]
            else:
                result = 101 if self.options.get('bad_level') == color else LEVELS[color]
        machine.reg_write(UC_ARM_REG_R0, result & 0xFFFFFFFF)
        machine.reg_write(UC_ARM_REG_PC, machine.reg_read(UC_ARM_REG_LR))

    def run(self, original_calls=1):
        self.u.reg_write(UC_ARM_REG_SP, STACK)
        self.u.reg_write(UC_ARM_REG_R0, CONTEXT)
        self.u.reg_write(UC_ARM_REG_LR, STOP | 1)
        self.u.emu_start(self.entry, STOP, timeout=5000000, count=1000000)
        assert self.u.reg_read(UC_ARM_REG_PC) == STOP, 'Did not return within execution bound'
        assert self.calls.count(PAGE) == 1 and self.calls.count(ORIGINAL) == original_calls
        return ''.join(self.output)


def verify(elf):
    cases = []
    good = Diagnostic(elf)
    html = good.run()
    assert good.read_colors == [0, 1, 2, 3]
    assert good.calls.count(SENSOR) == 4 and good.calls.count(LEVEL) == 4
    for color, total, sensor, level in zip(('Black', 'Yellow', 'Cyan', 'Magenta'), TOTALS, SENSORS, LEVELS):
        assert f'<tr><td>{color}</td><td>{total}</td><td>{sensor}</td><td>{level}</td></tr>' in html
    cases.append({'case': 'authenticated_get_all_colors', 'passed': True})
    rejected = [('signed_out', {'logged': 0}), ('noncanonical_login', {'logged': 2}),
                ('auth_error', {'auth_error': -1}), ('environment_error', {'env_error': -1})]
    rejected += [('method_' + str(index), {'method': method}) for index, method in
                 enumerate(('POST', 'HEAD', 'get', 'GETx', '', 'GET' + 'x' * 32))]
    for name, options in rejected:
        run = Diagnostic(elf, **options)
        output = run.run()
        assert not run.read_colors and SENSOR not in run.calls and LEVEL not in run.calls
        assert '<table>' not in output
        cases.append({'case': name, 'passed': True})
    for color in range(4):
        for option, message in (('total_failure', 'Native counter read failed'), ('bad_level', 'Native level is invalid')):
            run = Diagnostic(elf, **{option: color})
            output = run.run()
            assert run.read_colors == list(range(color + 1)) and message in output
            expected_reads = color if option == 'total_failure' else color + 1
            assert run.calls.count(SENSOR) == expected_reads and run.calls.count(LEVEL) == expected_reads
            cases.append({'case': f'{option}_{color}', 'passed': True})
    for emit in (1, 2, 8, 20, good.emits):
        run = Diagnostic(elf, output_failure=emit)
        run.run()
        assert run.emits == emit and run.u.reg_read(UC_ARM_REG_R0) == 0xFFFFFFFF
        cases.append({'case': f'output_failure_{emit}', 'passed': True})
    failed = Diagnostic(elf, render_error=-1)
    assert failed.run() == '' and not failed.read_colors and AUTH not in failed.calls
    assert failed.u.reg_read(UC_ARM_REG_R0) == 0xFFFFFFFF
    cases.append({'case': 'original_renderer_failure', 'passed': True})
    return {
        'passed': len(cases), 'cases': cases,
        'elf_sha256': hashlib.sha256(elf).hexdigest(),
        'scope': 'Compiled Thumb diagnostic fragment with mocked native APIs and stack-only writes',
        'limitations': ['Native page wrapper, renderer, login, environment and counter functions are mocked',
                        'No original firmware boot, storage-driver behavior, package loader or live printer test',
                        'No POST calibration implementation or persistence claim'],
    }, html


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('elf', type=Path)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--html', type=Path)
    args = parser.parse_args()
    if args.report.exists() or (args.html and args.html.exists()):
        raise FileExistsError('Outputs must be new')
    report, html = verify(args.elf.read_bytes())
    args.report.write_text(json.dumps(report, indent=2) + '\n')
    if args.html:
        args.html.write_text(html + '\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
