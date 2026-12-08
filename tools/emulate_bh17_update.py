#!/usr/bin/env python3
"""Exercise the exact ZA receiver and CRC/model gate, stopping before flash."""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn.arm_const import (
    UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1,
    UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP,
)

from extract_bh17 import inspect
from inspect_legacy_update import crc16
from repack_bh17 import PREFIX, verify_candidate

BUFFER = 0x10000000
INPUT = 0x12000000
STOP = 0x20000000
STACK = STOP + 0x10000
FLASH = 0x4044003E
REGISTERS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
STUBS = {
    0x4060A3FC: 'Supply a 32 MiB receive buffer instead of native allocation',
    0x40AB3A48: 'Copy bytes inside emulated memory',
    0x40A6F434: 'Skip receiver notification',
    0x40AAAE58: 'Skip device-state publication',
    0x40569854: 'Skip close-time device preparation',
    0x40A5DCC2: 'Return 1 to skip backup preparation',
    0x4046F234: 'Skip pre-flash device preparation',
    0x40A8A230: 'Skip pre-flash device preparation',
    0x4060A49A: 'Skip freeing the supplied receive buffer',
    0x40570068: 'Skip close-time device cleanup',
    0x40AB2D5E: 'Suppress native logging',
}


class NativeReceiver:
    def __init__(self, sections, table):
        self.u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        self.u.mem_map(0x40000000, 0x03000000)
        self.u.mem_map(BUFFER, 0x02100000)
        self.u.mem_map(STOP, 0x20000)
        for name in ('ZlibRo', 'ZlibRw', 'Zlib2Rw'):
            self.u.mem_write(table[name + 'DstAdr'], sections[name])
        self.context = self.word(0x4060A708)
        self.state = self.word(0x405715C0) - 0x98
        self.calls = set()
        self.flash_arguments = None
        for address in (*STUBS, FLASH, 0x40748E74):
            self.u.hook_add(UC_HOOK_CODE, self.intercept, begin=address, end=address)

    def word(self, address):
        return struct.unpack('<I', self.u.mem_read(address, 4))[0]

    def intercept(self, machine, address, size, data):
        args = [machine.reg_read(register) for register in REGISTERS]
        if address == FLASH:
            self.flash_arguments = args[:2]
            machine.emu_stop()
            return
        if address == 0x40748E74:
            raise AssertionError('Unexpected execution of the observed RSA verifier')
        self.calls.add(address)
        result = 0
        if address == 0x4060A3FC:
            if args[0] != self.context:
                raise AssertionError('Unexpected receive allocation context')
            machine.mem_write(self.context, struct.pack('<5I', 1, 1, BUFFER, 0x2000000, BUFFER) + b'\0')
        elif address == 0x40AB3A48:
            if args[2] > 65536:
                raise AssertionError('Unexpected copy size')
            machine.mem_write(args[0], bytes(machine.mem_read(args[1], args[2])))
            result = args[0]
        elif address == 0x40A5DCC2:
            result = 1
        machine.reg_write(UC_ARM_REG_R0, result)
        machine.reg_write(UC_ARM_REG_PC, machine.reg_read(UC_ARM_REG_LR))

    def invoke(self, address, args=(), *, closing=False):
        self.u.reg_write(UC_ARM_REG_SP, STACK)
        self.u.reg_write(UC_ARM_REG_LR, STOP | 1)
        for register, value in zip(REGISTERS, args):
            self.u.reg_write(register, value)
        self.u.emu_start(address | 1, STOP, count=1000000000 if closing else 1000000)
        pc = self.u.reg_read(UC_ARM_REG_PC)
        if pc != STOP and not (closing and pc == FLASH and self.flash_arguments is not None):
            raise AssertionError(f'Unexpected native execution stop at {pc:#x}')
        return self.u.reg_read(UC_ARM_REG_R0)

    def receive(self, package, initial_chunks):
        self.invoke(0x40571200, [0])
        position = 0
        count = 0
        while position < len(package):
            size = initial_chunks[count] if count < len(initial_chunks) else 65536
            if not 1 <= size <= 65536:
                raise ValueError('Invalid input chunk size')
            chunk = package[position:position + size]
            self.u.mem_write(INPUT, chunk)
            result = self.invoke(0x40571476, [0, INPUT, len(chunk)])
            if result != 1:
                raise AssertionError(f'Receiver rejected data at offset {position:#x}')
            position += len(chunk)
            count += 1
        received = self.word(self.context + 16) - BUFFER
        if received != len(package) - len(PREFIX):
            raise AssertionError('Receiver body length mismatch')
        if bytes(self.u.mem_read(BUFFER, received)) != package[len(PREFIX):]:
            raise AssertionError('Receiver changed body bytes')
        if self.word(self.state) != 4 or self.u.mem_read(self.context + 20, 1) != b'\0':
            raise AssertionError('Receiver did not reach legacy receive state 4')
        self.invoke(0x4057154A, [0], closing=True)
        return count


def verify_update(source, candidate, application):
    container = verify_candidate(source, candidate, application)
    sections, original = inspect(source)
    damaged = bytearray(candidate)
    damaged[-4096] ^= 1
    foreign = bytearray(candidate)
    foreign[len(PREFIX):len(PREFIX) + 11] = b'8CH-213-001'
    foreign[len(PREFIX) + 0x20:len(PREFIX) + 0x22] = crc16(
        memoryview(foreign)[len(PREFIX) + 0x22:]).to_bytes(2, 'big')
    cases = (
        ('fragmented_prefix_and_body', candidate, [1, 35, 11, 3], True),
        ('last_prefix_byte_separate', candidate, [46, 1], True),
        ('corrupt_body_crc', bytes(damaged), [47], False),
        ('foreign_model_repaired_crc', bytes(foreign), [47], False),
        ('truncated_body', candidate[:-1], [47], False),
    )
    results = []
    for name, package, chunks, expected_flash in cases:
        receiver = NativeReceiver(sections, original['section_table'])
        calls = receiver.receive(package, chunks)
        expected = [BUFFER + 0x44, len(package) - len(PREFIX) - 0x44] if expected_flash else None
        if receiver.flash_arguments != expected:
            raise AssertionError(f'{name}: unexpected flash-entry arguments {receiver.flash_arguments}')
        results.append({'case': name, 'passed': True, 'receive_calls': calls,
                        'reached_flash_entry': receiver.flash_arguments is not None,
                        'flash_arguments': receiver.flash_arguments,
                        'stub_calls': [hex(address) for address in sorted(receiver.calls)]})
    return {
        'result': 'pass', 'passed': len(results), 'cases': results,
        'source_sha256': original['source_sha256'],
        'candidate_sha256': container['candidate_sha256'],
        'application_sha256': hashlib.sha256(application).hexdigest(),
        'executed_firmware': original['source_firmware'],
        'scope': 'Native receiver initialization, fragmented stream parsing, close, CRC and model gate',
        'stubs': {hex(address): description for address, description in STUBS.items()},
        'limitations': [
            'No printer access; flash entry is stopped before any instruction executes',
            'Executes original ZA receiver code, not the installed Y revision',
            'Transport dispatch, allocation, backup and device preparation remain untested',
            'Checks inside stubbed functions and the skipped backup branch are not covered',
            'Does not execute boot decompression, counter calibration or hardware recovery',
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('application', type=Path)
    parser.add_argument('--report', required=True, type=Path)
    args = parser.parse_args()
    if args.report.exists():
        parser.error('Report must be new')
    report = verify_update(args.source.read_bytes(), args.candidate.read_bytes(), args.application.read_bytes())
    with args.report.open('x') as output:
        json.dump(report, output, indent=2)
        output.write('\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
