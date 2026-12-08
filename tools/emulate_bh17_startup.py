#!/usr/bin/env python3
"""Execute the ZA application's startup memory operations on an expanded image."""
import argparse
import hashlib
import json
from pathlib import Path
import struct

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_SP

from bh17_layout import APPLICATION_LIMIT
from extract_bh17 import inspect
from bh17_patches import POLICY_ZERO_PATCH, POLICY_STATE, CUSTOM_STATE_SIZE

START = 0x40433E4C
STOP = 0x40434008
PLATFORM_HELPER = 0x40F8BD30


def verify_startup(source, application):
    sections, manifest = inspect(source)
    table = manifest['section_table']
    base = table['ZlibRoDstAdr']
    original = sections['ZlibRo']
    zero_address, zero_before, zero_after = POLICY_ZERO_PATCH
    policy_cache = application[zero_address - base:zero_address - base + 4] == zero_after
    checked = bytearray(application)
    if policy_cache:
        checked[zero_address - base:zero_address - base + 4] = zero_before
    if not len(original) <= len(application) <= APPLICATION_LIMIT - base:
        raise ValueError('Application crosses original RO / startup bounds')
    for start, end in ((START, 0x40434168), (0x40F8BAC0, 0x40F8BB00),
                       (0x40F8BC24, 0x40F8BCC0)):
        if checked[start - base:end - base] != original[start - base:end - base]:
            raise ValueError('Startup instructions, literals or helpers were modified')

    machine = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    machine.mem_map(0x40000000, 0x03000000)
    machine.mem_map(0xE0000000, 0x02000000)
    machine.mem_map(0x100000, 0x10000)
    machine.reg_write(UC_ARM_REG_SP, 0x108000)
    machine.mem_write(table['PageTableSrcAdr'], sections['rom0-main'])
    for name in ('KernelRo', 'ZlibRw', 'Zlib2Rw'):
        machine.mem_write(table[name + 'DstAdr'], sections[name])
    end = base + len(original)
    padding = b'\xa5' * (APPLICATION_LIMIT - end)
    machine.mem_write(end, padding)
    machine.mem_write(base, application)
    expected_ro = bytes(machine.mem_read(base, APPLICATION_LIMIT - base))
    zero_ranges = ((0x41C00004, 0xD84 + (CUSTOM_STATE_SIZE if policy_cache else 0)),
                   (0x41C01120, 0xC2B224))
    gap_start = POLICY_STATE + (CUSTOM_STATE_SIZE if policy_cache else 0)
    machine.mem_write(gap_start, b'\x5a' * (table['ZlibRwDstAdr'] - gap_start))
    expected_rw = bytes(machine.mem_read(table['ZlibRwDstAdr'], len(sections['ZlibRw'])))
    for address, size in zero_ranges:
        machine.mem_write(address, b'\xa5' * size)
    copies = ((0xE1800000, 0x41C00000, b'COPY'),
              (0xE180041C, 0x41C0111C, b'DATA'))
    for address, _, value in copies:
        machine.mem_write(address, value)
    calls = []

    def platform_stub(uc, address, size, data):
        calls.append([uc.reg_read(r) for r in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2)])
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

    machine.hook_add(UC_HOOK_CODE, platform_stub, begin=PLATFORM_HELPER, end=PLATFORM_HELPER)
    machine.emu_start(START, STOP, count=25000000)
    if machine.reg_read(UC_ARM_REG_PC) != STOP:
        raise ValueError('Startup memory operations did not reach the expected stop')
    if calls != [[0xE0064000, 0xE0064000, 0xD7E00000]]:
        raise ValueError('Unexpected platform-helper invocation')
    if machine.mem_read(base, len(expected_ro)) != expected_ro:
        raise ValueError('Startup changed application or append memory')
    for address, size in zero_ranges:
        if machine.mem_read(address, size) != bytes(size):
            raise ValueError('Startup zero operation mismatch')
    for _, address, value in copies:
        if machine.mem_read(address, len(value)) != value:
            raise ValueError('Startup copy operation mismatch')
    if machine.mem_read(gap_start, table['ZlibRwDstAdr'] - gap_start) != b'\x5a' * (table['ZlibRwDstAdr'] - gap_start):
        raise ValueError('Startup changed the unused remainder of the alignment gap')
    if machine.mem_read(table['ZlibRwDstAdr'], len(expected_rw)) != expected_rw:
        raise ValueError('Startup changed initialized writable data')
    descriptor = struct.unpack('<I', machine.mem_read(0x40004000 + 0x41B * 4, 4))[0]
    if descriptor != 0x41B0942E:
        raise ValueError('Unexpected append-section descriptor')
    cache_descriptor = struct.unpack('<I', machine.mem_read(0x40004000 + 0x41C * 4, 4))[0]
    if cache_descriptor != 0x41C0142E:
        raise ValueError('Policy cache section must retain its native writable mapping')
    return {
        'result': 'pass', 'source_sha256': manifest['source_sha256'],
        'application_sha256': hashlib.sha256(application).hexdigest(),
        'executed_range': [START, STOP], 'native_copy_and_zero_executed': True,
        'preserved_application_and_append_range': [base, APPLICATION_LIMIT],
        'startup_writable_address': APPLICATION_LIMIT, 'section_descriptor': descriptor,
        'policy_cache_zeroed': policy_cache, 'policy_cache_address': POLICY_STATE if policy_cache else None,
        'policy_cache_section_descriptor': cache_descriptor,
        'platform_stub_calls': calls,
        'limitations': [
            'Expanded sections injected; boot decompressor is not executed',
            'Memory-controller helper is stubbed and an inherited stack is supplied',
            'Four-byte copy sources use test markers, not recovered flash content',
            'Stops before peripheral initialization and kernel handoff',
            'Does not establish runtime allocation, update acceptance or successful boot',
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('application', type=Path)
    parser.add_argument('--report', required=True, type=Path)
    args = parser.parse_args()
    if args.report.exists():
        parser.error('Report must be new')
    result = verify_startup(args.source.read_bytes(), args.application.read_bytes())
    with args.report.open('x') as output:
        json.dump(result, output, indent=2)
        output.write('\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
