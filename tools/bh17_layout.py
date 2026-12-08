#!/usr/bin/env python3
"""Measure and rebuild the exact ZA ROM0 layout offline, without an update wrapper."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import zlib

from extract_bh17 import (
    TABLE_NAMES, TABLE_OFFSET, encode_frames, extract_sections, inspect,
    read_frames, read_table, verify_rom0_checksum,
)

APPLICATION_LIMIT = 0x41C00000


def compress_fixed_span(application, size):
    for memory in (8, 7, 6, 5, 9):
        compressor = zlib.compressobj(9, zlib.DEFLATED, 15, memory)
        packed = compressor.compress(application) + compressor.flush()
        gap = size - len(packed)
        if gap == 0:
            return packed, {'memory_level': memory, 'empty_block_bytes': 0}
        sixes = gap % 5
        fives = (gap - 6 * sixes) // 5
        if gap > 0 and fives >= 0:
            # Nonfinal empty stored blocks, or an empty fixed block plus a stored block.
            padding = b'\x00\x00\x00\xff\xff' * fives + b'\x02\x00\x00\x00\xff\xff' * sixes
            result = packed[:2] + padding + packed[2:]
            if len(result) != size:
                raise ValueError('Compressed span padding mismatch')
            return result, {'memory_level': memory, 'empty_block_bytes': gap}
    raise ValueError('Application cannot fit the original compressed span; refusing to move RW streams')


def rebuild_main(main, application, *, preserve_stream_offsets=False):
    table = read_table(main)
    sections, records = extract_sections(main, table)
    original_ro = sections['ZlibRo']
    ram_limit = min(APPLICATION_LIMIT, table['ZlibRwDstAdr']) - table['ZlibRoDstAdr']
    if not len(original_ro) <= len(application) <= ram_limit:
        raise ValueError('Application size crosses original RO / startup or initialized RW bounds')
    start = records['ZlibRo']['rom0_offset'] - 4
    old_end = records['Zlib2Rw']['rom0_offset'] + records['Zlib2Rw']['compressed_size']
    boundary = table['SecondPrgAdr'] - table['PageTableSrcAdr']
    if not TABLE_OFFSET + len(TABLE_NAMES) * 24 <= start < old_end <= boundary < len(main):
        raise ValueError('Unexpected compressed-stream / second-program layout')
    if main[old_end:boundary] != b'\xff' * (boundary - old_end):
        raise ValueError('Non-erased bytes between compressed streams and second program')

    compression = None
    if application == original_ro:
        record = records['ZlibRo']
        packed = main[record['rom0_offset']:record['rom0_offset'] + record['compressed_size']]
    elif preserve_stream_offsets:
        packed, compression = compress_fixed_span(application, records['ZlibRo']['compressed_size'])
    else:
        packed = zlib.compress(application, 9)
    original_rw_start = records['ZlibRw']['rom0_offset'] - 4
    streams = struct.pack('<I', len(packed)) + packed + main[original_rw_start:old_end]
    new_end = start + len(streams)
    if new_end > boundary:
        raise ValueError('Compressed sections overlap the fixed second program')
    result = bytearray(main)
    result[start:boundary] = streams + b'\xff' * (boundary - new_end)
    size_offset = TABLE_OFFSET + TABLE_NAMES.index('ZlibRoDstSize') * 24 + 20
    struct.pack_into('<I', result, size_offset, len(application))

    new_table = read_table(result)
    expected_table = dict(table, ZlibRoDstSize=len(application))
    if new_table != expected_table:
        raise ValueError('Unintended section-table change')
    extracted, new_records = extract_sections(result, new_table)
    offsets_preserved = all(records[name]['rom0_offset'] == new_records[name]['rom0_offset']
                            for name in ('ZlibRo', 'ZlibRw', 'Zlib2Rw'))
    if preserve_stream_offsets and not offsets_preserved:
        raise ValueError('Compressed stream positions changed')
    for name, raw in sections.items():
        if extracted[name] != (application if name == 'ZlibRo' else raw):
            raise ValueError(f'Repacked {name} does not match expected bytes')
    prefix = bytearray(result[:start])
    prefix[size_offset:size_offset + 4] = main[size_offset:size_offset + 4]
    if prefix != main[:start] or result[boundary:] != main[boundary:] or len(result) != len(main):
        raise ValueError('Unintended change outside compressed sections and size field')

    report = {
        'original_application_bytes': len(original_ro),
        'application_bytes': len(application),
        'application_growth_bytes': len(application) - len(original_ro),
        'original_compressed_application_bytes': records['ZlibRo']['compressed_size'],
        'compressed_application_bytes': len(packed),
        'compressed_growth_bytes': len(packed) - records['ZlibRo']['compressed_size'],
        'original_erased_padding_bytes': boundary - old_end,
        'remaining_erased_padding_bytes': boundary - new_end,
        'initialized_rw_address': table['ZlibRwDstAdr'],
        'startup_writable_address': APPLICATION_LIMIT,
        'application_end_address': table['ZlibRoDstAdr'] + len(application),
        'address_gap_to_initialized_rw_bytes': table['ZlibRwDstAdr'] - table['ZlibRoDstAdr'] - len(application),
        'address_gap_to_application_limit_bytes': ram_limit - len(application),
        'second_program_address': table['SecondPrgAdr'],
        'second_program_preserved': True,
        'rw_streams_preserved': True,
        'compressed_stream_offsets_preserved': offsets_preserved,
        'fixed_span_compression': compression,
        'reextracted_sections_match': True,
        'loader_capacity_verified': False,
        'ram_allocation_verified': False,
    }
    return bytes(result), report


def rebuild_rom0(blob, application=None, *, append=b'', preserve_stream_offsets=False):
    sections, original = inspect(blob)
    if application is not None and append:
        raise ValueError('Choose either a replacement application or appended size probe')
    application = sections['ZlibRo'] + append if application is None else application
    main, layout = rebuild_main(sections['rom0-main'], application,
                                preserve_stream_offsets=preserve_stream_offsets)
    flash = original['flash_header']
    footer_address = original['frames']['footer_address']
    gap = footer_address - flash['UpdStartAddress'] - len(main)
    if gap < 0:
        raise ValueError('ROM0 main crosses footer')
    footer = bytearray(sections['rom0-footer'])
    checksum = (sum(main) + 255 * gap + sum(footer[:-2])) & 0xffff
    footer[-2:] = checksum.to_bytes(2, 'big')
    frames, _ = read_frames(blob, original['frames']['start'],
                           original['signature']['signed_end_exclusive'],
                           flash['UpdStartAddress'], flash['UpdRom1FlashStart'])
    changed_frames = []
    for address, payload in frames[:-1]:
        offset = address - flash['UpdStartAddress']
        changed_frames.append((address, main[offset:offset + len(payload)]))
    changed_frames.append((footer_address, bytes(footer)))
    encoded = encode_frames(changed_frames)
    reparsed, end = read_frames(encoded + b'\x00\x00ROM1', 0, len(encoded) + 6,
                               flash['UpdStartAddress'], flash['UpdRom1FlashStart'])
    if reparsed != changed_frames or end != len(encoded):
        raise ValueError('Rebuilt frame roundtrip mismatch')
    verify_rom0_checksum(reparsed, flash['UpdStartAddress'], flash['UpdRom1FlashStart'])
    original_frames = blob[original['frames']['start']:original['frames']['end_exclusive']]
    if application == sections['ZlibRo'] and encoded != original_frames:
        raise ValueError('Unmodified ROM0 reconstruction is not byte-exact')
    report = {
        'profile_id': original['profile_id'], 'source_sha256': original['source_sha256'],
        'source_firmware': original['source_firmware'],
        'firmware_image': False, 'flashable': False,
        'layout': layout, 'rom0_checksum': checksum,
        'frame_bytes': len(encoded),
        'frames_sha256': hashlib.sha256(encoded).hexdigest(),
        'original_frame_sizes_and_addresses_preserved': True,
        'unmodified_frames_identical': encoded == original_frames,
        'limitations': [
            'ROM0 fragments only; no signed or legacy update wrapper and no transport',
            'Size fit does not establish boot-loader support or usable RAM allocation',
            'Modified-image acceptance, installed-Y behavior and recovery remain unverified',
        ],
    }
    return {'rom0-main': main, 'rom0-footer': bytes(footer), 'rom0-frames': encoded}, report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--application', type=Path, help='Uncompressed replacement RO application')
    mode.add_argument('--append', type=Path, help='Append raw bytes for a size probe only')
    parser.add_argument('--report', type=Path, help='New JSON report; existing files are refused')
    args = parser.parse_args()
    try:
        application = args.application.read_bytes() if args.application else None
        appended = args.append.read_bytes() if args.append else b''
        _, report = rebuild_rom0(args.source.read_bytes(), application, append=appended)
        if args.append:
            report['size_probe'] = {'path': str(args.append), 'bytes': len(appended),
                                    'sha256': hashlib.sha256(appended).hexdigest(),
                                    'standalone_zlib9_bytes': len(zlib.compress(appended, 9))}
        rendered = json.dumps(report, indent=2) + '\n'
        if args.report:
            with args.report.open('x') as output:
                output.write(rendered)
    except (OSError, ValueError) as error:
        parser.exit(1, f'{error}\n')
    print(rendered, end='')


if __name__ == '__main__':
    main()
