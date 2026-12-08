#!/usr/bin/env python3
"""Build and inspect a complete experimental ZA legacy container offline."""
import argparse
import hashlib
import json
from pathlib import Path

from bh17_layout import rebuild_rom0
from extract_bh17 import extract_sections, inspect, read_flash_header, read_frames, read_table, verify_rom0_checksum
from inspect_legacy_update import crc16

PREFIX = b'\x1b%-12345X@PJL ENTER LANGUAGE=PCL\n\x1b\r!12357FINK \x00'
MODEL = b'8CH-215-001'


def verify_candidate(source, candidate, application):
    sections, original = inspect(source)
    if not candidate.startswith(PREFIX):
        raise ValueError('Unexpected legacy prefix')
    body = candidate[len(PREFIX):]
    signature = original['signature']
    original_body = source[signature['signed_start']:signature['signed_end_exclusive']]
    if len(body) != len(original_body):
        raise ValueError('Legacy body length mismatch')
    if body[:0x20].split(b'\x00', 1)[0] != MODEL:
        raise ValueError('Legacy model mismatch')
    stored_crc = int.from_bytes(body[0x20:0x22], 'big')
    if crc16(memoryview(body)[0x22:]) != stored_crc:
        raise ValueError('Legacy CRC mismatch')
    header, start = read_flash_header(body, len(body))
    if header != original['flash_header']:
        raise ValueError('Unexpected flash-header change')
    frames, end = read_frames(body, start, len(body), header['UpdStartAddress'], header['UpdRom1FlashStart'])
    checksum = verify_rom0_checksum(frames, header['UpdStartAddress'], header['UpdRom1FlashStart'])
    main = b''.join(raw for _, raw in frames[:-1])
    table = read_table(main)
    expected_table = dict(original['section_table'], ZlibRoDstSize=len(application))
    if table != expected_table:
        raise ValueError('Unexpected section-table change')
    extracted, _ = extract_sections(main, table)
    for name, raw in extracted.items():
        if raw != (application if name == 'ZlibRo' else sections[name]):
            raise ValueError(f'Unexpected {name} bytes')
    relative_start = original['frames']['start'] - signature['signed_start']
    relative_end = original['frames']['end_exclusive'] - signature['signed_start']
    if start != relative_start or end != relative_end:
        raise ValueError('Frame span changed')
    restored = bytearray(body)
    restored[0x20:0x22] = original_body[0x20:0x22]
    restored[start:end] = original_body[start:end]
    if restored != original_body:
        raise ValueError('Unexpected change outside ROM0 frames and CRC')
    expected, layout = rebuild_rom0(source, application, preserve_stream_offsets=True)
    if body[start:end] != expected['rom0-frames']:
        raise ValueError('Candidate ROM0 differs from the guarded repack')
    return {
        'profile_id': original['profile_id'], 'source_sha256': original['source_sha256'],
        'source_firmware': original['source_firmware'], 'model': 'MFC-J5730DW', 'spec': '0103',
        'firmware_image': True, 'flashable': False, 'upload_enabled': False,
        'status': 'experimental-offline-container', 'format': 'legacy-prefix-and-CRC-body',
        'manufacturer_signature_present': False,
        'candidate_size': len(candidate), 'candidate_sha256': hashlib.sha256(candidate).hexdigest(),
        'application_sha256': hashlib.sha256(application).hexdigest(),
        'legacy_prefix_bytes': len(PREFIX), 'legacy_selector': 10, 'legacy_crc16': stored_crc,
        'rom0_checksum': checksum['value'], 'rom0_layout': layout['layout'],
        'native_data_and_rom1_preserved': True, 'complete_reextraction_matches': True,
        'limitations': [
            'Container validation does not establish acceptance by installed Y or a recovery loader',
            'Boot decompression, runtime allocation and recovery remain unverified on hardware',
            'Features depend on the supplied application; packaging adds no counter writer',
            'No device communication or upload is performed by this tool',
        ],
    }


def build_candidate(source, application):
    _, original = inspect(source)
    signature = original['signature']
    body = bytearray(source[signature['signed_start']:signature['signed_end_exclusive']])
    fragments, _ = rebuild_rom0(source, application, preserve_stream_offsets=True)
    start = original['frames']['start'] - signature['signed_start']
    end = original['frames']['end_exclusive'] - signature['signed_start']
    body[start:end] = fragments['rom0-frames']
    body[0x20:0x22] = crc16(memoryview(body)[0x22:]).to_bytes(2, 'big')
    candidate = PREFIX + body
    return candidate, verify_candidate(source, candidate, application)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('application', type=Path)
    parser.add_argument('output', type=Path, help='New directory for an offline test candidate')
    args = parser.parse_args()
    if args.output.exists():
        parser.error('Output directory must be new')
    candidate, report = build_candidate(args.source.read_bytes(), args.application.read_bytes())
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / 'experimental-firmware.bin').write_bytes(candidate)
    (args.output / 'manifest.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
