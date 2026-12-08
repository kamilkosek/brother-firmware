#!/usr/bin/env python3
"""Extract the original ZA recovery stream without communicating with a printer."""
import argparse
import hashlib
import json
from pathlib import Path

from extract_bh17 import inspect

FILENAME = 'MFC-J5730DW_ZA2509120535_original-recovery.upd'
PAYLOAD_SIZE = 27897044
PAYLOAD_SHA256 = 'a9680cb232c4d04abfe060bb8063c32592d311396c3ade4d9e757312b295e883'


def prepare(source, output):
    if output.exists():
        raise FileExistsError('Recovery output directory must be new')
    blob = source.read_bytes()
    sections, verified = inspect(blob)
    start = verified['update_stream_offset']
    end = verified['signature']['signed_end_exclusive']
    data = blob[start:end]
    if (len(data) != PAYLOAD_SIZE or hashlib.sha256(data).hexdigest() != PAYLOAD_SHA256 or
            len(data) != verified['flash_header']['UpdProgramFileSize'] + 1 or
            data[:4] != bytes.fromhex('087f2324') or
            not data[23:].startswith(b"brother MFC '16 BH17 Flash Data\n") or
            data[verified['flash_header']['UpdRom1Offset']:] != sections['rom1']):
        raise ValueError('Original recovery stream boundaries do not match')
    report = {
        'model': 'MFC-J5730DW', 'spec': '0103', 'firmware': 'ZA2509120535',
        'filename': FILENAME, 'size': len(data),
        'sha256': hashlib.sha256(data).hexdigest(),
        'source_sha256': verified['source_sha256'],
        'source_offset': start, 'source_end_exclusive': end,
        'original_bytes_unchanged': True,
        'original_signature_verified': verified['signature']['signature_valid'],
        'signature_scope': verified['signature']['trust_note'],
        'frame_checksums_verified': verified['frames']['checksums_verified'],
        'rom1_checksum_verified': verified['rom1']['checksum_verified'],
        'printer_access': False,
    }
    output.mkdir(parents=True)
    (output / FILENAME).write_bytes(data)
    (output / 'recovery.json').write_text(json.dumps(report, indent=2) + '\n')
    (output / 'SHA256SUMS').write_text(f"{report['sha256']}  {FILENAME}\n")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path, help='Exact original D0061H_ZA.djf')
    parser.add_argument('output', type=Path, help='New recovery output directory')
    args = parser.parse_args()
    print(json.dumps(prepare(args.source, args.output), indent=2))


if __name__ == '__main__':
    main()
