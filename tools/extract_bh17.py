#!/usr/bin/env python3
"""Extract the exact MFC-J5730DW ZA research image offline.

Outputs are analysis files, not a firmware update. This tool has no network or
device-write functionality and does not establish acceptance of modified images.
"""
import argparse
import hashlib
import hmac
import json
import re
import struct
import zlib
from pathlib import Path

from verify_update_signature import embedded_key, public_numbers, SHA256_DIGESTINFO


SOURCE_SHA256 = 'ae372126058fa9a51fb2fc132f408126bd811c8bf33ae1fa4788ad1f5c03e5ed'
PROFILE_ID = 'mfc-j5730dw-za-research'
MAX_EXPANDED = 64 * 1024 * 1024
TABLE_OFFSET = 0x8404
TABLE_NAMES = (
    'TotalRomSize', 'PrgStart', 'SubRom1Adr', 'SubRom2Adr', 'ROMKindP_OK2Boot',
    'SecondPrgAdr', 'Poweron_flag', 'Asic_Rev', 'Secu', 'RamHighAdr',
    'ZlibRoSrcAdr', 'ZlibRoDstAdr', 'ZlibRoDstSize',
    'ZlibRwSrcAdr', 'ZlibRwDstAdr', 'ZlibRwDstSize',
    'PageTableSrcAdr', 'PageTableDstAdr', 'PageTableDstSize',
    'KernelRoSrcAdr', 'KernelRoDstAdr', 'KernelRoDstSize',
    'ZlibRwZiDst', 'ZlibRWZiSize', 'Zlib2RwSrcAdr', 'Zlib2RwDstAdr',
    'Zlib2RwDstSize', 'Zlib2RwZiDst', 'Zlib2RWZiSize', 'MainPrgZlib',
    'MainDataAddess', 'MainDataPattern',
)


def take(data, offset, size):
    if offset < 0 or size < 0 or offset + size > len(data):
        raise ValueError('Range outside input')
    return data[offset:offset + size]


def verify_signature(blob):
    header = re.match(
        rb'\x1b%-12345X@PJL EXECUTE BRDOWNLOAD\r\nPROGRAM=FIRM\r\n'
        rb'PROGRAMLENG=([0-9a-f]{8})\r\nDATA=', blob)
    if header is None:
        raise ValueError('Unexpected BH17 PJL header')
    start = header.end()
    length = int.from_bytes(take(blob, start + 0x2c, 4), 'big') + 0x30
    marker = start + length
    if take(blob, marker, 16) != b'[SIGNATURE]\x01\x00\x00\x01\x00':
        raise ValueError('Unexpected BH17 signature header')
    if int(header[1], 16) != length + 272:
        raise ValueError('PJL program length mismatch')
    signature = take(blob, marker + 16, 256)
    if blob[marker + 272:] != b'\r\n\x0c\x1b%-12345X':
        raise ValueError('Unexpected package trailer')
    key, key_offset = embedded_key(blob)
    if not start <= key_offset < key_offset + len(key) <= marker:
        raise ValueError('Embedded key outside signed body')
    modulus, exponent = public_numbers(key)
    value = int.from_bytes(signature, 'big')
    if value >= modulus:
        raise ValueError('RSA signature outside modulus')
    digest = hashlib.sha256(blob[start:marker]).digest()
    digest_info = SHA256_DIGESTINFO + digest
    expected = b'\x00\x01' + b'\xff' * (253 - len(digest_info)) + b'\x00' + digest_info
    recovered = pow(value, exponent, modulus).to_bytes(256, 'big')
    if not hmac.compare_digest(recovered, expected):
        raise ValueError('BH17 RSA signature mismatch')
    return {
        'signature_valid': True, 'signature_version': 1,
        'algorithm': 'RSA-2048 PKCS#1 v1.5 / SHA-256',
        'signed_start': start, 'signed_end_exclusive': marker,
        'public_key_offset': key_offset,
        'public_key_sha256': hashlib.sha256(key).hexdigest(),
        'trust_note': 'Embedded-key consistency; no independent reference key supplied',
    }


def read_flash_header(blob, signed_end):
    start = blob.find(b"brother MFC '16 BH17 Flash Data\n", 0, 1024)
    end = blob.find(b'\xff\x00\xaf\xff', 0, 2048)
    if start < 0 or end < start or end >= signed_end:
        raise ValueError('Missing BH17 flash header')
    header = blob[start:end]
    values = {}
    for name in ('UpdFlashSize', 'UpdStartAddress', 'UpdTopAddress', 'UpdEndAddress',
                 'UpdRom1Offset', 'UpdRom1FlashStart', 'UpdProgramFileSize'):
        matches = re.findall(name.encode() + rb' = ([0-9a-f]{8})([0-9a-f]{8}) ', header)
        if len(matches) != 1:
            raise ValueError(f'Missing or duplicate flash field {name}')
        value, complement = (int(item, 16) for item in matches[0])
        if value ^ complement != 0xffffffff:
            raise ValueError(f'Flash field complement mismatch: {name}')
        values[name] = value
    if values['UpdTopAddress'] + values['UpdFlashSize'] != values['UpdEndAddress']:
        raise ValueError('Flash bounds mismatch')
    if not values['UpdTopAddress'] <= values['UpdStartAddress'] < values['UpdRom1FlashStart'] < values['UpdEndAddress']:
        raise ValueError('Flash regions out of order')
    return values, end


def read_frames(blob, start, limit, flash_start, rom1_start):
    frames = []
    pos = start
    checksum = 0xff00
    next_address = flash_start
    gap_seen = False
    while True:
        if pos + 8 > limit:
            raise ValueError(f'Frame header crosses signed boundary at {pos:#x}')
        stored, tag, address = struct.unpack('>HHI', take(blob, pos, 8))
        if stored != checksum:
            raise ValueError(f'Frame checksum mismatch at {pos:#x}')
        if tag >> 12 != 0xa:
            break
        size = tag & 0xfff
        if not size or pos + 8 + size > limit:
            raise ValueError('Invalid frame size')
        if address < next_address or address + size > rom1_start or gap_seen:
            raise ValueError('Invalid frame address')
        if address != next_address:
            if not frames or size != 27 or address + size != rom1_start:
                raise ValueError('Unexpected gap in flash frames')
            gap_seen = True
        payload = take(blob, pos + 8, size)
        frames.append((address, payload))
        checksum = sum(blob[pos + 2:pos + 8 + size]) & 0xffff
        next_address = address + size
        pos += 8 + size
    if not frames or next_address != rom1_start:
        raise ValueError('Missing ROM0 footer')
    footer = frames[-1][1]
    if len(footer) != 27 or footer[11:20] != b'ProgramOK':
        raise ValueError('Unexpected ROM0 footer')
    if encode_frames(frames) != blob[start:pos + 2]:
        raise ValueError('Frame round-trip mismatch')
    return frames, pos + 2


def encode_frames(frames):
    encoded = bytearray()
    checksum = 0xff00
    for address, payload in frames:
        if not 0 < len(payload) <= 0xfff:
            raise ValueError('Invalid frame payload length')
        body = struct.pack('>HI', 0xa000 | len(payload), address) + payload
        encoded.extend(struct.pack('>H', checksum) + body)
        checksum = sum(body) & 0xffff
    encoded.extend(struct.pack('>H', checksum))
    return bytes(encoded)


def verify_rom0_checksum(frames, flash_start, rom1_start):
    if not frames or rom1_start <= flash_start:
        raise ValueError('Invalid ROM0 checksum range')
    footer = frames[-1][1]
    if len(footer) != 27 or footer[11:20] != b'ProgramOK':
        raise ValueError('Unexpected ROM0 checksum footer')
    cursor = flash_start
    checksum = 0
    erased_bytes = 0
    for index, (address, payload) in enumerate(frames):
        if not payload or address < cursor or address + len(payload) > rom1_start:
            raise ValueError('Invalid ROM0 checksum frame address')
        gap = address - cursor
        erased_bytes += gap
        checksum += 255 * gap
        checksum += sum(payload[:-2] if index == len(frames) - 1 else payload)
        cursor = address + len(payload)
    if cursor != rom1_start:
        raise ValueError('ROM0 checksum footer does not end at ROM1')
    stored = int.from_bytes(footer[-2:], 'big')
    if checksum & 0xffff != stored:
        raise ValueError('ROM0 checksum mismatch')
    return {'verified': True, 'value': stored, 'erased_bytes': erased_bytes,
            'method': 'byte sum modulo 65536 with gaps filled by 0xff'}


def read_table(main):
    table = {}
    for index, name in enumerate(TABLE_NAMES):
        entry = take(main, TABLE_OFFSET + index * 24, 24)
        if entry[:20] != name.encode().ljust(20, b'\x00'):
            raise ValueError(f'Unexpected section table entry: {name}')
        table[name] = int.from_bytes(entry[20:], 'little')
    if table['MainPrgZlib'] != 1 or table['PrgStart'] != table['ZlibRoDstAdr']:
        raise ValueError('Unexpected application layout')
    return table


def extract_sections(main, table):
    sections = {}
    records = {}
    base = table['PageTableSrcAdr']
    for name in ('PageTable', 'KernelRo'):
        offset = table[name + 'SrcAdr'] - base
        raw = take(main, offset, table[name + 'DstSize'])
        sections[name] = raw
        records[name] = {'rom0_offset': offset, 'load_address': table[name + 'DstAdr']}
    offset = table['ZlibRoSrcAdr'] - base
    for name in ('ZlibRo', 'ZlibRw', 'Zlib2Rw'):
        size = int.from_bytes(take(main, offset, 4), 'little')
        expected = table[name + 'DstSize']
        if not 0 < expected <= MAX_EXPANDED or size == 0:
            raise ValueError('Invalid compressed or expanded size')
        packed = take(main, offset + 4, size)
        decoder = zlib.decompressobj()
        try:
            raw = decoder.decompress(packed, expected + 1)
        except zlib.error as error:
            raise ValueError(f'{name}: invalid zlib stream') from error
        if len(raw) != expected or not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
            raise ValueError(f'{name}: incomplete, oversized or trailing zlib data')
        sections[name] = raw
        records[name] = {
            'rom0_offset': offset + 4, 'compressed_size': size,
            'declared_source_address': table[name + 'SrcAdr'],
            'load_address': table[name + 'DstAdr'],
        }
        offset += 4 + size
    for name, raw in sections.items():
        records[name].update(size=len(raw), sha256=hashlib.sha256(raw).hexdigest())
    return sections, records


def inspect(blob):
    if hashlib.sha256(blob).hexdigest() != SOURCE_SHA256:
        raise ValueError('Expected the exact original D0061H_ZA.djf research image')
    signature = verify_signature(blob)
    end = signature['signed_end_exclusive']
    flash, frame_start = read_flash_header(blob, end)
    frames, frame_end = read_frames(blob, frame_start, end,
                                    flash['UpdStartAddress'], flash['UpdRom1FlashStart'])
    rom0_checksum = verify_rom0_checksum(frames, flash['UpdStartAddress'], flash['UpdRom1FlashStart'])
    rom1_start = frame_end
    while rom1_start < frame_end + 4 and blob[rom1_start] == 0:
        rom1_start += 1
    rom1 = blob[rom1_start:end]
    if take(rom1, 0, 4) != b'ROM1' or int.from_bytes(take(rom1, 4, 4), 'big') + 1 != len(rom1):
        raise ValueError('ROM1 length mismatch')
    if rom1[-1:] != b'\x00' or sum(rom1[:-3]) & 0xffff != int.from_bytes(rom1[-3:-1], 'big'):
        raise ValueError('ROM1 checksum mismatch')
    upd_start = signature['signed_start'] + 0x44
    if upd_start + flash['UpdRom1Offset'] != rom1_start:
        raise ValueError('Flash header ROM1 offset mismatch')
    if upd_start + flash['UpdProgramFileSize'] != end - 1:
        raise ValueError('Flash header program last-byte offset mismatch')
    main = b''.join(payload for _, payload in frames[:-1])
    table = read_table(main)
    if table['PageTableSrcAdr'] != flash['UpdStartAddress'] or table['MainDataAddess'] != flash['UpdRom1FlashStart']:
        raise ValueError('Section table disagrees with flash header')
    if table['TotalRomSize'] != flash['UpdFlashSize']:
        raise ValueError('Section table flash size mismatch')
    sections, records = extract_sections(main, table)
    sections['rom0-main'] = main
    sections['rom0-footer'] = frames[-1][1]
    sections['rom1'] = rom1
    reconstructed = blob[:frame_start] + encode_frames(frames) + blob[frame_end:]
    if reconstructed != blob:
        raise ValueError('Package frame reconstruction mismatch')
    report = {
        'profile_id': PROFILE_ID, 'analysis_only': True,
        'source_sha256': SOURCE_SHA256, 'source_size': len(blob),
        'source_firmware': 'ZA2509120535', 'model_code': '8CH-215-001',
        'signature': signature, 'flash_header': flash,
        'frames': {'count': len(frames), 'start': frame_start, 'end_exclusive': frame_end,
                   'checksums_verified': True, 'roundtrip_exact': True,
                   'footer_address': frames[-1][0]},
        'rom0_checksum': rom0_checksum,
        'update_stream_offset': upd_start,
        'flash_header_offsets_verified': True,
        'rom1': {'file_offset': rom1_start, 'size': len(rom1),
                 'sha256': hashlib.sha256(rom1).hexdigest(), 'checksum_verified': True},
        'section_table': table, 'sections': records,
        'package_frame_reconstruction_exact': True,
        'limitations': [
            'Source revision differs from the observed installed Y2305151925',
            'ROM1 internal resource table and boot-time verification are not decoded',
            'Frame reconstruction preserves original compressed bytes and opaque regions',
            'Update acceptance, recovery and native ink bindings are not established',
            'No device writes or executable update package are produced',
        ],
    }
    return sections, report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path)
    parser.add_argument('output', type=Path, help='New analysis directory; must not exist')
    args = parser.parse_args()
    try:
        sections, report = inspect(args.input.read_bytes())
        args.output.mkdir(parents=True, exist_ok=False)
        for name, raw in sections.items():
            (args.output / (name + '.bin')).write_bytes(raw)
        (args.output / 'manifest.json').write_text(json.dumps(report, indent=2) + '\n')
    except (OSError, ValueError) as error:
        parser.exit(1, f'{error}\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
