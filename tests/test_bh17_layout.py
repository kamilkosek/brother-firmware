"""Bounds and preservation checks for offline ZA ROM0 repacking."""
import hashlib
import os
from pathlib import Path
import random
import struct
import sys
import unittest
import zlib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from bh17_layout import APPLICATION_LIMIT, rebuild_main, rebuild_rom0, compress_fixed_span
from extract_bh17 import (
    TABLE_NAMES, TABLE_OFFSET, extract_sections, inspect, read_table,
)


def fixture(padding=512):
    base = 0x100000
    start = TABLE_OFFSET + 24 * len(TABLE_NAMES) + 64
    table = dict.fromkeys(TABLE_NAMES, 0)
    table.update(PageTableSrcAdr=base, PageTableDstAdr=base, PageTableDstSize=4,
                 KernelRoSrcAdr=base + 4, KernelRoDstAdr=0x40000000, KernelRoDstSize=4,
                 PrgStart=0x40433e00, MainPrgZlib=1)
    raw_sections = {'ZlibRo': b'original code' * 20, 'ZlibRw': b'RW data',
                    'Zlib2Rw': b'RW data 2' * 8}
    main = bytearray(start)
    main[:8] = b'PAGECODE'
    for index, (name, raw) in enumerate(raw_sections.items()):
        table[name + 'SrcAdr'] = base + len(main)
        table[name + 'DstAdr'] = 0x40433e00 + index * 0x100000
        table[name + 'DstSize'] = len(raw)
        packed = zlib.compress(raw, 9)
        main.extend(struct.pack('<I', len(packed)) + packed)
    main.extend(b'\xff' * padding)
    table['SecondPrgAdr'] = base + len(main)
    main.extend(b'fixed second program\x00\x01\x02')
    for index, name in enumerate(TABLE_NAMES):
        offset = TABLE_OFFSET + index * 24
        main[offset:offset + 24] = name.encode().ljust(20, b'\x00') + struct.pack('<I', table[name])
    return bytes(main), raw_sections


def set_field(main, name, value):
    changed = bytearray(main)
    struct.pack_into('<I', changed, TABLE_OFFSET + TABLE_NAMES.index(name) * 24 + 20, value)
    return bytes(changed)


class LayoutTests(unittest.TestCase):
    def test_fixed_span_padding_is_one_complete_zlib_stream_for_every_residue(self):
        for raw in (b'', b'a' * 10000, random.Random(17).randbytes(2048)):
            packed = zlib.compress(raw, 9)
            for gap in (0, 5, 6, 10, 11, 12, 15, 16, 17, 18, *range(20, 45), 1000):
                result, report = compress_fixed_span(raw, len(packed) + gap)
                decoder = zlib.decompressobj()
                self.assertEqual(len(result), len(packed) + gap)
                self.assertEqual(decoder.decompress(result), raw)
                self.assertTrue(decoder.eof)
                self.assertFalse(decoder.unused_data or decoder.unconsumed_tail)
                self.assertEqual(report['empty_block_bytes'], gap)

    def test_fixed_span_does_not_silently_relocate_when_full(self):
        main, sections = fixture()
        with self.assertRaisesRegex(ValueError, 'refusing to move RW streams'):
            rebuild_main(main, sections['ZlibRo'] + random.Random(17).randbytes(1024),
                         preserve_stream_offsets=True)
        result, report = rebuild_main(main, sections['ZlibRo'], preserve_stream_offsets=True)
        self.assertEqual(result, main)
        self.assertTrue(report['compressed_stream_offsets_preserved'])

    def test_unchanged_application_is_byte_exact(self):
        main, sections = fixture()
        result, report = rebuild_main(main, sections['ZlibRo'])
        self.assertEqual(result, main)
        self.assertEqual(report['compressed_growth_bytes'], 0)
        self.assertEqual(report['remaining_erased_padding_bytes'], 512)
        self.assertFalse(report['ram_allocation_verified'])
        self.assertFalse(report['loader_capacity_verified'])

    def test_growing_ro_preserves_rw_streams_and_fixed_program(self):
        main, sections = fixture()
        table = read_table(main)
        before, old_records = extract_sections(main, table)
        application = sections['ZlibRo'] + bytes(range(128))
        result, report = rebuild_main(main, application)
        new_table = read_table(result)
        after, new_records = extract_sections(result, new_table)
        self.assertEqual(after['ZlibRo'], application)
        self.assertEqual(new_table, dict(table, ZlibRoDstSize=len(application)))
        for name in ('ZlibRw', 'Zlib2Rw'):
            self.assertEqual(after[name], before[name])
            old = old_records[name]
            new = new_records[name]
            self.assertEqual(
                main[old['rom0_offset'] - 4:old['rom0_offset'] + old['compressed_size']],
                result[new['rom0_offset'] - 4:new['rom0_offset'] + new['compressed_size']])
        boundary = table['SecondPrgAdr'] - table['PageTableSrcAdr']
        self.assertEqual(result[boundary:], main[boundary:])
        self.assertEqual(len(result), len(main))
        self.assertGreater(report['compressed_growth_bytes'], 0)

    def test_smaller_compressed_stream_erases_previous_bytes(self):
        main, sections = fixture()
        application = bytes(len(sections['ZlibRo']))
        result, report = rebuild_main(main, application)
        self.assertLess(report['compressed_growth_bytes'], 0)
        table = read_table(result)
        _, records = extract_sections(result, table)
        end = records['Zlib2Rw']['rom0_offset'] + records['Zlib2Rw']['compressed_size']
        boundary = table['SecondPrgAdr'] - table['PageTableSrcAdr']
        self.assertEqual(result[end:boundary], b'\xff' * (boundary - end))

    def test_shortened_ro_and_initialized_rw_overlap_rejected(self):
        main, sections = fixture()
        for size in (len(sections['ZlibRo']) - 1, 0x100001):
            with self.subTest(size=size), self.assertRaisesRegex(ValueError, 'initialized RW bounds'):
                rebuild_main(main, bytes(size))

    def test_exact_ram_boundary_and_one_byte_over(self):
        main, sections = fixture()
        application = sections['ZlibRo'] + b'addition'
        ro_base = read_table(main)['ZlibRoDstAdr']
        bounded = set_field(main, 'ZlibRwDstAdr', ro_base + len(application))
        _, report = rebuild_main(bounded, application)
        self.assertEqual(report['address_gap_to_initialized_rw_bytes'], 0)
        with self.assertRaisesRegex(ValueError, 'initialized RW bounds'):
            rebuild_main(bounded, application + b'x')

    def test_compressed_overflow_rejected(self):
        main, sections = fixture(padding=8)
        application = sections['ZlibRo'] + random.Random(17).randbytes(2048)
        with self.assertRaisesRegex(ValueError, 'fixed second program'):
            rebuild_main(main, application)

    def test_startup_writable_boundary_precedes_initialized_rw(self):
        main, sections = fixture(padding=32768)
        main = set_field(main, 'ZlibRwDstAdr', APPLICATION_LIMIT + 0xe00)
        ro_base = read_table(main)['ZlibRoDstAdr']
        application = sections['ZlibRo'].ljust(APPLICATION_LIMIT - ro_base, b'\x00')
        _, report = rebuild_main(main, application)
        self.assertEqual(report['address_gap_to_application_limit_bytes'], 0)
        self.assertEqual(report['address_gap_to_initialized_rw_bytes'], 0xe00)
        with self.assertRaisesRegex(ValueError, 'startup'):
            rebuild_main(main, application + b'x')

    def test_exact_flash_boundary_and_one_byte_less_capacity(self):
        main, sections = fixture()
        application = sections['ZlibRo'] + bytes(range(128))
        growth = len(zlib.compress(application, 9)) - len(zlib.compress(sections['ZlibRo'], 9))
        main, _ = fixture(padding=growth)
        _, report = rebuild_main(main, application)
        self.assertEqual(report['remaining_erased_padding_bytes'], 0)
        smaller, _ = fixture(padding=growth - 1)
        with self.assertRaisesRegex(ValueError, 'fixed second program'):
            rebuild_main(smaller, application)

    def test_occupied_padding_rejected_before_replacement(self):
        main, sections = fixture()
        table = read_table(main)
        boundary = table['SecondPrgAdr'] - table['PageTableSrcAdr']
        changed = bytearray(main)
        changed[boundary - 1] = 0
        with self.assertRaisesRegex(ValueError, 'Non-erased bytes'):
            rebuild_main(changed, sections['ZlibRo'])

    def test_invalid_second_program_boundaries_rejected(self):
        main, sections = fixture()
        base = read_table(main)['PageTableSrcAdr']
        for address in (base - 1, base + TABLE_OFFSET, base + len(main)):
            with self.subTest(address=address), self.assertRaisesRegex(ValueError, 'layout'):
                rebuild_main(set_field(main, 'SecondPrgAdr', address), sections['ZlibRo'])

    def test_original_source_guard_remains_required(self):
        with self.assertRaisesRegex(ValueError, 'exact original'):
            rebuild_rom0(b'wrong firmware', append=b'HTML')


ORIGINAL = os.environ.get('BROTHER_BH17_IMAGE')


@unittest.skipUnless(ORIGINAL, 'Set BROTHER_BH17_IMAGE to the private original ZA image')
class OriginalLayoutTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.blob = Path(ORIGINAL).read_bytes()
        cls.sections, cls.original = inspect(cls.blob)

    def test_original_rom0_frames_rebuild_byte_exact(self):
        fragments, report = rebuild_rom0(self.blob)
        frames = self.original['frames']
        self.assertEqual(fragments['rom0-frames'], self.blob[frames['start']:frames['end_exclusive']])
        self.assertEqual(fragments['rom0-main'], self.sections['rom0-main'])
        self.assertEqual(fragments['rom0-footer'], self.sections['rom0-footer'])
        self.assertTrue(report['unmodified_frames_identical'])
        self.assertEqual(report['rom0_checksum'], 0xcd3a)
        self.assertEqual(report['layout']['original_erased_padding_bytes'], 412665)

    def test_appended_payload_preserves_native_sections_and_frame_span(self):
        payload = random.Random(17).randbytes(1024) * 10
        fragments, report = rebuild_rom0(self.blob, append=payload)
        main = fragments['rom0-main']
        sections, _ = extract_sections(main, read_table(main))
        self.assertEqual(sections['ZlibRo'], self.sections['ZlibRo'] + payload)
        for name in ('ZlibRw', 'Zlib2Rw', 'KernelRo', 'PageTable'):
            self.assertEqual(sections[name], self.sections[name])
        frames = self.original['frames']
        self.assertEqual(len(fragments['rom0-frames']), frames['end_exclusive'] - frames['start'])
        self.assertEqual(hashlib.sha256(fragments['rom0-frames']).hexdigest(), report['frames_sha256'])
        self.assertFalse(report['flashable'])
        self.assertFalse(report['firmware_image'])
        self.assertLessEqual(report['layout']['compressed_growth_bytes'], 4 * 1024)
        self.assertGreater(report['layout']['remaining_erased_padding_bytes'], 0)

    def test_fixed_span_keeps_original_rw_locations_and_compressed_bytes(self):
        application = self.sections['ZlibRo'] + b'fixed span test'
        fragments, report = rebuild_rom0(self.blob, application, preserve_stream_offsets=True)
        before, original_records = extract_sections(self.sections['rom0-main'], self.original['section_table'])
        main = fragments['rom0-main']
        after, records = extract_sections(main, read_table(main))
        self.assertEqual(after['ZlibRo'], application)
        for name in ('ZlibRw', 'Zlib2Rw'):
            self.assertEqual(after[name], before[name])
            self.assertEqual(records[name], original_records[name])
        start = records['ZlibRw']['rom0_offset'] - 4
        self.assertEqual(main[start:], self.sections['rom0-main'][start:])
        self.assertEqual(report['layout']['compressed_growth_bytes'], 0)
        self.assertTrue(report['layout']['compressed_stream_offsets_preserved'])


if __name__ == '__main__':
    unittest.main()
