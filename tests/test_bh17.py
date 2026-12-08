"""Offline BH17 parser checks with synthetic data and optional original-image tests."""
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from extract_bh17 import (
    SOURCE_SHA256, TABLE_NAMES, TABLE_OFFSET, extract_sections, inspect,
    encode_frames, read_frames, read_table, verify_rom0_checksum, verify_signature,
)


def framed_fixture(*, second_address=0x1010, footer_address=0x1080):
    footer = b'TEST-DEVICEProgramOK' + bytes.fromhex('2509120535') + b'\x00\x00'
    output = bytearray()
    checksum = 0xff00
    for address, payload in [(0x1000, bytes(16)), (second_address, b'abcd'),
                             (footer_address, footer)]:
        record = struct.pack('>HI', 0xa000 + len(payload), address) + payload
        output.extend(struct.pack('>H', checksum) + record)
        checksum = sum(record) % 65536
    output.extend(struct.pack('>H', checksum))
    return bytes(output) + b'\x00\x00ROM1'


def section_fixture(*, declared_size=5, extra=b'', truncated=False):
    main = bytearray(128)
    main[:4] = b'PAGE'
    main[16:20] = b'CODE'
    table = {'PageTableSrcAdr': 0x1000, 'PageTableDstAdr': 0x1000, 'PageTableDstSize': 4,
             'KernelRoSrcAdr': 0x1010, 'KernelRoDstAdr': 0x40000000, 'KernelRoDstSize': 4,
             'ZlibRoSrcAdr': 0x1080}
    for name in ('ZlibRo', 'ZlibRw', 'Zlib2Rw'):
        packed = zlib.compress(b'hello')
        if name == 'ZlibRo':
            packed = (packed[:-1] if truncated else packed) + extra
        main.extend(struct.pack('<I', len(packed)) + packed)
        table[name + 'DstSize'] = declared_size if name == 'ZlibRo' else 5
        table[name + 'DstAdr'] = 0x40100000
        table.setdefault(name + 'SrcAdr', 0xe1800000)
    return bytes(main), table


class Bh17Tests(unittest.TestCase):
    def read_fixture(self, data):
        return read_frames(data, 0, len(data), 0x1000, 0x109b)

    def test_absolute_flash_frames_and_footer_gap(self):
        data = framed_fixture()
        frames, end = self.read_fixture(data)
        self.assertEqual([address for address, _ in frames], [0x1000, 0x1010, 0x1080])
        self.assertEqual(end, len(data) - 6)

    def checksum_fixture(self):
        frames, _ = self.read_fixture(framed_fixture())
        flash = bytearray(b'\xff' * 0x9b)
        for address, payload in frames:
            flash[address - 0x1000:address - 0x1000 + len(payload)] = payload
        flash[-2:] = (sum(flash[:-2]) & 0xffff).to_bytes(2, 'big')
        frames[-1] = (0x1080, bytes(flash[-27:]))
        return frames, flash

    def test_rom0_checksum_includes_erased_gap(self):
        frames, flash = self.checksum_fixture()
        report = verify_rom0_checksum(frames, 0x1000, 0x109b)
        self.assertEqual(report['value'], int.from_bytes(flash[-2:], 'big'))
        self.assertEqual(report['erased_bytes'], 0x6c)
        self.assertTrue(report['verified'])

    def test_valid_frame_checksums_do_not_replace_rom0_checksum(self):
        frames, _ = self.checksum_fixture()
        frames[1] = (frames[1][0], b'Abcd')
        encoded = encode_frames(frames) + b'\x00\x00ROM1'
        reparsed, _ = read_frames(encoded, 0, len(encoded), 0x1000, 0x109b)
        with self.assertRaisesRegex(ValueError, 'ROM0 checksum mismatch'):
            verify_rom0_checksum(reparsed, 0x1000, 0x109b)

    def test_rom0_checksum_checks_full_address_span(self):
        frames, _ = self.checksum_fixture()
        for start, end in ((0x1001, 0x109b), (0x1000, 0x109a), (0x1000, 0x109c)):
            with self.subTest(start=start, end=end), self.assertRaisesRegex(ValueError, 'checksum'):
                verify_rom0_checksum(frames, start, end)

    def test_frame_payload_and_final_checksum_corruption(self):
        original = framed_fixture()
        for position in (8, len(original) - 7):
            corrupted = bytearray(original)
            corrupted[position] ^= 1
            with self.subTest(position=position), self.assertRaisesRegex(ValueError, 'checksum'):
                self.read_fixture(corrupted)

    def test_address_overlap_and_interior_gap_rejected(self):
        for address in (0x100f, 0x1011):
            with self.subTest(address=address), self.assertRaisesRegex(ValueError, 'address|gap'):
                self.read_fixture(framed_fixture(second_address=address))

    def test_footer_must_end_at_rom1(self):
        with self.assertRaisesRegex(ValueError, 'gap|address'):
            self.read_fixture(framed_fixture(footer_address=0x107f))

    def test_frame_cannot_cross_signed_boundary(self):
        data = framed_fixture()
        with self.assertRaises(ValueError):
            read_frames(data, 0, 12, 0x1000, 0x109b)

    def test_frame_header_boundary_has_distinct_error(self):
        data = framed_fixture()
        with self.assertRaisesRegex(ValueError, 'header crosses signed boundary'):
            read_frames(data, 0, 7, 0x1000, 0x109b)

    def test_truncated_frame_rejected(self):
        for length in (0, 7, 10, 28):
            with self.subTest(length=length), self.assertRaises(ValueError):
                self.read_fixture(framed_fixture()[:length])

    def test_named_table_values_are_little_endian(self):
        data = bytearray(TABLE_OFFSET)
        for name in TABLE_NAMES:
            value = 1 if name == 'MainPrgZlib' else 0x40433e00
            data.extend(name.encode().ljust(20, b'\x00') + struct.pack('<I', value))
        self.assertEqual(read_table(data)['KernelRoSrcAdr'], 0x40433e00)
        data[TABLE_OFFSET] ^= 1
        with self.assertRaisesRegex(ValueError, 'table entry'):
            read_table(data)

    def test_three_packed_streams_use_table_sizes_and_load_addresses(self):
        data, table = section_fixture()
        sections, records = extract_sections(data, table)
        self.assertEqual(sections['KernelRo'], b'CODE')
        self.assertEqual(sections['Zlib2Rw'], b'hello')
        self.assertEqual(records['ZlibRo']['load_address'], 0x40100000)
        self.assertEqual(records['ZlibRw']['declared_source_address'], 0xe1800000)

    def test_bad_compressed_streams_rejected(self):
        for kwargs in ({'declared_size': 4}, {'declared_size': 6}, {'extra': b'junk'},
                       {'truncated': True}, {'declared_size': 65 * 1024 * 1024}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                extract_sections(*section_fixture(**kwargs))

    def test_section_outside_main_rejected(self):
        data, table = section_fixture()
        table['KernelRoSrcAdr'] = 0x0fff
        with self.assertRaisesRegex(ValueError, 'outside input'):
            extract_sections(data, table)

    def test_wrong_source_rejected_without_creating_output(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / 'input.djf'
            output = Path(directory) / 'extracted'
            source.write_bytes(b'not the supported research image')
            result = subprocess.run([sys.executable, str(ROOT / 'tools/extract_bh17.py'),
                                     str(source), str(output)], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('exact original', result.stderr)
            self.assertFalse(output.exists())


ORIGINAL = os.environ.get('BROTHER_BH17_IMAGE')


@unittest.skipUnless(ORIGINAL, 'Set BROTHER_BH17_IMAGE to the private original ZA image')
class Bh17OriginalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.blob = Path(ORIGINAL).read_bytes()
        if hashlib.sha256(cls.blob).hexdigest() != SOURCE_SHA256:
            raise ValueError('BROTHER_BH17_IMAGE is not the exact ZA source')

    def test_original_signature_frames_and_extraction(self):
        sections, report = inspect(self.blob)
        self.assertTrue(report['signature']['signature_valid'])
        self.assertEqual(report['frames']['count'], 2990)
        self.assertTrue(report['package_frame_reconstruction_exact'])
        self.assertEqual(report['rom0_checksum']['value'], 0xcd3a)
        self.assertEqual(report['rom0_checksum']['erased_bytes'], 18215)
        self.assertTrue(report['flash_header_offsets_verified'])
        self.assertEqual(len(sections['ZlibRo']), 24043740)
        self.assertEqual(hashlib.sha256(sections['ZlibRo']).hexdigest(),
                         '44b91f181e369bc312615f67df2df7d33b17c3d56510746ccce36a168e4c9e96')

    def test_signature_detects_modified_body(self):
        changed = bytearray(self.blob)
        changed[0x1000] ^= 1
        with self.assertRaisesRegex(ValueError, 'signature mismatch'):
            verify_signature(changed)

    def test_signature_rejects_wrong_version_length_and_trailer(self):
        marker = self.blob.index(b'[SIGNATURE]')
        for position in (marker + 11, marker + 15, len(self.blob) - 1):
            changed = bytearray(self.blob)
            changed[position] ^= 1
            with self.subTest(position=position), self.assertRaises(ValueError):
                verify_signature(changed)


if __name__ == '__main__':
    unittest.main()
