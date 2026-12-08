"""Private-image checks for complete ZA candidate containers and startup."""
import importlib.util
import os
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from extract_bh17 import inspect
from repack_bh17 import PREFIX, build_candidate, verify_candidate
from inspect_legacy_update import crc16

ORIGINAL = os.environ.get('BROTHER_BH17_IMAGE')


class CandidateSourceTests(unittest.TestCase):
    def test_wrong_source_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'exact original'):
            build_candidate(b'wrong firmware', b'application')


@unittest.skipUnless(ORIGINAL, 'Set BROTHER_BH17_IMAGE to the private original ZA image')
class CandidateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = Path(ORIGINAL).read_bytes()
        cls.sections, cls.manifest = inspect(cls.source)
        cls.application = cls.sections['ZlibRo'] + b'append boundary test'
        cls.candidate, cls.report = build_candidate(cls.source, cls.application)

    def changed(self, offset, value, repair_crc=False):
        body = bytearray(self.candidate[len(PREFIX):])
        body[offset] ^= value
        if repair_crc:
            body[0x20:0x22] = crc16(memoryview(body)[0x22:]).to_bytes(2, 'big')
        return PREFIX + body

    def test_complete_candidate_retains_original_frame_span_and_rom1(self):
        signature = self.manifest['signature']
        self.assertEqual(len(self.candidate), len(PREFIX) + signature['signed_end_exclusive'] - signature['signed_start'])
        self.assertTrue(self.report['firmware_image'])
        self.assertFalse(self.report['flashable'])
        self.assertFalse(self.report['upload_enabled'])
        self.assertFalse(self.report['manufacturer_signature_present'])
        self.assertTrue(self.report['complete_reextraction_matches'])
        start = self.manifest['rom1']['file_offset'] - signature['signed_start'] + len(PREFIX)
        self.assertEqual(self.candidate[start:], self.sections['rom1'])

    def test_unchanged_application_preserves_entire_body(self):
        candidate, _ = build_candidate(self.source, self.sections['ZlibRo'])
        signature = self.manifest['signature']
        self.assertEqual(candidate[len(PREFIX):], self.source[signature['signed_start']:signature['signed_end_exclusive']])

    def test_wrong_prefix_truncation_trailer_and_crc_rejected(self):
        cases = (b'x' + self.candidate[1:], self.candidate[:-1], self.candidate + b'\x00', self.changed(-4096, 1))
        for candidate in cases:
            with self.subTest(size=len(candidate)), self.assertRaises(ValueError):
                verify_candidate(self.source, candidate, self.application)

    def test_repaired_crc_cannot_hide_foreign_model_or_rom1_change(self):
        for offset, message in ((0, 'model'), (-4096, 'outside ROM0')):
            with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, message):
                verify_candidate(self.source, self.changed(offset, 1, True), self.application)

    def test_different_expected_application_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'ZlibRo'):
            verify_candidate(self.source, self.candidate, self.application[:-1] + b'x')

    @unittest.skipUnless(importlib.util.find_spec('unicorn'), 'Install Unicorn for native startup checks')
    def test_startup_preserves_append_and_rejects_modified_initializer(self):
        from bh17_layout import APPLICATION_LIMIT
        from emulate_bh17_startup import START, verify_startup
        result = verify_startup(self.source, self.application)
        self.assertEqual(result['result'], 'pass')
        self.assertEqual(result['startup_writable_address'], APPLICATION_LIMIT)
        changed = bytearray(self.application)
        changed[START - self.manifest['section_table']['ZlibRoDstAdr']] ^= 1
        with self.assertRaisesRegex(ValueError, 'Startup instructions'):
            verify_startup(self.source, bytes(changed))

    @unittest.skipUnless(importlib.util.find_spec('unicorn'), 'Install Unicorn for native update checks')
    def test_native_receive_close_and_model_crc_rejection(self):
        from emulate_bh17_update import verify_update
        result = verify_update(self.source, self.candidate, self.application)
        self.assertEqual(result['result'], 'pass')
        self.assertEqual([case['reached_flash_entry'] for case in result['cases']],
                         [True, True, False, False, False])
        self.assertEqual(result['candidate_sha256'], self.report['candidate_sha256'])


if __name__ == '__main__':
    unittest.main()
