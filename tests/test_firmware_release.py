"""J5720DW release assets retain uploader guards and bind emulation to payloads."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import prepare_firmware_release as release
from build_firmware import FLASH
from test_tools import mock_candidate, small_elf


class FirmwareReleaseTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.build = self.root / 'build'
        self.build.mkdir()
        self.output = self.root / 'release'
        self.source = self.root / 'original.djf'
        self.source.write_bytes(b'original input')
        (self.root / 'LICENSE').write_text('Test license')
        self.candidate, self.manifest = mock_candidate(self.build)
        self.elf = small_elf()
        (self.build / 'control-payload.elf').write_bytes(self.elf)
        (self.build / 'private.log').write_text('not for release')
        self.ro = bytearray(36)
        self.ro[:10] = bytes.fromhex('4b01471846c0') + (FLASH | 1).to_bytes(4, 'big')
        self.ro[32:36] = (FLASH | 1).to_bytes(4, 'big')
        self.logical = bytearray(128) + b'\x47\x70' + bytes(27)
        self.manifest.update(candidate_firmware='R2401191337:1234',
                             features={'web_counter_editing': True},
                             code_patch={'candidate_ro_sha256': release.digest(self.ro)})
        self.report = {
            'kind': 'compiled-control-payload-emulation-with-mocked-native-devices',
            'hardware_test': False, 'printer_access': False,
            'elf_sha256': release.digest(self.elf),
            'candidate_sha256': release.digest(self.candidate),
            'cases': [{'case': 'calibration', 'passed': True, 'guard_released': True}],
        }
        self.write('manifest.json', self.manifest)
        self.write('emulation-verification.json', self.report)
        for name, value in dict(ROOT=self.root, SOURCE_SHA256=release.digest(self.source.read_bytes()),
                                FLASH=128, ROM0=0, RO=0x402a47e2, HOOK=0x402a47e2 + 32).items():
            replacement = patch.object(release, name, value)
            replacement.start()
            self.addCleanup(replacement.stop)
        for name, value in {
            'extract': (self.logical, [('ro', self.ro, {})], {'firmware_checksum': '1234'}),
            'thumb_function_symbol': FLASH | 1,
        }.items():
            replacement = patch.object(release, name, return_value=value)
            replacement.start()
            self.addCleanup(replacement.stop)

    def write(self, name, value):
        (self.build / name).write_text(json.dumps(value))

    def prepare(self, **overrides):
        args = dict(repository='TA2k/brother-firmware', commit='1' * 40, run_id='123')
        args.update(overrides)
        return release.prepare(self.source, self.build, self.output, **args)

    def test_complete_assets_preserve_uploader_guard_and_checksums(self):
        self.prepare()
        self.assertEqual({p.name for p in self.output.iterdir()},
                         set(release.ASSETS) | {'RELEASE.md'})
        listed = set()
        for line in (self.output / 'SHA256SUMS').read_text().splitlines():
            checksum, name = line.split('  ')
            self.assertEqual(release.digest((self.output / name).read_bytes()), checksum)
            listed.add(name)
        self.assertEqual(listed, {release.FIRMWARE_NAME, 'manifest.json', 'LICENSE'})
        binary, manifest = release.load_candidate(self.output)
        self.assertEqual(binary, self.candidate)
        self.assertEqual(manifest['output_file'], 'MFC-J5720DW_R2401191337-F58C_ink-control.bin')
        self.assertEqual(manifest['required_installed_firmware'], 'R2401191337:F58C')
        self.assertEqual(manifest['release_build']['commit'], '1' * 40)
        self.assertEqual(json.loads((self.build / 'manifest.json').read_text()), self.manifest)
        self.assertIn('not been tested on hardware', (self.output / 'RELEASE.md').read_text())

    def test_failed_or_stale_emulation_refuses_output(self):
        for key, value in [('elf_sha256', '0' * 64), ('candidate_sha256', '0' * 64),
                           ('kind', 'other'), ('cases', []), ('hardware_test', True),
                           ('cases', [{'passed': False, 'guard_released': True}]),
                           ('cases', [{'passed': True, 'guard_released': False}])]:
            with self.subTest(key=key, value=value):
                self.write('emulation-verification.json', dict(self.report, **{key: value}))
                with self.assertRaisesRegex(ValueError, 'Emulation report'):
                    self.prepare()
                self.assertFalse(self.output.exists())

    def test_wrong_source_or_manifest_refuses_output(self):
        for key, value in [('required_installed_firmware', 'ZA2509120535'),
                           ('candidate_firmware', 'R2401191337:FFFF'),
                           ('output_sha256', '0' * 64), ('features', {})]:
            with self.subTest(key=key):
                self.write('manifest.json', dict(self.manifest, **{key: value}))
                with self.assertRaises(ValueError):
                    self.prepare()
                self.assertFalse(self.output.exists())
        self.write('manifest.json', self.manifest)
        self.source.write_bytes(b'wrong original')
        with self.assertRaisesRegex(ValueError, 'Exact original'):
            self.prepare()

    def test_different_embedded_payload_or_hooks_refuse_output(self):
        for data, offset in [(self.logical, 128), (self.ro, 0), (self.ro, 32)]:
            with self.subTest(offset=offset):
                data[offset] ^= 1
                with self.assertRaisesRegex(ValueError, 'payload or hooks'):
                    self.prepare()
                self.assertFalse(self.output.exists())
                data[offset] ^= 1

    def test_invalid_provenance_and_existing_output_are_rejected(self):
        for args in ({'repository': 'bad\nrepo'}, {'commit': 'main'}, {'run_id': '0'}):
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.prepare(**args)
        self.output.mkdir()
        marker = self.output / 'keep'
        marker.write_text('keep')
        with self.assertRaises(FileExistsError):
            self.prepare()
        self.assertEqual(marker.read_text(), 'keep')


if __name__ == '__main__':
    unittest.main()
