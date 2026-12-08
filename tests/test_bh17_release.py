"""Release packaging rejects stale artifacts and excludes private build files."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import prepare_bh17_release as release


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.build = self.root / 'build'
        self.build.mkdir()
        (self.root / 'LICENSE').write_text('Test license notice')
        self.source = self.root / 'original.djf'
        self.source.write_bytes(b'original manufacturer input')
        self.output = self.root / 'release'
        self.candidate = b'checked candidate'
        self.application = b'checked expanded application'
        (self.build / 'experimental-firmware.bin').write_bytes(self.candidate)
        (self.build / 'patched-ZlibRo.bin').write_bytes(self.application)
        (self.build / 'private.log').write_text('private device data')
        (self.build / 'diagnostic.elf').write_bytes(b'compiler output')
        sources = {}
        for name in ('patches/mfc-j5730dw-za/control.c', 'patches/mfc-j5730dw-za/panel.h',
                     'patches/mfc-j5730dw-za/cartridge.json', 'tools/cartridge_profile.py',
                     'patches/common/web_request.c', 'patches/common/native_level_model.c', 'patches/common/native_backend.h',
                     'patches/common/cartridge.c', 'patches/common/cartridge.h'):
            p = self.root / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text('test source for ' + name)
            sources[name] = release.digest(p.read_bytes())
        (self.root / 'patches/mfc-j5730dw-za/diagnostic.c').write_text('not in calibration')
        self.manifest = {
            'profile_id': 'mfc-j5730dw-za-research', 'source_sha256': release.SOURCE_SHA256,
            'source_firmware': 'ZA2509120535', 'candidate_filename': 'experimental-firmware.bin',
            'candidate_sha256': release.digest(self.candidate), 'candidate_size': len(self.candidate),
            'application_sha256': release.digest(self.application), 'counter_calibration': True,
            'source_files': sources,
        }
        self.report = {'result': 'pass', 'source_sha256': release.SOURCE_SHA256,
                       'candidate_sha256': self.manifest['candidate_sha256'],
                       'application_sha256': self.manifest['application_sha256'],
                       'policy_cache_zeroed': True}
        self.write('manifest.json', self.manifest)
        for name in ('startup.json', 'update.json'):
            self.write(name, self.report)
        self.verified = {'candidate_sha256': self.manifest['candidate_sha256'],
                         'rom0_layout': {'compressed_stream_offsets_preserved': True}}
        self.root_patch = patch.object(release, 'ROOT', self.root)
        self.root_patch.start()
        self.addCleanup(self.root_patch.stop)
        self.verify_patch = patch.object(release, 'verify_candidate', return_value=self.verified)
        self.verifier = self.verify_patch.start()
        self.addCleanup(self.verify_patch.stop)

    def write(self, name, value):
        (self.build / name).write_text(json.dumps(value))

    def prepare(self, **overrides):
        args = dict(repository='TA2k/brother-firmware', commit='1' * 40, run_id='123')
        args.update(overrides)
        return release.prepare(self.source, self.build, self.output, **args)

    def test_assets_are_complete_checksummed_and_exclude_internal_files(self):
        info = self.prepare()
        self.assertEqual(info['spec'], '0103')
        self.assertEqual({p.name for p in self.output.iterdir()}, {
            'MFC-J5730DW_ZA2509120535_ink-control.bin', 'manifest.json',
            'RELEASE.md', 'LICENSE', 'SHA256SUMS'})
        listed = set()
        for line in (self.output / 'SHA256SUMS').read_text().splitlines():
            expected, name = line.split('  ')
            self.assertEqual(hashlib.sha256((self.output / name).read_bytes()).hexdigest(), expected)
            listed.add(name)
        self.assertEqual(listed, {release.FIRMWARE_NAME, 'manifest.json', 'LICENSE'})
        self.assertEqual((self.output / release.FIRMWARE_NAME).read_bytes(), self.candidate)
        manifest = json.loads((self.output / 'manifest.json').read_text())
        self.assertEqual(manifest['candidate_filename'], release.FIRMWARE_NAME)
        self.assertEqual(manifest['release_build'], info)
        self.assertEqual(json.loads((self.build / 'manifest.json').read_text()), self.manifest)
        self.assertIn('manual power cycle', (self.output / 'RELEASE.md').read_text())
        self.assertIn('this candidate has offline validation only', (self.output / 'RELEASE.md').read_text())
        self.assertIn('offline validation only', manifest['release_build']['hardware_validation'])

    def test_failed_or_stale_reports_refuse_output(self):
        for name in ('startup.json', 'update.json'):
            for key, value in (('result', 'fail'), ('source_sha256', '0' * 64),
                               ('application_sha256', '0' * 64)):
                with self.subTest(name=name, key=key):
                    self.write(name, dict(self.report, **{key: value}))
                    with self.assertRaises(ValueError):
                        self.prepare()
                    self.assertFalse(self.output.exists())
                    self.write(name, self.report)
        self.write('update.json', dict(self.report, candidate_sha256='0' * 64))
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertFalse(self.output.exists())

    def test_wrong_manifest_or_changed_checkout_refuses_output(self):
        for key, value in (('candidate_size', 1), ('candidate_sha256', '0' * 64),
                           ('counter_calibration', False), ('source_files', {})):
            with self.subTest(key=key):
                self.write('manifest.json', dict(self.manifest, **{key: value}))
                with self.assertRaises(ValueError):
                    self.prepare()
                self.assertFalse(self.output.exists())
        self.write('manifest.json', self.manifest)
        (self.root / 'patches/common/web_request.c').write_text('changed after building')
        with self.assertRaisesRegex(ValueError, 'current checkout'):
            self.prepare()
        self.assertFalse(self.output.exists())

    def test_source_or_layout_failure_prevents_packaging(self):
        self.verified['rom0_layout']['compressed_stream_offsets_preserved'] = False
        with self.assertRaises(ValueError):
            self.prepare()
        self.verifier.side_effect = ValueError('source or candidate rejected')
        with self.assertRaisesRegex(ValueError, 'source or candidate rejected'):
            self.prepare()
        self.assertFalse(self.output.exists())

    def test_changed_or_unrecorded_cartridge_inputs_refuse_output(self):
        for name in ('patches/common/cartridge.c', 'patches/mfc-j5730dw-za/cartridge.json',
                     'tools/cartridge_profile.py'):
            source = self.root / name
            before = source.read_bytes()
            with self.subTest(name=name, change='modified'):
                source.write_bytes(before + b' changed')
                try:
                    with self.assertRaisesRegex(ValueError, 'current checkout'):
                        self.prepare()
                    self.assertFalse(self.output.exists())
                finally:
                    source.write_bytes(before)
            with self.subTest(name=name, change='unrecorded'):
                sources = dict(self.manifest['source_files'])
                del sources[name]
                self.write('manifest.json', dict(self.manifest, source_files=sources))
                try:
                    with self.assertRaisesRegex(ValueError, 'current checkout'):
                        self.prepare()
                    self.assertFalse(self.output.exists())
                finally:
                    self.write('manifest.json', self.manifest)
        sources = self.manifest['source_files']
        invalid_sources = {
            'unlisted': dict(sources, **{'patches/common/unlisted.c': '0' * 64}),
            'old layout': {
                name.replace('patches/common/', 'src/').replace(
                    'patches/mfc-j5730dw-za/', 'profiles/mfc-j5730dw-za/'): digest
                for name, digest in sources.items()
            },
        }
        for case, source_files in invalid_sources.items():
            with self.subTest(case=case):
                self.write('manifest.json', dict(self.manifest, source_files=source_files))
                with self.assertRaisesRegex(ValueError, 'current checkout'):
                    self.prepare()
                self.assertFalse(self.output.exists())

    def test_invalid_provenance_and_existing_output_are_rejected(self):
        for args in ({'repository': 'TA2k/repo\nmalformed'}, {'commit': 'main'}, {'run_id': '0'}):
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.prepare(**args)
        self.output.mkdir()
        marker = self.output / 'keep'
        marker.write_text('existing file')
        with self.assertRaises(FileExistsError):
            self.prepare()
        self.assertEqual(marker.read_text(), 'existing file')


@unittest.skipUnless(os.environ.get('BROTHER_BH17_IMAGE') and os.environ.get('BROTHER_BH17_CONTROL_DIR'),
                     'Requires private ZA source and a complete verified build')
class CompiledReleaseTests(unittest.TestCase):
    def test_current_build_packages_with_all_cartridge_inputs(self):
        build = Path(os.environ['BROTHER_BH17_CONTROL_DIR'])
        if not all((build / name).is_file() for name in ('startup.json', 'update.json')):
            self.skipTest('Run the startup and update emulators before the release integration test')
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'release'
            release.prepare(Path(os.environ['BROTHER_BH17_IMAGE']), build, output,
                            repository='TA2k/brother-firmware', commit='1' * 40, run_id='123')
            manifest = json.loads((output / 'manifest.json').read_text())
            self.assertEqual((output / release.FIRMWARE_NAME).read_bytes(),
                             (build / 'experimental-firmware.bin').read_bytes())
            for name in ('patches/common/cartridge.c', 'patches/mfc-j5730dw-za/cartridge.json',
                         'tools/cartridge_profile.py'):
                self.assertEqual(manifest['source_files'][name],
                                 release.digest((release.ROOT / name).read_bytes()))


if __name__ == '__main__':
    unittest.main()
