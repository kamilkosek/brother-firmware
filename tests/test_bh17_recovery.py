"""Original recovery extraction must preserve the exact validated source stream."""
import os
from contextlib import ExitStack, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace, ModuleType
import unittest
from unittest.mock import Mock, patch, call

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from prepare_bh17_recovery import FILENAME, prepare
from transfer_bh17_recovery import require_maintenance
import transfer_bh17_recovery as sender


class RecoveryTests(unittest.TestCase):
    def test_maintenance_validation_is_read_only_and_rejects_other_interfaces(self):
        class Interface(list):
            bInterfaceClass, bInterfaceSubClass, bInterfaceProtocol = 7, 1, 2
            bInterfaceNumber, bAlternateSetting = 0, 0

        class Configuration(list):
            def __getitem__(self, key):
                if key == (0, 0):
                    return super().__getitem__(0)
                return super().__getitem__(key)

        for change in ('none', 'class', 'endpoint', 'identity', 'alternate'):
            interface = Interface([SimpleNamespace(bEndpointAddress=a, bmAttributes=2, wMaxPacketSize=64)
                                   for a in (1, 0x82)])
            device = Mock()
            configuration = Configuration([interface, SimpleNamespace(bInterfaceNumber=1, bAlternateSetting=0)])
            device.get_active_configuration.return_value = configuration
            identity = b'\x00\x3eMFG:Brother;CMD:HBP;MDL:BHL2-Maintenance;CLS:PRINTER;'
            if change == 'class':
                interface.bInterfaceClass = 255
            elif change == 'endpoint':
                interface[0].bEndpointAddress = 4
            elif change == 'identity':
                identity = b'\x00\x03x'
            elif change == 'alternate':
                configuration.append(SimpleNamespace(bInterfaceNumber=0, bAlternateSetting=1))
            device.ctrl_transfer.return_value = identity
            with self.subTest(change=change):
                if change == 'none':
                    require_maintenance(device)
                    device.ctrl_transfer.assert_called_once_with(0xa1, 0, 0, 0, 1024, timeout=3000)
                else:
                    with self.assertRaises(ValueError):
                        require_maintenance(device)
                device.write.assert_not_called()
                device.reset.assert_not_called()
                device.set_configuration.assert_not_called()

    def test_foreign_source_does_not_create_output(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / 'wrong.djf'
            source.write_bytes(b'wrong firmware')
            with self.assertRaises(ValueError):
                prepare(source, root / 'output')
            self.assertFalse((root / 'output').exists())

    def test_existing_output_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder)
            marker = output / FILENAME
            marker.write_bytes(b'preserve')
            with self.assertRaises(FileExistsError):
                prepare(output / 'missing.djf', output)
            self.assertEqual(marker.read_bytes(), b'preserve')

    @unittest.skipUnless(os.environ.get('BROTHER_BH17_IMAGE'), 'Requires the private original ZA image')
    def test_original_stream_matches_hardware_recovery(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(os.environ['BROTHER_BH17_IMAGE'])
            output = Path(folder) / 'recovery'
            report = prepare(source, output)
            self.assertEqual(report['sha256'], 'a9680cb232c4d04abfe060bb8063c32592d311396c3ade4d9e757312b295e883')
            self.assertEqual(report['size'], 27897044)
            self.assertEqual((output / FILENAME).read_bytes(), source.read_bytes()[143:27897187])
            self.assertTrue(report['original_signature_verified'])
            self.assertFalse(report['printer_access'])


class RecoverySenderTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.directory = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.data = b'original recovery bytes'
        self.source = self.directory / 'source.djf'
        self.source.write_bytes(b'prefix' + self.data + b'signature')
        (self.directory / FILENAME).write_bytes(self.data)
        self.report = self.directory / 'transfer.json'
        self.verified = {'source_sha256': 'verified source', 'update_stream_offset': 6,
                         'signature': {'signed_end_exclusive': 6 + len(self.data)}}
        self.stack.enter_context(patch.object(sender, 'inspect', return_value=({}, self.verified)))
        self.stack.enter_context(patch.object(sender, 'PAYLOAD_SIZE', len(self.data)))
        self.stack.enter_context(patch.object(sender, 'PAYLOAD_SHA256', hashlib.sha256(self.data).hexdigest()))
        modules = {name: ModuleType(name) for name in
                   ('usb', 'usb.core', 'usb.util', 'usb.backend', 'usb.backend.libusb1')}
        modules['usb'].core = self.core = modules['usb.core']
        modules['usb'].util = self.util = modules['usb.util']
        modules['usb'].backend = modules['usb.backend']
        modules['usb.backend'].libusb1 = modules['usb.backend.libusb1']
        modules['usb.backend.libusb1'].get_backend = Mock(return_value=object())
        self.device = Mock(idProduct=0x0152)
        self.device.write.side_effect = lambda endpoint, data, timeout: len(data)
        self.core.find = Mock(return_value=[self.device])
        self.util.claim_interface = Mock()
        self.util.dispose_resources = Mock()
        self.stack.enter_context(patch.dict(sys.modules, modules))
        self.require = self.stack.enter_context(patch.object(sender, 'require_maintenance'))
        self.stdout = io.StringIO()
        self.stack.enter_context(redirect_stdout(self.stdout))

    def run_main(self, options=None):
        if options is None:
            options = ['--send-original', '--confirm-model', 'MFC-J5730DW', '--report', str(self.report)]
        with patch.object(sys, 'argv', ['recovery', str(self.source), str(self.directory), *options]):
            sender.main()

    def test_inspection_and_missing_send_guards_never_access_usb(self):
        self.run_main([])
        for options in (['--send-original'], ['--send-original', '--report', str(self.report)],
                        ['--send-original', '--confirm-model', 'MFC-J5730DW'],
                        ['--report', str(self.report)], ['--confirm-model', 'MFC-J5730DW']):
            with self.subTest(options=options), self.assertRaises(SystemExit):
                self.run_main(options)
        self.core.find.assert_not_called()
        self.assertFalse(self.report.exists())

    def test_altered_payload_and_changed_extractor_slice_are_rejected(self):
        (self.directory / FILENAME).write_bytes(b'altered')
        with self.assertRaisesRegex(ValueError, 'differ from the verified'):
            self.run_main()
        self.source.write_bytes(b'prefixalteredsignature')
        self.verified['signature']['signed_end_exclusive'] = 13
        with self.assertRaisesRegex(ValueError, 'hardware-tested'):
            self.run_main()
        self.core.find.assert_not_called()
        self.assertFalse(self.report.exists())

    def test_enumeration_guard_releases_all_devices(self):
        for devices in ([], [self.device, self.device], [Mock(idProduct=0x03d5)]):
            with self.subTest(count=len(devices)):
                self.core.find.return_value = devices
                self.util.dispose_resources.reset_mock()
                if self.report.exists():
                    self.report.unlink()
                with self.assertRaisesRegex(ValueError, 'exactly one Brother'):
                    self.run_main()
                report = json.loads(self.report.read_text())
                self.assertFalse(report['transfer_started'])
                self.assertIn('error', report)
                self.assertEqual(self.util.dispose_resources.call_args_list, [call(d) for d in devices])
                self.device.write.assert_not_called()

    def test_success_reports_only_transfer_and_exclusive_report_prevents_resend(self):
        self.run_main()
        report = json.loads(self.report.read_text())
        self.assertTrue(report['transfer_completed'])
        self.assertEqual(report['bytes_sent'], len(self.data))
        self.assertFalse(report['flash_completion_verified'] or report['boot_verified'])
        self.device.write.assert_called_once_with(1, self.data, timeout=20000)
        self.util.dispose_resources.assert_called_once_with(self.device)
        with self.assertRaises(FileExistsError):
            self.run_main()
        self.device.write.assert_called_once()

    def test_partial_error_and_interruption_stop_without_retry_and_preserve_report(self):
        for failure in ('partial', 'io', 'interrupt'):
            with self.subTest(failure=failure):
                if self.report.exists():
                    self.report.unlink()
                self.stdout.seek(0)
                self.stdout.truncate()
                self.device.write.reset_mock()
                self.util.dispose_resources.reset_mock()
                self.device.write.side_effect = ([3] if failure == 'partial' else
                                                 OSError('USB disconnected') if failure == 'io' else KeyboardInterrupt())
                with self.assertRaises(KeyboardInterrupt if failure == 'interrupt' else OSError):
                    self.run_main()
                report = json.loads(self.report.read_text())
                self.assertFalse(report['transfer_completed'])
                self.assertTrue(report['state_uncertain'])
                self.assertEqual(report['bytes_sent'], 3 if failure == 'partial' else 0)
                self.assertEqual(report['uncertain_from_offset'], report['bytes_sent'])
                self.assertIn('error', report)
                self.assertNotIn('Transfer complete;', self.stdout.getvalue())
                self.device.write.assert_called_once()
                self.util.dispose_resources.assert_called_once_with(self.device)

    def test_report_failure_still_releases_usb_and_preserves_transfer_exception(self):
        for interrupted in (False, True):
            with self.subTest(interrupted=interrupted):
                self.util.dispose_resources.reset_mock()
                output = Mock(wraps=io.StringIO())
                output.seek.side_effect = [0, OSError('disk full')]
                output.close.side_effect = OSError('close flush failed')
                self.device.write.side_effect = KeyboardInterrupt() if interrupted else lambda *a, **k: len(self.data)
                original_open = Path.open
                def open_file(path, *args, **kwargs):
                    return output if path == self.report else original_open(path, *args, **kwargs)
                with patch.object(Path, 'open', open_file):
                    with self.assertRaises(KeyboardInterrupt if interrupted else OSError):
                        self.run_main()
                self.util.dispose_resources.assert_called_once_with(self.device)
                output.close.assert_called_once()
