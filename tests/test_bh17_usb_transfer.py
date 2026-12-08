"""Check the USB identity gate and no-retry transfer behavior without a device."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from transfer_bh17_usb import require_printer, send_once, Printer

IDENTITY = '@PJL INFO BRFIRMWARE\r\nMODEL="MFC-J5730DW"\r\nSPEC="0103"\r\nFIRMID="MAIN"\r\nFIRMVER="Y2305151925"\r\n\x0c'


class TransferTests(unittest.TestCase):
    def test_fragmented_reply_requires_fresh_echo_before_identity(self):
        class Timeout(Exception):
            pass

        marker = b'@PJL INFO BRFIRMWARE\r\n'
        echo = b'@PJL ECHO fresh-token\r\n\x0c'
        packets = iter([IDENTITY.encode(), echo[:7], b'', Timeout(),
                        echo[7:] + marker[:8], IDENTITY.encode()[8:]])

        def read(*unused, **kwargs):
            value = next(packets)
            if isinstance(value, Exception):
                raise value
            return value

        printer = Printer()
        printer.device = SimpleNamespace(read=read)
        printer.core = SimpleNamespace(USBTimeoutError=Timeout)
        with patch('transfer_bh17_usb.time.sleep'):
            self.assertEqual(printer.receive(marker, 6, after=echo), IDENTITY)

    def test_no_fresh_identity_times_out_even_with_complete_stale_reply(self):
        printer = Printer()
        printer.device = SimpleNamespace(read=lambda *a, **kw: IDENTITY.encode())
        printer.core = SimpleNamespace(USBTimeoutError=TimeoutError)
        with patch('transfer_bh17_usb.time.monotonic', side_effect=[0, 0.1, 7]):
            with self.assertRaises(TimeoutError):
                printer.receive(b'@PJL INFO BRFIRMWARE\r\n', 6, after=b'fresh-token')

    def test_rejects_foreign_model_spec_version_and_incomplete_identity(self):
        self.assertEqual(require_printer(IDENTITY, 'Y2305151925')['name'], 'MFC-J5730DW')
        for value in ('', IDENTITY.replace('5730', '5720'), IDENTITY.replace('0103', '0003'),
                      IDENTITY.replace('Y2305151925', 'ZA2509120535'), IDENTITY.replace('MAIN', 'SUB1')):
            with self.subTest(value=value), self.assertRaises(ValueError):
                require_printer(value, 'Y2305151925')

    def test_preserves_all_bytes_in_order(self):
        class Device:
            def __init__(self):
                self.parts = []

            def write(self, endpoint, data, timeout):
                assert endpoint == 1 and timeout == 20000 and 0 < len(data) <= 65536
                self.parts.append(data)
                return len(data)

        device = Device()
        data = bytes(range(256)) * 1024 + b'last chunk'
        report = {'bytes_sent': 0, 'transfer_completed': False}
        send_once(device, data, report)
        self.assertEqual(b''.join(device.parts), data)
        self.assertEqual(report, {'bytes_sent': len(data), 'transfer_completed': True})

    def test_partial_or_failed_write_never_retries_or_claims_completion(self):
        for failure in (0, 17, -1, 65537, None, OSError('disconnected')):
            class Device:
                calls = 0

                def write(self, endpoint, data, timeout):
                    self.calls += 1
                    if self.calls == 1:
                        return len(data)
                    if isinstance(failure, Exception):
                        raise failure
                    return failure

            device = Device()
            report = {'bytes_sent': 0, 'transfer_completed': False}
            with self.subTest(failure=failure), self.assertRaises(OSError):
                send_once(device, bytes(65536 * 3), report)
            self.assertEqual(device.calls, 2)
            self.assertFalse(report['transfer_completed'])
            self.assertEqual(report['bytes_sent'], 65536 + (17 if failure == 17 else 0))


if __name__ == '__main__':
    unittest.main()
