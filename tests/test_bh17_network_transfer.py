"""Check network transfer refusal, framing and EOF without a printer."""
from pathlib import Path
import contextlib
import io
import json
import socket
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from transfer_bh17_network import main, preflight, query, send_candidate

IDENTITY = '@PJL INFO BRFIRMWARE\r\nMODEL="MFC-J5730DW"\r\nSPEC="0103"\r\nFIRMID="MAIN"\r\nFIRMVER="Y2305151925"\r\n\x0c'
READY = '@PJL INFO STATUS\r\nCODE=10001\r\nDISPLAY="Bereit"\r\nONLINE=TRUE\r\n\x0c'


class NetworkTransferTests(unittest.TestCase):
    def test_cli_preserves_refusal_report_without_sending(self):
        with tempfile.TemporaryDirectory() as folder:
            report = Path(folder) / 'report.json'
            argv = ['transfer', 'source', 'candidate', '--host', 'printer',
                    '--send-experimental', '--expected-firmware', 'Y2305151925',
                    '--report', str(report)]
            with patch.object(sys, 'argv', argv), \
                    patch('transfer_bh17_network.load_candidate',
                          return_value=(b'candidate', {'candidate_sha256': 'verified'})), \
                    patch('transfer_bh17_network.preflight', side_effect=ValueError('Not ready')), \
                    patch('transfer_bh17_network.send_candidate') as sender, \
                    contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(ValueError):
                    main()
                sender.assert_not_called()
            result = json.loads(report.read_text())
            self.assertEqual(result['bytes_sent'], 0)
            self.assertIn('Not ready', result['error'])
            self.assertFalse(result['transfer_completed'])

    def test_fragmented_matching_response(self):
        stream = MagicMock()
        stream.recv.side_effect = [b'unrelated\x0c', READY[:12].encode(), READY[12:].encode()]
        with patch('transfer_bh17_network.socket.create_connection') as connect:
            connect.return_value.__enter__.return_value = stream
            self.assertEqual(query('printer', 'INFO STATUS'), READY)
        stream.sendall.assert_called_once_with(b'\x1b%-12345X@PJL INFO STATUS\r\n\x1b%-12345X')

    def test_truncated_or_other_response_is_rejected(self):
        for response in (READY[:-1], IDENTITY):
            stream = MagicMock()
            stream.recv.side_effect = [response.encode(), b'']
            with patch('transfer_bh17_network.socket.create_connection') as connect:
                connect.return_value.__enter__.return_value = stream
                with self.subTest(response=response), self.assertRaises(TimeoutError):
                    query('printer', 'INFO STATUS')

    def test_preflight_requires_matching_identity_and_ready_status(self):
        with patch('transfer_bh17_network.query', side_effect=[IDENTITY, READY]):
            self.assertEqual(preflight('printer', 'Y2305151925')['status'], READY)
        for identity, status in ((IDENTITY.replace('5730', '5720'), READY),
                                 (IDENTITY.replace('0103', '0003'), READY),
                                 (IDENTITY.replace('Y2305151925', 'ZA2509120535'), READY),
                                 (IDENTITY, READY.replace('10001', '40021')),
                                 (IDENTITY, READY.replace('TRUE', 'FALSE')),
                                 (IDENTITY, READY.replace('ONLINE=TRUE\r\n', '')),
                                 (IDENTITY, READY.replace('CODE=10001', 'CODE=10001\r\nCODE=40021'))):
            with patch('transfer_bh17_network.query', side_effect=[identity, status]):
                with self.subTest(identity=identity, status=status), self.assertRaises(ValueError):
                    preflight('printer', 'Y2305151925')

    def test_original_sender_preserves_bytes_and_half_closes_once(self):
        stream = MagicMock()
        sent = bytearray()

        def send(data):
            count = min(len(data), 17001)
            sent.extend(data[:count])
            return count

        stream.send.side_effect = send
        stream.recv.side_effect = socket.timeout()
        data = bytes(range(256)) * 300
        report = {'bytes_sent': 0, 'flash_completion_verified': False}
        with patch('transfer_firmware.socket.create_connection') as connect:
            connect.return_value.__enter__.return_value = stream
            send_candidate('printer', data, report)
            connect.assert_called_once()
        self.assertEqual(bytes(sent), data)
        self.assertEqual(report['bytes_sent'], len(data))
        self.assertTrue(report['transfer_completed'])
        self.assertFalse(report['flash_completion_verified'])
        stream.shutdown.assert_called_once_with(socket.SHUT_WR)

    def test_original_sender_does_not_retry_failed_transfer(self):
        stream = MagicMock()
        stream.send.side_effect = [65536, OSError('disconnected')]
        report = {'bytes_sent': 0}
        with patch('transfer_firmware.socket.create_connection') as connect:
            connect.return_value.__enter__.return_value = stream
            with self.assertRaises(OSError):
                send_candidate('printer', bytes(200000), report)
            connect.assert_called_once()
        self.assertEqual(report['bytes_sent'], 65536)
        self.assertFalse(report['transfer_completed'])
        self.assertEqual(stream.send.call_count, 2)
        stream.shutdown.assert_not_called()


if __name__ == '__main__':
    unittest.main()
