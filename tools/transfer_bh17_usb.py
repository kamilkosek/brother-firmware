#!/usr/bin/env python3
"""Inspect a ZA container or explicitly send one experimental USB transfer.

Sending is a hardware experiment, not a claim of flash or boot validation.
Interrupted and partial writes are never retried.
"""
import argparse
import hashlib
import json
from pathlib import Path
import secrets
import time

from firmware_download import parse_brfirmware
from repack_bh17 import verify_candidate

UEL = b'\x1b%-12345X'


def load_candidate(source, directory):
    manifest = json.loads((directory / 'manifest.json').read_text())
    if manifest.get('profile_id') != 'mfc-j5730dw-za-research':
        raise ValueError('Expected the exact J5730DW ZA profile')
    if manifest.get('candidate_filename') != 'experimental-firmware.bin':
        raise ValueError('Unexpected candidate filename')
    data = (directory / 'experimental-firmware.bin').read_bytes()
    application = (directory / 'patched-ZlibRo.bin').read_bytes()
    if len(data) != manifest['candidate_size'] or hashlib.sha256(data).hexdigest() != manifest['candidate_sha256']:
        raise ValueError('Candidate differs from the build manifest')
    if hashlib.sha256(application).hexdigest() != manifest['application_sha256']:
        raise ValueError('Application differs from the build manifest')
    verified = verify_candidate(source.read_bytes(), data, application)
    if not verified['rom0_layout']['compressed_stream_offsets_preserved']:
        raise ValueError('Original compressed stream positions are required')
    return data, verified


def require_printer(response, expected_firmware):
    info = parse_brfirmware(response)
    if (info.get('name') != 'MFC-J5730DW' or info.get('spec') != '0103' or
            info.get('firms') != [('MAIN', expected_firmware)]):
        raise ValueError('Device model, SPEC or installed firmware differs; candidate not sent')
    return {key: info[key] for key in ('name', 'spec', 'firms')}


def send_once(device, data, report):
    for offset in range(0, len(data), 65536):
        chunk = data[offset:offset + 65536]
        count = device.write(0x01, chunk, timeout=20000)
        if not isinstance(count, int) or not 0 <= count <= len(chunk):
            raise OSError('Invalid USB transfer count; state is uncertain')
        report['bytes_sent'] += count
        if count != len(chunk):
            raise OSError('Partial USB write; stopping without retry')
    report['transfer_completed'] = True


class Printer:
    def __enter__(self):
        import usb.backend.libusb1
        import usb.core
        import usb.util
        self.core, self.util = usb.core, usb.util
        backend = usb.backend.libusb1.get_backend()
        if backend is None and Path('/opt/homebrew/lib/libusb-1.0.dylib').exists():
            backend = usb.backend.libusb1.get_backend(
                find_library=lambda _: '/opt/homebrew/lib/libusb-1.0.dylib')
        devices = list(usb.core.find(find_all=True, idVendor=0x04f9, idProduct=0x03d5, backend=backend))
        if len(devices) != 1:
            for device in devices:
                usb.util.dispose_resources(device)
            raise ValueError('Exactly one USB 04f9:03d5 printer is required')
        self.device = devices[0]
        try:
            interface = self.device.get_active_configuration()[(0, 0)]
            if ((interface.bInterfaceClass, interface.bInterfaceSubClass, interface.bInterfaceProtocol) != (7, 1, 2) or
                    {(e.bEndpointAddress, e.bmAttributes) for e in interface} != {(1, 2), (0x82, 2)}):
                raise ValueError('Unexpected printer USB interface')
            if bytes(self.device.ctrl_transfer(0x81, 10, 0, 0, 1, timeout=3000)) != b'\x00':
                raise ValueError('Expected printer alternate setting 0')
            usb.util.claim_interface(self.device, 0)
        except Exception:
            usb.util.dispose_resources(self.device)
            raise
        return self

    def __exit__(self, *unused):
        self.util.dispose_resources(self.device)

    def receive(self, marker, timeout, after=None):
        result = bytearray()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and len(result) < 65536:
            try:
                packet = bytes(self.device.read(0x82, 4096, timeout=200))
            except self.core.USBTimeoutError:
                continue
            if not packet:
                time.sleep(0.05)
                continue
            result.extend(packet)
            if marker is not None:
                offset = 0
                if after is not None:
                    offset = result.find(after)
                    if offset < 0:
                        continue
                    offset += len(after)
                start = result.find(marker, offset)
                end = result.find(b'\x0c', start) if start >= 0 else -1
                if end >= 0:
                    return bytes(result[start:end + 1]).decode('latin1')
        if marker is not None:
            raise TimeoutError('No complete matching USB PJL response')
        return bytes(result).decode('latin1')

    def preflight(self, expected_firmware):
        self.receive(None, 1)
        token = ('CFW_CHECK_' + secrets.token_hex(12)).encode('ascii')
        echo = b'@PJL ECHO ' + token + b'\r\n'
        request = UEL + echo + b'@PJL INFO BRFIRMWARE\r\n' + UEL
        if self.device.write(1, request, timeout=3000) != len(request):
            raise OSError('Incomplete identity query; candidate not sent')
        response = self.receive(b'@PJL INFO BRFIRMWARE\r\n', 6, after=echo + b'\x0c')
        return require_printer(response, expected_firmware)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--send-experimental', action='store_true')
    parser.add_argument('--expected-firmware')
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    if args.send_experimental and (not args.expected_firmware or not args.report):
        parser.error('Sending requires --expected-firmware and a new --report')
    data, verified = load_candidate(args.source, args.directory)
    report = {'candidate_sha256': verified['candidate_sha256'], 'candidate_size': len(data),
              'send_requested': args.send_experimental, 'bytes_sent': 0,
              'transfer_completed': False, 'flash_completion_verified': False,
              'boot_verified': False, 'hardware_experiment': True}
    output = args.report.open('x') if args.report else None
    try:
        if output:
            output.write(json.dumps(report, indent=2) + '\n')
            output.flush()
        if args.send_experimental:
            with Printer() as printer:
                report['preflight'] = printer.preflight(args.expected_firmware)
                send_once(printer.device, data, report)
    except Exception as error:
        report['error'] = f'{type(error).__name__}: {error}'
        raise
    finally:
        if output:
            output.seek(0)
            output.write(json.dumps(report, indent=2) + '\n')
            output.truncate()
            output.close()
        print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
