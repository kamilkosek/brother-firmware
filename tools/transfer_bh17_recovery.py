#!/usr/bin/env python3
"""Send the original ZA recovery stream to a confirmed J5730DW maintenance loader."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys

from extract_bh17 import inspect
from prepare_bh17_recovery import FILENAME, PAYLOAD_SIZE, PAYLOAD_SHA256
from transfer_bh17_usb import send_once


def require_maintenance(device):
    configuration = device.get_active_configuration()
    if [i.bAlternateSetting for i in configuration if i.bInterfaceNumber == 0] != [0]:
        raise ValueError('Expected maintenance interface 0 with only alternate setting 0')
    interface = configuration[(0, 0)]
    if (interface.bInterfaceClass, interface.bInterfaceSubClass, interface.bInterfaceProtocol) != (7, 1, 2):
        raise ValueError('Unexpected maintenance printer interface')
    if {(e.bEndpointAddress, e.bmAttributes, e.wMaxPacketSize) for e in interface} != {(1, 2, 64), (0x82, 2, 64)}:
        raise ValueError('Unexpected maintenance endpoints')
    identity = bytes(device.ctrl_transfer(0xa1, 0, 0, 0, 1024, timeout=3000))[2:]
    if identity != b'MFG:Brother;CMD:HBP;MDL:BHL2-Maintenance;CLS:PRINTER;':
        raise ValueError('Unexpected maintenance device identity')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path, help='Exact original D0061H_ZA.djf')
    parser.add_argument('directory', type=Path, help='Prepared original recovery directory')
    parser.add_argument('--send-original', action='store_true')
    parser.add_argument('--confirm-model', choices=['MFC-J5730DW'],
                        help='Required physical model confirmation; maintenance USB identity is generic')
    parser.add_argument('--report', type=Path, help='New private transfer report')
    args = parser.parse_args()
    if args.send_original and (not args.confirm_model or not args.report):
        parser.error('Sending requires --confirm-model MFC-J5730DW and a new --report')
    if not args.send_original and (args.confirm_model or args.report):
        parser.error('--confirm-model and --report require --send-original')
    blob = args.source.read_bytes()
    _, verified = inspect(blob)
    data = (args.directory / FILENAME).read_bytes()
    if data != blob[verified['update_stream_offset']:verified['signature']['signed_end_exclusive']]:
        raise ValueError('Recovery bytes differ from the verified original ZA stream')
    if len(data) != PAYLOAD_SIZE or hashlib.sha256(data).hexdigest() != PAYLOAD_SHA256:
        raise ValueError('Recovery stream differs from the hardware-tested original ZA payload')
    report = {'utc_start': datetime.now(timezone.utc).isoformat(),
              'source_sha256': verified['source_sha256'],
              'payload_sha256': hashlib.sha256(data).hexdigest(), 'payload_size': len(data),
              'send_requested': args.send_original, 'transfer_started': False, 'bytes_sent': 0,
              'transfer_completed': False, 'flash_completion_verified': False, 'boot_verified': False}
    if not args.send_original:
        print(json.dumps(report, indent=2))
        return
    output = args.report.open('x')
    failure = None
    try:
        devices = []
        try:
            json.dump(report, output, indent=2)
            output.flush()
            import usb.backend.libusb1
            import usb.core
            import usb.util
            backend = usb.backend.libusb1.get_backend()
            if backend is None and Path('/opt/homebrew/lib/libusb-1.0.dylib').exists():
                backend = usb.backend.libusb1.get_backend(
                    find_library=lambda _: '/opt/homebrew/lib/libusb-1.0.dylib')
            if backend is None:
                raise RuntimeError('A working libusb backend is required')
            devices = list(usb.core.find(find_all=True, idVendor=0x04f9, backend=backend))
            if len(devices) != 1 or devices[0].idProduct != 0x0152:
                raise ValueError('Expected exactly one Brother device, in maintenance mode 04f9:0152')
            device = devices[0]
            require_maintenance(device)
            usb.util.claim_interface(device, 0)
            report['transfer_started'] = True
            output.seek(0)
            output.write(json.dumps(report, indent=2) + '\n')
            output.truncate()
            output.flush()
            print('Sending original ZA once. Leave power and USB connected until recovery finishes.', flush=True)
            send_once(device, data, report)
        except BaseException as error:
            failure = error
            report['error'] = f'{type(error).__name__}: {error}'
            if report['transfer_started'] and not report['transfer_completed']:
                report['state_uncertain'] = True
                report['uncertain_from_offset'] = report['bytes_sent']
            raise
        finally:
            report['utc_finish'] = datetime.now(timezone.utc).isoformat()
            try:
                output.seek(0)
                output.write(json.dumps(report, indent=2) + '\n')
                output.truncate()
                output.flush()
            except OSError as error:
                if failure is None:
                    raise
                print(f'Could not update transfer report: {error}', file=sys.stderr)
            finally:
                for device in devices:
                    try:
                        usb.util.dispose_resources(device)
                    except Exception as error:
                        print(f'Could not release USB resources: {error}', file=sys.stderr)
    finally:
        try:
            output.close()
        except OSError as error:
            if failure is None:
                raise
            print(f'Could not close transfer report: {error}', file=sys.stderr)
    print(json.dumps(report, indent=2))
    print('Transfer complete; flash completion and normal boot still require verification.')


if __name__ == '__main__':
    main()
