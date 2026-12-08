#!/usr/bin/env python3
"""Inspect a ZA container or send one guarded experimental TCP 9100 transfer."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import socket
import time

from transfer_bh17_usb import load_candidate, require_printer, UEL
from transfer_firmware import send_candidate


def query(host, command):
    marker = b'@PJL ' + command.encode('ascii') + b'\r\n'
    deadline = time.monotonic() + 8
    with socket.create_connection((host, 9100), timeout=8) as stream:
        stream.sendall(UEL + marker + UEL)
        result = bytearray()
        while len(result) < 65536:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            stream.settimeout(remaining)
            packet = stream.recv(4096)
            if not packet:
                break
            result.extend(packet)
            start = result.find(marker)
            end = result.find(b'\x0c', start) if start >= 0 else -1
            if end >= 0:
                return bytes(result[start:end + 1]).decode('latin1')
    raise TimeoutError('No complete matching TCP PJL response')


def preflight(host, expected_firmware):
    identity = require_printer(query(host, 'INFO BRFIRMWARE'), expected_firmware)
    status = query(host, 'INFO STATUS')
    codes = re.findall(r'^CODE=(\d+)\r?$', status, re.M)
    online = re.findall(r'^ONLINE=(TRUE|FALSE)\r?$', status, re.M)
    if codes != ['10001'] or online != ['TRUE']:
        raise ValueError('Printer is not ready and online; candidate not sent')
    return {'identity': identity, 'status': status}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--host')
    parser.add_argument('--send-experimental', action='store_true')
    parser.add_argument('--expected-firmware')
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    if args.send_experimental and not all((args.host, args.expected_firmware, args.report)):
        parser.error('Sending requires --host, --expected-firmware and a new --report')
    data, verified = load_candidate(args.source, args.directory)
    report = {'candidate_sha256': verified['candidate_sha256'], 'candidate_size': len(data),
              'transport': 'TCP 9100 with write-side EOF', 'host': args.host,
              'send_requested': args.send_experimental, 'bytes_sent': 0,
              'transfer_completed': False, 'flash_completion_verified': False,
              'boot_verified': False, 'hardware_experiment': True,
              'utc_start': datetime.now(timezone.utc).isoformat()}
    output = args.report.open('x') if args.report else None
    try:
        if output:
            output.write(json.dumps(report, indent=2) + '\n')
            output.flush()
        if args.send_experimental:
            report['preflight'] = preflight(args.host, args.expected_firmware)
            send_candidate(args.host, data, report)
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
