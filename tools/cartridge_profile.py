"""Generate and install the shared cartridge hooks from one exact-image profile."""
import argparse
import hashlib
import json
from pathlib import Path
import re

HOOK_SYMBOLS = {name: 'cfw_chip_' + name for name in ('response', 'count', 'faults')}
PROTOTYPES = {
    'response': 'unsigned kind __attribute__((unused)), uint8_t *response __attribute__((unused))',
    'count': 'const uint8_t *response __attribute__((unused)), uint8_t *flags __attribute__((unused))',
    'faults': ('const uint8_t *response __attribute__((unused)), '
               'uint8_t *empty __attribute__((unused)), uint8_t *flags __attribute__((unused))'),
}
REGISTER = r'r(?:[0-9]|1[0-2])'
IMMEDIATE = r'#(?:0x[0-9a-f]+|[0-9]+)'
SAFE_REPLAY = (
    rf'push(?:\.w)? \{{(?:{REGISTER}|lr)(?:, *(?:{REGISTER}|lr))*\}}',
    rf'mov(?:\.w)? {REGISTER}, *(?:{REGISTER}|sp|lr)',
    rf'mov[wt] {REGISTER}, *{IMMEDIATE}',
    rf'(?:add|sub) sp, *{IMMEDIATE}',
    rf'ldr[bh]? {REGISTER}, *\[{REGISTER}, *{IMMEDIATE}\]',
)


def number(value):
    if isinstance(value, str) and re.fullmatch(r'0x[0-9a-fA-F]+', value):
        value = int(value, 16)
    if type(value) is not int or not 0 <= value <= 0xffffffff:
        raise ValueError('Profile values must be unsigned 32-bit integers')
    return value


def fields(value, expected):
    if not isinstance(value, dict) or set(value) != set(expected.split()):
        raise ValueError('Unexpected cartridge profile fields; expected: ' + expected)


def unique_numbers(value, maximum, count=None):
    if not isinstance(value, list) or not value or (count is not None and len(value) != count):
        raise ValueError('Expected a nonempty profile list of the required size')
    result = [number(v) for v in value]
    if len(set(result)) != len(result) or any(v > maximum for v in result):
        raise ValueError('Duplicate or out-of-range profile values')
    return result


def thumb_jump(address, entry):
    prefix = bytes.fromhex('dff804f000bf' if address & 2 else 'dff800f0')
    return prefix + entry.to_bytes(4, 'little')


class CartridgeProfile:
    def __init__(self, data):
        fields(data, 'abi application_base application_limit application_sha256 observations_address '
                     'absent_colors_address read_error set_error native_colors native_bits error_keys protocol hooks')
        if data['abi'] != 'brother-cartridge-v1-thumb2-le':
            raise ValueError('Unsupported cartridge ABI; a different native protocol needs its own adapter')
        self.data = json.loads(json.dumps(data))
        self.base = number(data['application_base'])
        self.limit = number(data['application_limit'])
        self.observations = number(data['observations_address'])
        self.absent_colors = number(data['absent_colors_address'])
        self.digest = data['application_sha256']
        if not isinstance(self.digest, str) or not re.fullmatch('[0-9a-f]{64}', self.digest):
            raise ValueError('Expected exact application SHA-256')
        if not self.base < self.limit or self.base % 4 or self.limit % 4:
            raise ValueError('Invalid application bounds')
        if (self.observations < self.limit or self.observations % 4 or
                self.observations + 16 > 0x100000000 or self.absent_colors < self.limit or
                self.observations <= self.absent_colors < self.observations + 16):
            raise ValueError('Invalid cartridge state layout')
        self.colors = unique_numbers(data['native_colors'], 0xffffffff, 4)
        self.bits = unique_numbers(data['native_bits'], 8, 4)
        self.errors = unique_numbers(data['error_keys'], 0xffffffff, 4)
        if set(self.bits) != {1, 2, 4, 8}:
            raise ValueError('Native color bits must be a permutation of 1,2,4,8')
        self.hooks = {}
        fields(data['hooks'], 'response count faults')
        for name, hook in data['hooks'].items():
            fields(hook, 'address expected replay')
            address, expected = self.binding(hook)
            if address & 1 or len(expected) != (10 if address & 2 else 8):
                raise ValueError('Hook prologue must match its aligned Thumb veneer size')
            replay = hook['replay']
            if (not isinstance(replay, list) or not replay or
                    any(not isinstance(line, str) or not any(re.fullmatch(p, line) for p in SAFE_REPLAY)
                        for line in replay)):
                raise ValueError('Replay must contain supported position-independent prologue instructions')
            self.hooks[name] = (address, expected, replay)
        self.native = {}
        for name in ('read_error', 'set_error'):
            fields(data[name], 'address expected')
            self.native[name] = self.binding(data[name])
        spans = sorted((address & ~1, (address & ~1) + len(expected))
                       for address, expected in [*(h[:2] for h in self.hooks.values()), *self.native.values()])
        if any(left[1] > right[0] for left, right in zip(spans, spans[1:])):
            raise ValueError('Overlapping cartridge bindings')
        p = data['protocol']
        fields(p, 'response_size active_kinds count_kinds valid_status inactive_status fallback_statuses '
                  'counter_status minimum_remaining count_offset count_stride count_size message_status_offset')
        self.protocol = {key: number(value) for key, value in p.items()
                         if key not in ('active_kinds', 'count_kinds', 'fallback_statuses')}
        for key, maximum in (('active_kinds', 31), ('count_kinds', 31), ('fallback_statuses', 255)):
            self.protocol[key] = [] if key == 'fallback_statuses' and p[key] == [] else unique_numbers(p[key], maximum)
        p = self.protocol
        statuses = [p['valid_status'], p['inactive_status'], p['counter_status'], *p['fallback_statuses']]
        if max(statuses) > 255 or len(set(statuses)) != len(statuses):
            raise ValueError('Status meanings must be distinct bytes')
        if not set(p['count_kinds']) <= set(p['active_kinds']):
            raise ValueError('Count replies must be active replies')
        if (not 4 <= p['response_size'] <= 4096 or not 1 <= p['count_size'] <= 8 or
                p['count_stride'] < p['count_size'] or p['count_offset'] < 4 or
                p['count_offset'] + 3 * p['count_stride'] + p['count_size'] > p['response_size'] or
                not 1 <= p['minimum_remaining'] <= 255 or p['message_status_offset'] > 256):
            raise ValueError('Invalid cartridge response layout')

    def binding(self, value):
        address = number(value['address'])
        raw = value['expected']
        if not isinstance(raw, str) or not re.fullmatch(r'(?:[0-9a-fA-F]{2}){2,32}', raw):
            raise ValueError('Expected original instruction bytes')
        expected = bytes.fromhex(raw)
        if len(expected) % 2 or not self.base <= (address & ~1) <= self.limit - len(expected):
            raise ValueError('Native binding outside application bounds')
        return address, expected

    def verify_source(self, application):
        if hashlib.sha256(application).hexdigest() != self.digest:
            raise ValueError('Cartridge profile requires its exact original application')
        if self.base + len(application) > self.limit:
            raise ValueError('Application exceeds profile bounds')
        for address, expected in [*(h[:2] for h in self.hooks.values()), *self.native.values()]:
            offset = (address & ~1) - self.base
            if application[offset:offset + len(expected)] != expected:
                raise ValueError(f'Unexpected cartridge binding at {address:#x}')

    def write_header(self, destination):
        defines = dict(self.protocol, observations_address=self.observations,
                       absent_colors_address=self.absent_colors, native_colors=self.colors,
                       native_bits=self.bits, error_keys=self.errors,
                       **{name: value[0] for name, value in self.native.items()})
        defines['fallback_status_count'] = len(self.protocol['fallback_statuses'])
        lines = ['/* Generated from the cartridge profile; do not edit. */',
                 '#ifndef CFW_CARTRIDGE_TARGET_H', '#define CFW_CARTRIDGE_TARGET_H']
        for key, value in defines.items():
            if key.endswith('_kinds'):
                value = sum(1 << kind for kind in value)
            rendered = ('{' + ', '.join(f'{item}u' for item in (value or [0])) + '}'
                        if isinstance(value, list) else f'{value:#x}u')
            lines.append(f'#define CFW_CHIP_{key.upper()} {rendered}')
        for name in HOOK_SYMBOLS:
            address, expected, replay = self.hooks[name]
            assembly = replay + ['ldr.w pc, 1f', '.balign 4', f'1: .word {(address + len(expected)) | 1:#x}']
            lines += [f'__attribute__((naked)) static void native_chip_{name}({PROTOTYPES[name]})',
                      '{', '    __asm__ volatile(' + json.dumps('\n'.join(assembly) + '\n') + ');', '}']
        lines.append('#endif')
        Path(destination).write_text('\n'.join(lines) + '\n')

    def verify_replays(self, payload, payload_base, symbol):
        for name, (address, expected, _) in self.hooks.items():
            offset = (symbol('native_chip_' + name) & ~1) - payload_base
            if offset < 0 or payload[offset:offset + len(expected)] != expected:
                raise ValueError(f'Compiled {name} replay differs from guarded original instructions')
            end = offset + len(expected)
            continuation = thumb_jump(payload_base + end, (address + len(expected)) | 1)
            if payload[end:end + len(continuation)] != continuation:
                raise ValueError(f'Compiled {name} replay must immediately resume after guarded instructions')

    def patches(self, application, entries, payload_start, payload_end):
        self.verify_source(application)
        if set(entries) != set(HOOK_SYMBOLS):
            raise ValueError('All three cartridge hooks are required')
        if not self.base + len(application) <= payload_start < payload_end <= self.limit:
            raise ValueError('Invalid appended cartridge payload bounds')
        changes = []
        for name in HOOK_SYMBOLS:
            address, expected, _ = self.hooks[name]
            entry = number(entries[name])
            if not entry & 1 or not payload_start <= (entry & ~1) < payload_end:
                raise ValueError('Cartridge entry must be Thumb code inside the appended payload')
            changes.append((address, expected, thumb_jump(address, entry)))
        return changes


def load_profile(path):
    return CartridgeProfile(json.loads(Path(path).read_text()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('profile', type=Path)
    parser.add_argument('application', type=Path, help='Exact extracted original application')
    parser.add_argument('output', type=Path, help='New output directory')
    args = parser.parse_args()
    profile = load_profile(args.profile)
    profile.verify_source(args.application.read_bytes())
    args.output.mkdir(parents=True, exist_ok=False)
    profile.write_header(args.output / 'cartridge_target.h')
    print('Verified original application; generated cartridge_target.h. No device access.')


if __name__ == '__main__':
    main()
