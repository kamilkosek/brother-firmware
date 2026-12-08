#!/usr/bin/env python3
"""Build a guarded ZA diagnostic container for offline validation."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess

from extract_bh17 import inspect, SOURCE_SHA256
from bh17_layout import APPLICATION_LIMIT, rebuild_rom0
from repack_bh17 import build_candidate
from bh17_patches import counter_empty_patch, suppress_counter_empty, calibration_patches
from bh17_patches import CARTRIDGE_PROFILE, CARTRIDGE_PROFILE_PATH
from cartridge_profile import HOOK_SYMBOLS

ROOT = Path(__file__).resolve().parents[1]
RO_BASE = 0x40433E00
RO_SIZE = 24043740
PAYLOAD_BASE = (RO_BASE + RO_SIZE + 255) & ~255
HOOK = 0x419E7C14
ORIGINAL_ENTRY = 0x40E5EDC3
COLORS = ('black', 'yellow', 'cyan', 'magenta')


def color_mask(value):
    if value == 'all':
        return 15
    if value == 'none':
        return 0
    selected = value.split(',')
    if len(selected) != len(set(selected)) or any(color not in COLORS for color in selected):
        raise argparse.ArgumentTypeError('Use all, none, or unique comma-separated black,yellow,cyan,magenta')
    return sum(1 << COLORS.index(color) for color in selected)


def read_payload(raw):
    if raw[:7] != b'\x7fELF\x01\x01\x01' or struct.unpack_from('<HH', raw, 16) != (2, 40):
        raise ValueError('Expected executable ARM ELF32 little-endian')
    entry, phoff = struct.unpack_from('<II', raw, 24)
    flags = struct.unpack_from('<I', raw, 36)[0]
    phsize, phcount = struct.unpack_from('<HH', raw, 42)
    if not entry & 1 or flags & 0x00800400 or phsize != 32:
        raise ValueError('Expected Thumb entry and soft-float little-endian code')
    if phcount != 1 or phoff + 32 > len(raw):
        raise ValueError('Expected one bounded payload segment')
    kind, offset, address, physical, size, memory, permissions, alignment = struct.unpack_from('<8I', raw, phoff)
    if (kind != 1 or address != PAYLOAD_BASE or physical != address or size != memory or
            permissions != 5 or not 0 < size <= 65536 or offset + size > len(raw) or
            not address <= (entry & ~1) < address + size):
        raise ValueError('Unexpected payload memory layout')
    return raw[offset:offset + size], entry


def function_symbol(raw, name):
    read_payload(raw)
    offset = struct.unpack_from('<I', raw, 32)[0]
    size, count = struct.unpack_from('<HH', raw, 46)
    if size != 40 or offset + size * count > len(raw):
        raise ValueError('Invalid ELF section table')
    sections = [struct.unpack_from('<10I', raw, offset + size * i) for i in range(count)]
    matches = []
    for section in sections:
        if section[1] != 2:
            continue
        if section[9] != 16 or section[6] >= count or section[4] + section[5] > len(raw):
            raise ValueError('Invalid ELF symbols')
        strings = sections[section[6]]
        names = raw[strings[4]:strings[4] + strings[5]]
        for pos in range(section[4], section[4] + section[5], 16):
            index, value, _, info, _, target = struct.unpack_from('<IIIBBH', raw, pos)
            if names[index:].split(b'\0', 1)[0] == name.encode() and info & 15 == 2 and target:
                matches.append(value)
    if len(matches) != 1:
        raise ValueError(f'Expected one defined ELF function {name}')
    return matches[0]


def build(source, output, zig, *, counter_empty=False, calibration=False,
          count_based_low_mask=None, continue_empty_mask=None):
    if not calibration and (count_based_low_mask is not None or continue_empty_mask is not None):
        raise ValueError('Per-color policies require --calibration')
    for mask in (count_based_low_mask, continue_empty_mask):
        if mask is not None and (type(mask) is not int or not 0 <= mask <= 15):
            raise ValueError('Expected a four-color policy mask')
    count_based_low_mask = 15 if count_based_low_mask is None else count_based_low_mask
    continue_empty_mask = 15 if continue_empty_mask is None else continue_empty_mask
    source_bytes = source.read_bytes()
    sections, original = inspect(source_bytes)
    ro = sections['ZlibRo']
    if len(ro) != RO_SIZE or ro[HOOK - RO_BASE:HOOK - RO_BASE + 4] != struct.pack('<I', ORIGINAL_ENTRY):
        raise ValueError('Unexpected ZA status route binding')
    route = struct.unpack_from('<III', ro, HOOK - RO_BASE - 8)
    if route != (0x41B13B7F, 2, ORIGINAL_ENTRY):
        raise ValueError('Unexpected ZA status route descriptor')
    if output.exists():
        raise FileExistsError('Output directory must be new')
    output.mkdir(parents=True)
    entry_name = 'bh17_control_page' if calibration else 'bh17_diagnostic_page'
    profile = ROOT / 'patches/mfc-j5730dw-za'
    sources = [profile / 'diagnostic.c']
    if calibration:
        counter_empty = continue_empty_mask != 0
        sources = [profile / name for name in ('control.c', 'backend.c', 'eeprom.c', 'resources.c', 'sensor.c',
                                               'policies.c', 'policy_request.c', 'maintenance.c', 'chip.c')]
        sources += [ROOT / 'patches/common' / name for name in ('web_request.c', 'native_level_model.c', 'cartridge.c')]
        CARTRIDGE_PROFILE.verify_source(ro)
        CARTRIDGE_PROFILE.write_header(output / 'cartridge_target.h')
    linker = output / 'diagnostic.ld'
    linker.write_text(f'''ENTRY({entry_name})
PHDRS {{ payload PT_LOAD FLAGS(5); }}
SECTIONS {{
  . = {PAYLOAD_BASE:#x};
  .text : {{ *(.text*) *(.rodata*) }} :payload
  .data : {{ *(.data*) *(.bss*) *(COMMON) }} :payload
  ASSERT(SIZEOF(.data) == 0, "Writable payload state is forbidden")
  /DISCARD/ : {{ *(.ARM.exidx*) *(.ARM.extab*) *(.comment*) *(.note*) }}
}}
''')
    elf = output / 'diagnostic.elf'
    command = [str(zig), 'cc', '-target', 'thumb-freestanding-eabi',
               '-mcpu=generic+v7a-neon-vfp2-vfp3-vfp4',
               '-mthumb', '-mfloat-abi=soft', '-ffreestanding', '-fno-builtin',
               '-fno-stack-protector', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables',
               '-Wall', '-Wextra', '-Werror', '-Oz', '-nostdlib', '-Wl,-T,' + str(linker),
               '-Wl,--entry=' + entry_name, '-I', str(ROOT / 'patches/common'), '-I', str(profile), '-I', str(output)]
    if calibration:
        command += ['-g', '-Wl,-u,cfw_count_based_sensor', '-Wl,-u,bh17_counter_flags',
                    f'-DBH17_COUNT_BASED_LOW_MASK={count_based_low_mask}u',
                    f'-DBH17_CONTINUE_EMPTY_MASK={continue_empty_mask}u']
        command += ['-Wl,-u,' + symbol for symbol in HOOK_SYMBOLS.values()]
    command += [str(path) for path in sources] + ['-o', str(elf)]
    environment = dict(os.environ, ZIG_GLOBAL_CACHE_DIR=str(output / 'zig-global'),
                       ZIG_LOCAL_CACHE_DIR=str(output / 'zig-local'))
    subprocess.run(command, check=True, env=environment)
    payload, entry = read_payload(elf.read_bytes())
    if PAYLOAD_BASE + len(payload) > min(APPLICATION_LIMIT, original['section_table']['ZlibRwDstAdr']):
        raise ValueError('Payload overlaps startup or initialized writable memory')
    changes = []
    if calibration:
        symbol = lambda name: function_symbol(elf.read_bytes(), name)
        CARTRIDGE_PROFILE.verify_replays(payload, PAYLOAD_BASE, symbol)
        changed, changes = calibration_patches(
            ro, function_symbol(elf.read_bytes(), 'cfw_count_based_sensor'), continue_empty_mask,
            rules_entry=function_symbol(elf.read_bytes(), 'bh17_counter_flags'),
            chip_entries={name: symbol(entry) for name, entry in HOOK_SYMBOLS.items()},
            payload_bounds=(PAYLOAD_BASE, PAYLOAD_BASE + len(payload)))
        patched = bytearray(changed)
    elif counter_empty:
        patched = bytearray(suppress_counter_empty(ro))
        changes = [counter_empty_patch()]
    else:
        patched = bytearray(ro)
    patched.extend(bytes(PAYLOAD_BASE - RO_BASE - len(ro)))
    patched.extend(payload)
    patched[HOOK - RO_BASE:HOOK - RO_BASE + 4] = struct.pack('<I', entry)
    restored = bytearray(patched[:len(ro)])
    restored[HOOK - RO_BASE:HOOK - RO_BASE + 4] = struct.pack('<I', ORIGINAL_ENTRY)
    for address, before, _ in changes:
        restored[address - RO_BASE:address - RO_BASE + len(before)] = before
    if restored != ro:
        raise ValueError('Unintended original application change')
    fragments, layout_report = rebuild_rom0(source_bytes, bytes(patched), preserve_stream_offsets=True)
    (output / 'patched-ZlibRo.bin').write_bytes(patched)
    for name, raw in fragments.items():
        (output / (name + '.bin')).write_bytes(raw)
    (output / 'layout.json').write_text(json.dumps(layout_report, indent=2) + '\n')
    candidate, container_report = build_candidate(source_bytes, bytes(patched))
    (output / 'experimental-firmware.bin').write_bytes(candidate)
    (output / 'container.json').write_text(json.dumps(container_report, indent=2) + '\n')
    source_inputs = sources + [profile / 'panel.h']
    if calibration:
        source_inputs = sources + sorted(profile.glob('*.h')) + sorted((ROOT / 'patches/common').glob('*.h'))
        source_inputs += [CARTRIDGE_PROFILE_PATH, ROOT / 'tools/cartridge_profile.py']
    manifest = {
        'profile_id': 'mfc-j5730dw-za-research', 'source_sha256': SOURCE_SHA256,
        'source_firmware': 'ZA2509120535', 'firmware_image': True, 'flashable': False,
        'upload_enabled': False, 'status': 'experimental-offline-container',
        'candidate_filename': 'experimental-firmware.bin',
        'candidate_sha256': container_report['candidate_sha256'],
        'candidate_size': container_report['candidate_size'],
        'manufacturer_signature_present': False,
        'feature': 'authenticated-read-only-native-counter-diagnostics',
        'counter_empty_suppression': counter_empty,
        'counter_calibration': calibration,
        'hook': HOOK, 'before': ORIGINAL_ENTRY, 'entry': entry,
        'payload_address': PAYLOAD_BASE, 'payload_size': len(payload),
        'payload_sha256': hashlib.sha256(payload).hexdigest(),
        'application_sha256': hashlib.sha256(patched).hexdigest(),
        'original_application_size': len(ro), 'application_size': len(patched),
        'rom0_layout': layout_report['layout'],
        'rom0_frames_sha256': layout_report['frames_sha256'],
        'source_code_sha256': hashlib.sha256(b''.join(path.read_bytes() for path in source_inputs)).hexdigest(),
        'source_files': {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest() for path in source_inputs},
        'instruction_patches': [{'address': address, 'before': before.hex(), 'after': after.hex()}
                                for address, before, after in changes],
        'limitations': [
            'Complete legacy container; acceptance by installed Y or a recovery loader is unverified',
            'Layout bounds do not establish boot-loader capacity or usable RAM allocation',
            'Counter samples outside a save are not an atomic snapshot',
            'This builder performs offline checks; exact hardware-tested candidates are recorded in the target profile; installed Y and recovery remain unverified',
        ],
    }
    if counter_empty and not calibration:
        address, before, after = counter_empty_patch(continue_empty_mask)
        manifest['feature'] = 'counter-empty-suppression-with-read-only-diagnostics'
        manifest['counter_policy_patch'] = {'address': address, 'before': before.hex(), 'after': after.hex()}
        manifest['limitations'].append(
            'Counter-derived EMPTY is suppressed for the selected colors; physical ink must be checked by the operator')
    if calibration:
        manifest['cartridge_profile'] = str(CARTRIDGE_PROFILE_PATH.relative_to(ROOT))
        manifest['feature'] = 'authenticated-ink-control-with-persistent-policies-and-head-cleaning'
        manifest['legacy_update_restart'] = 'Manual restart; original ZA receiver completion is unchanged'
        manifest['maintenance'] = {
            'jobs': 'Normal / Strong / Strongest for All / Black / Colors',
            'dispatcher': 'original-native-PJL-maintenance-queue',
            'token_address': 0x41c00d9c,
            'service_modes': '68 standard and 36 special ZA entries with panel instructions; no remote service-mode dispatch',
        }
        manifest['ink_policies'] = {
            'configuration': 'native-two-file-storage-with-build-time-defaults',
            'cache_address': 0x41c00d88,
            'cache_size': 20,
            'files': ['A:\\inkrule0.dat', 'A:\\inkrule1.dat'],
            'count_based_low_mask': count_based_low_mask,
            'continue_empty_mask': continue_empty_mask,
            'chip_counter_empty': 'Follows each color\'s Continue / Native stop rule',
            'chip_remaining_floor': CARTRIDGE_PROFILE.protocol['minimum_remaining'],
            'chip_reply_fallback': {
                'statuses': CARTRIDGE_PROFILE.protocol['fallback_statuses'],
                'counter_status': CARTRIDGE_PROFILE.protocol['counter_status'],
                'reply_kinds': CARTRIDGE_PROFILE.protocol['active_kinds'],
                'original_observations_preserved': True,
            },
            'colors': {color: {
                'low_ink_source': 'counter' if count_based_low_mask & (1 << i) else 'native',
                'calculated_empty': 'continue' if continue_empty_mask & (1 << i) else 'native',
            } for i, color in enumerate(COLORS)},
        }
        manifest['limitations'] += [
            'Normal/Black native PJL and web cleaning have hardware evidence for recorded builds; other cleaning choices have only offline validation',
            'A new candidate does not inherit hardware validation from a different candidate hash',
            'Chip-counter exhaustion bypass and profile-selected reply fallback require separate cartridge hardware validation; other chip errors remain native',
            'Live policies use native flash files; retention was tested on recorded builds, not automatically on each new build',
            'Native printer operation reservation covers examined clients; autonomous maintenance and interrupt paths are not proven excluded',
            'EEPROM writes are not power-loss atomic; real persistence and recovery require hardware validation',
            'Compiled backend tests do not establish full concurrent task behavior or real-time sensor performance',
            'A manual restart is required after the legacy update; transfer completion alone does not prove flashing is finished',
        ]
    else:
        manifest['limitations'] += ['No POST calibration, persistent writer or modified near-sensor source',
                                    'Native diagnostic counter wrappers can discard storage-driver errors']
    (output / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--zig', type=Path)
    parser.add_argument('--suppress-counter-empty', action='store_true',
                        help='Apply the original project\'s counter EMPTY policy to exact ZA')
    parser.add_argument('--calibration', action='store_true',
                        help='Build the experimental per-color writer and count-based sensor policy')
    parser.add_argument('--count-based-low-colors', type=color_mask,
                        help='With --calibration: all (default), none, or comma-separated color names')
    parser.add_argument('--continue-empty-colors', type=color_mask,
                        help='With --calibration: all (default), none, or comma-separated color names')
    args = parser.parse_args()
    if not args.calibration and (args.count_based_low_colors is not None or args.continue_empty_colors is not None):
        parser.error('Per-color policies require --calibration')
    zig = args.zig or shutil.which('zig')
    if not zig:
        import ziglang
        zig = Path(ziglang.__file__).parent / 'zig'
    print(json.dumps(build(args.source, args.output.resolve(), zig,
                           counter_empty=args.suppress_counter_empty, calibration=args.calibration,
                           count_based_low_mask=args.count_based_low_colors,
                           continue_empty_mask=args.continue_empty_colors), indent=2))


if __name__ == '__main__':
    main()
