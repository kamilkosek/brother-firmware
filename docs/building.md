# Build and test

Both builders run offline and accept only their exact original firmware.
For ready-made packages, use [Releases](https://github.com/TA2k/brother-firmware/releases).

## Requirements

Use [uv](https://docs.astral.sh/uv/getting-started/installation/), Python 3.12,
a host C compiler (`cc`) and GNU binutils (`nm`). Linux is the tested build
workflow. Standard-library tools support Python 3.10+; other versions may need
to compile dependencies from source.

Select Python 3.12 for the commands in this guide:

```sh
export UV_PYTHON=3.12
```

The commands below load pinned Zig **0.13.0** and Unicorn **2.1.2** from
`requirements-dev.txt`. Nothing is installed on the printer. The R builder
finds Zig on PATH or in the `ziglang` package; `--zig /path/to/zig` overrides it.

## Original images

| Target | Local input | Required SHA-256 |
| --- | --- | --- |
| [J5720DW R, SPEC 0003](https://update-akamai.brother.co.jp/CS/LZ5014_R.djf) | `inputs/LZ5014_R.djf` | `e57db7c645a5add6cfe5a486ad7755de154870cd4f228b63ce4ca7addb822eca` |
| [J5730DW ZA, SPEC 0103](https://update-akamai.brother.co.jp/CS/D0061H_ZA.djf) | `inputs/mfc-j5730dw/D0061H_ZA.djf` | `ae372126058fa9a51fb2fc132f408126bd811c8bf33ae1fa4788ad1f5c03e5ed` |

Supply unmodified originals; a previously patched image is not a valid input.
Keep them private. The [release workflows](firmware-releases.md) download these
pinned sources from Brother, also linked in the table. Save downloads at the
listed paths and compare `shasum -a 256 PATH_TO_ORIGINAL` with the required hash.
Source availability is not guaranteed.

## Source tests

Run from the repository root:

```sh
uv run --no-project --with-requirements requirements-dev.txt \
  -m unittest discover -s tests -v
uv run --no-project tools/verify_components.py
```

Source-only tests need no printer or original firmware. Private-image tests are
skipped unless their exact inputs are provided. `BROTHER_FIRMWARE_DIR` enables
J5720DW R tests; comparison tests additionally need the original P image:

```sh
BROTHER_FIRMWARE_DIR=/path/to/private/firmware \
  uv run --no-project --with-requirements requirements-dev.txt \
  -m unittest discover -s tests -v
```

## MFC-J5720DW R

Use the exact installed version reported by the printer for the upload guard.
This example assumes original R; a custom build might instead report a suffix
such as `R2401191337:39B9`. That changes the guard, not the required source.

```sh
uv run --no-project --with-requirements requirements-dev.txt tools/build_firmware.py \
  --source inputs/LZ5014_R.djf \
  --installed-firmware R2401191337:F58C \
  --output build/control
uv run --no-project --with-requirements requirements-dev.txt tools/emulate_firmware.py \
  --directory build/control --report build/control/emulation-verification.json
```

Output includes `firmware.bin`, `manifest.json`, `control-payload.elf` and linker
metadata. Use `candidate_firmware` and the hash from this manifest; changes to
UI strings can change the firmware checksum suffix.

The builder guards hooks, framing, lengths, flash bounds, checksums and legacy
CRC. Re-extraction verifies the complete ROM0 and unchanged RW/ROM1. See the
[container format](firmware-format.md) for the signature and legacy-path limits.

## MFC-J5730DW ZA

Use a new output directory and new report paths:

```sh
uv run --no-project --with-requirements requirements-dev.txt \
  tools/build_bh17_diagnostic.py inputs/mfc-j5730dw/D0061H_ZA.djf \
  build/j5730dw-za --calibration
BROTHER_BH17_IMAGE=inputs/mfc-j5730dw/D0061H_ZA.djf \
BROTHER_BH17_CONTROL_DIR=build/j5730dw-za \
  uv run --no-project --with-requirements requirements-dev.txt \
  -m unittest discover -s tests -v
uv run --no-project --with-requirements requirements-dev.txt \
  tools/emulate_bh17_startup.py inputs/mfc-j5730dw/D0061H_ZA.djf \
  build/j5730dw-za/patched-ZlibRo.bin --report build/j5730dw-za/startup.json
uv run --no-project --with-requirements requirements-dev.txt \
  tools/emulate_bh17_update.py inputs/mfc-j5730dw/D0061H_ZA.djf \
  build/j5730dw-za/experimental-firmware.bin build/j5730dw-za/patched-ZlibRo.bin \
  --report build/j5730dw-za/update.json
```

Output includes `experimental-firmware.bin`, `manifest.json` and inspection
artifacts. The builder preserves compressed-stream positions, RW data and the
fixed second program. Reports must match the exact source, application and
candidate hashes before uploading.

`--count-based-low-colors` and `--continue-empty-colors` each accept `all`, `none`,
or unique comma-separated `black,yellow,cyan,magenta`. Defaults are `all` for both;
valid saved rules override those defaults. Omit `--calibration` for the separate
read-only diagnostic build described in the [investigation](mfc-j5730dw-investigation.md#read-only-diagnostic-container).

## Install or publish

Follow the model-specific [installation procedure](installation.md). Builders
never upload automatically. Offline checks and hardware validation have separate
[coverage](validation.md).

To package a release through GitHub Actions, use the [release guide](firmware-releases.md).
Keep generated firmware, original images, reports and local previews out of Git.
