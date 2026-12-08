# Firmware patch source

This directory contains the project's firmware additions and exact-target
bindings. Local builds unpack a separately obtained Brother image; release
workflows download it first. Original images and extracted files stay under
ignored `inputs/`, `build/` or private `analysis/` directories and are not committed.

| Directory | Contents |
| --- | --- |
| [common](common/) | Reusable cartridge policy, request validation, counter math and backend interface |
| [mfc-j5720dw-r](mfc-j5720dw-r/) | J5720DW native backend, web panel, source identity and legacy download metadata |
| [mfc-j5730dw-za](mfc-j5730dw-za/) | J5730DW backend, storage, rules, web panel, cleaning and cartridge bindings |

The C files compile into the added code that runs on the printer. Target profiles
also contain recovered addresses and short original instruction sequences used
to validate patch locations and preserve overwritten instructions. They are not
complete firmware images or decompiler exports.

[Build instructions](../docs/building.md) explain how the Python tools combine the
compiled patch with the original image. Each build compiles the selected model's
files plus the `common/` files it uses. The read-only diagnostic build is separate
from the normal Ink Control build; files under `tests/` are not included in either
firmware.

For another target, follow the [porting guide](../docs/porting-with-llm.md).
See [licensing scope](../docs/licensing.md) for the distinction between project
source and manufacturer content in generated firmware packages.
