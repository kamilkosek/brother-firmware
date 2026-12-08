# Validation and limitations

Hardware results apply to the exact recorded candidates. CI checks new builds
offline; it does not establish installation, physical persistence or printing.

## Hardware coverage

| Area | MFC-J5720DW R | MFC-J5730DW ZA |
| --- | --- | --- |
| Current published build | English rebuild not hardware-tested | Portable build: installation, boot and retained readings/rule revision verified |
| Calibration and printing | Original German implementation reported working | Selected-color saves, confirmed restart retention and printed consumption on reference builds |
| Web cleaning | Not implemented | Normal / Black completed; replay rejected |
| Other eight cleaning choices | Not implemented | Offline tests only |
| Spent/refilled cartridge lifecycle | Not established | Reinsertion, displayed 0%, later depletion and long-term operation untested |
| Recovery | No recovery validated here | Exact original ZA via maintenance USB; public CLI refactor tested with mocks |

The [J5730DW investigation](mfc-j5730dw-investigation.md#hardware-validation-on-2026-12-07)
identifies tested candidates and observations. The
[portable release](mfc-j5730dw-investigation.md#portable-cartridge-release) did not
receive a fresh print, cleaning or reinsertion test during its installation.

## Offline coverage

| Layer | Checks | Excluded |
| --- | --- | --- |
| Source and host C tests | Parsing, counter math, request guards, synthetic framing and negative cases | Native device behavior |
| Compiled payload/native emulation | All colors, normal/near transitions, stale/busy/fault rejection, storage failures, rollback, locks and replay | Real buses, pumps, OS scheduling and all concurrent tasks |
| Package checks | Exact source, hooks, bounds, checksums, unchanged sections and candidate/report hashes | Physical flash write/readback |
| ZA startup/receiver emulation | Selected native copy/zero/protection steps and receiver gates | Complete boot, lower flash entry and recovery |

R emulation mocks native calls, storage, resources and ADC; its simulated
persistence reloads a new emulated instance and does not boot Brother firmware.
ZA tests execute selected original callers and drivers with OS/physical I/O
mocks. The synthetic cartridge profile tests demonstrate reuse with another
layout, not compatibility with another printer.

Run [build checks](building.md#source-tests) from a clean source tree. Exact-image
integration tests are skipped when their private inputs are absent.

## Remaining coverage

- Physical storage and durability for the English J5720DW rebuild.
- Full low/empty state transitions, reinsertion and later depletion.
- All interactions with printing, maintenance, cancellation and sensor tasks.
- Interrupted transfers, arbitrary power loss and untested recovery states.

A completed upload is not flash readback. HTTP recovery alone is not proof of a
restart; use physical confirmation or an independent boot marker such as reset
uptime. Compare saved revisions as well as values. Runtime rollback does not make
multi-field writes power-loss atomic.
