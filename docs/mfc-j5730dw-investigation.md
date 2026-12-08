# MFC-J5730DW port investigation

Technical evidence for **ZA2509120535, SPEC 0103**. For device operation, use
[installation and recovery](installation.md) and [Ink Control options](ink-control-options.md).
For build commands, see [building](building.md); for reusable methods and Ghidra,
see [porting](porting-with-llm.md).

The port implements calibration, persistent per-color rules, cartridge policies
and native cleaning controls. The [validation guide](validation.md) separates
hardware results from offline coverage. Addresses below apply only to the exact
ZA image, not to the installed Y predecessor or another Brother model.

## Target and original firmware

Brother returned the ZA source below for a query identifying `MFC-J5730DW`,
SPEC `0103`, originally running `MAIN Y2305151925`. ZA is a newer update, not a
backup of that installed Y image. The original Y image has not been obtained.

| Property | Verified value |
| --- | --- |
| Original source | <https://update-akamai.brother.co.jp/CS/D0061H_ZA.djf> |
| Size | 27,897,471 bytes |
| SHA-256 | `ae372126058fa9a51fb2fc132f408126bd811c8bf33ae1fa4788ad1f5c03e5ed` |
| Model code in package | `8CH-215-001` |
| Internal program label | `MFC-J563USA` |
| Flash start / ROM1 start | `0xe0060000` / `0xe0c10000` |
| Signature | Version 1, RSA-2048 PKCS#1 v1.5 / SHA-256 |

The association with J5730DW comes from Brother's response to the exact model and
SPEC query. Internal program names and lists of product strings alone do not
establish compatibility.

`D0061H_Y.djf` returned HTTP 404. A candidate named `D0061G_Y.djf` was available,
but has model code `8CH-213-001`, internal label `MFC-J533USA`, different flash/RAM
layout and footer timestamp `2509120759`. It is not established as compatible and
does not match the installed timestamp `2305151925`. It is excluded from the new
extractor. The installed Y original has not been obtained.

## Reproducible offline extraction

Keep the original image under the ignored `inputs/` directory. Run:

```sh
uv run --no-project tools/extract_bh17.py \
  inputs/mfc-j5730dw/D0061H_ZA.djf build/j5730dw-za-analysis
```

The output directory must be new. The tool rejects every other source SHA-256
before producing output. It performs no network operations. Outputs are analysis
sections and a manifest; they are not an update package.

The tool verifies the outer lengths and trailer, embedded-key signature, flash
header complements, 2,990 absolute-address frames and their chained checksums,
the final footer address, ROM1 length/checksum, the named little-endian section
table, and three bounded zlib streams. Re-encoding the parsed frames reproduces
the original package byte-for-byte while preserving opaque regions and original
compressed bytes. This is not an independently implemented firmware repacker.

| Extracted section | Bytes | Declared load address |
| --- | ---: | --- |
| PageTable | 33,792 | `0xe0060000` |
| KernelRo | 212,368 | `0x40400000` |
| ZlibRo | 24,043,740 | `0x40433e00` |
| ZlibRw | 796 | `0x41c00e00` |
| Zlib2Rw | 1,311,164 | `0x4282c400` |

The two RW streams follow the compressed RO stream in the package. Their table
source addresses describe separate flash locations and cannot be used as direct
offsets into the compacted package. ROM0's final 27-byte frame follows an address
gap; concatenating it with the preceding bytes does not produce a contiguous
flash image. The extractor saves it separately.

The ROM0 footer checksum matches the sum of bytes across the complete
ROM0 flash range, excluding the final two checksum bytes and treating gaps as
erased `0xff` bytes, modulo 65536. This relationship was checked on both original
V and ZA images; the extractor's exact-source guard still accepts only ZA.

`UpdRom1Offset` is checked relative to the update stream at signed-body offset
`0x44`; that stream includes an opaque 23-byte prologue before the printable
BH17 header. `UpdProgramFileSize` matches the last-byte offset from that same
stream origin. ROM1 is independently located from the validated frame boundary
and checked against its own length and checksum. ROM1 resource-table internals
and boot-time verification remain undecoded. OpenSSL independently verified the
signature using the same embedded key;
neither check establishes trust in an independently sourced manufacturer key.

## Static code evidence

The extracted application loads at `0x40433e00`.

| Location | Observation | Limit |
| --- | --- | --- |
| `0x40433e00` | ARM little-endian entry decodes to register setup and CP15 operations | Exact processor/core and complete ABI not established |
| `0x40892ad0` | `T-Kernel/OS SVC in execution` string | Identifies a T-Kernel component, not an exact OS release |
| `0x40748e74` | Thumb-2 function checks signature marker/version, hashes a buffer and accepts only a successful cryptographic verification result | This routine alone does not cover every update transport |
| `0x4060b5f0` | Direct call to that function; failure reaches `Security download failed` and an error exit | Reachability on the live device and alternative paths unverified |
| `0x404d39e8` | `judge_inksouchi_near_refill() START` | String lead only; not a recovered counter API |
| `0x404d51a4` | `set_ink_empty_ninsyo` diagnostic text | Cartridge authentication/fault handling must be separated from consumption counters |

The existing ARMv5TE/Thumb-1 big-endian payload cannot be reused as a binary.
The observed signature-checking path also prevents assuming the J5720DW legacy
upload method works here. This is not proof that every J5730DW update route
requires signatures, or that no custom firmware is possible.

### Additional offline update-path evidence

A second ZA path reaches the flash entry through
`4057154a -> 4060a64a -> 4060a58c -> 4044003e`. The local checker `4060a58c`
validates receive-buffer state, a reflected `0x8408` CRC and the model code.
Its prefix classifier and initial model tables have been recovered. A TFTP
receive routine calls the shared stream writer and close handler leading to
this receiver. The later successful diagnostic boot establishes that a modified
container can be installed through TFTP on the tested device.

An exact-source Unicorn test executes the actual ZA CRC and model routines.
Both the original body and a body with one changed payload byte and a repaired
CRC reach a stop hook at `4044003e`, before that entry executes. A corrupt CRC,
foreign model, null buffer, empty buffer and receive-error flag are rejected.
The last three cases assert distinct native diagnostic codes. Four isolated
model cases also pass, for eleven cases in total. The known RSA entry is
monitored and was not called by the gate body and executed callees in these
runs; checks inside stubbed routines are outside that observation.

The test supplies the receive buffer directly and stubs device-preparation and
logging calls and skips the backup-preparation branch. It does not cover the
receive lifecycle, the lower flash parser, boot checks, recovery or the Y receiver. TFTP hardware boot is separate evidence; this harness
alone does not establish installation or recovery.

## Verification performed

[Build and test commands](building.md#mfc-j5730dw-za) run the source, compiled
payload, native integration, startup and receiver checks. Private-image tests
require their exact originals.

Extractor tests cover frame gaps/overlap, truncation, modified data, checksums,
section bounds, zlib framing and source guards. Exact-ZA tests add application
hash and signature checks. Driver tests execute selected native instructions
with OS and physical buses mocked. See [coverage limits](validation.md).

## Read-only diagnostic container

Without `--calibration`, the builder adds a read-only panel to the native status
page. It guards the route descriptor and replaces callback `0x419e7c14`, preserving
the page wrapper and original renderer. Native login and GET are required before
reading per-color total usage, usage since low and percentage; there is no POST
calibration or counter writer.

```sh
uv run --no-project --with-requirements requirements-dev.txt \
  tools/build_bh17_diagnostic.py inputs/mfc-j5730dw/D0061H_ZA.djf build/za-diagnostic
uv run --no-project --with-requirements requirements-dev.txt \
  tools/emulate_bh17_diagnostic.py build/za-diagnostic/diagnostic.elf \
  --report build/za-diagnostic/emulation.json
```

Use new output/report paths. Compilation uses little-endian Thumb, software float
and disabled NEON/VFP. The linker rejects writable payload state. Code must end
before `0x41c00000`, where startup writes data, and before initialized RW.

Repacking preserves frame addresses/sizes, RW data, ROM1 and the fixed second
program. The complete `experimental-firmware.bin` uses the recovered 47-byte
legacy prefix and corrected CRC, without a manufacturer signature. Manifests
record the package and payload identities; their conservative `flashable` and
`upload_enabled` flags do not substitute for hardware results.

RW table sources (`0xe1800100`, `0xe1800420`) differ from the actual compressed
length prefixes (`0xe0b45f2a`, `0xe0b45fa7`). Both are preserved. Smaller RO streams
are padded with valid nonfinal empty DEFLATE blocks to the original compressed
byte count, then decompressed and checked again. If no tested compression setting
fits, the build fails instead of moving RW.

Payload emulation covers color/counter boundaries, login/method checks and output
failures, with writes restricted to the stack. The original renderer and APIs
are mocked. The native page wrapper discards renderer return values, so a payload
failure does not establish an HTTP error response. Counter samples are not atomic.

Before any diagnostic installation, also run the startup and receiver emulators
from the [build guide](building.md#mfc-j5730dw-za), substituting the diagnostic
output directory. The two commands above alone are not installation validation.

The startup harness executes copy/zero and protection setup from `0x40433e4c`
through `0x40434008`. It injects decompressed sections and stubs a memory-controller
helper; later boot remains outside the harness. The receiver harness executes
initialization, fragmented parsing, close and CRC/model gates, stopping before
flash entry. Allocation, device preparation and cleanup are stubbed, and backup
preparation is skipped. Neither harness tests physical flashing.

## Experimental calibration container

The [calibration build](building.md#mfc-j5730dw-za) reuses
`patches/common/native_level_model.c`, the level parser and `patches/common/web_request.c`. The ZA backend
reserves printer resources, rejects stale/faulted state, derives one color's total
and sensor counters, writes/verifies physical storage, then publishes coherent
RAM/pending state in a short dispatch-disabled section. Errors trigger verified
restoration; uncertain restoration or unlock has a distinct result.

Forms use native login and same-origin POST on `/general/status.html`. Calibration
and rule saves are separate. The panel contains no CSS, JavaScript or external
assets; standalone previews are not build inputs. Rendering tests enforce a
16 KiB panel ceiling.

The sensor hook can derive low-ink state from total consumption; `0x404d30dc`
suppresses calculated EMPTY. The original wrapper is compared over all 256 input
values with logging enabled/disabled. Raw optical samples remain available.
Cartridge faults are separate except for the [cartridge policy](#chip-remaining-counter).
All color masks, thresholds and mixed defaults are tested. Valid saved settings
override build defaults.

Operation type 1 reserves resources 2 and 4. Native resource-manager emulation
covers representative print and maintenance clients. The sensor hook freezes
logical state during calibration, and the backend checks RAM changes before
publication. This does not establish exclusion of every task or interrupt.

Compiled/native tests cover all colors, native percentage reads, stale/busy/fault
rejection, physical-I/O error returns and rollback. Actual bus and OS primitives
are mocked. Page-wrapper probes cover valid POST, GET, missing/expired login and
foreign Origin; earlier HTTP dispatch and live transport are outside those probes.
A manager-unlock failure reports uncertainty, including after busy reservation
or release. Persistent OS failure can retain a resource and require restart;
cleanup legality after a failed dispatch-enable is not established.

## Payload size and build bounds

Measure the compiled firmware panel and full payload, rather than a standalone
preview. Compiled rendering tests enforce a 16 KiB panel ceiling; the interface uses
no JavaScript. The build manifest records payload and
application sizes, while `layout.json` records compressed size and remaining
space. Native UI code is compiled from `control.c`; no HTML file is a build input.

The original three compressed streams are followed by 412,665 erased bytes
before the fixed second program at `0xe0c00000`. That second program is not free
padding. Complete builds preserve the original compressed-stream positions and
frame span, as well as the original RW data and fixed program.

```sh
uv run --no-project tools/bh17_layout.py \
  inputs/mfc-j5730dw/D0061H_ZA.djf --report build/za-layout.json
```

Create the report's parent directory first; an existing report is refused.
Without a replacement payload, this check requires byte-exact reconstruction
of the original ROM0 frames. Repacking rejects non-erased padding, compressed
overflow into the second program, and expanded RO overlapping startup/RW state.
An address gap alone does not establish usable RAM or loader capacity. Startup
emulation and a real boot are separate checks.

## Cartridge checks and downgrade evidence

### Chip remaining counter

Percentage calibration writes the printer's native EEPROM consumption counters,
not the cartridge chip. The separate ZA routine `0x4062f5c8` compares four
64-bit chip remaining counts at response offsets `0x20/0x28/0x30/0x38` with 5.
A valid response with a count of 0 through 5 sets that color's exhaustion bit
in the high nibble of its output byte 2. The alternate status `0x46` uses native
stored consumption thresholds instead; it is not treated as proof of exhaustion.

The shared driver dispatcher `0x4094047a` copies a 184-byte payload into an
event `0x1a5` message with an eight-byte header. Counter-update replies (kind 2)
and startup count reads (kind 5) carry the four 64-bit remaining counts at payload
offset `0x18`, becoming message offset `0x20`. `patches/common/cartridge.c` clamps each valid,
Continue-selected count below 6 to 6 before this copy. Larger counts and other
fields stay unchanged. Activation kinds 1 and 3 have different contents at those
offsets, so their counts are not modified. This changes the reported value inside
the printer, not the physical cartridge chip or the calibrated percentage.

The No Cartridge path is separate from the remaining-count comparison. Startup
decoder `0x4062f6de` turns reply `2` into the high-nibble flag in output byte 1.
Classifier `0x404d9820` combines that flag with native sensor state and can assign
class 0, propagated through `0x405ed0ce` and `0x405e950e` to the cartridge fault.
Changing the numeric remaining count alone does not change this classification.
The native driver already converts reply `2` to `0x46` in selected branches at
`0x40944ce0` and `0x409449e0`. The shared-dispatch hook applies that existing
counter-mode fallback to Continue-selected colors for reply kinds 1, 2, 3 and 5.
It also converts the observed activation reply `33` (`0x21`): the original
driver-status table at `0x41132984`, used by `0x409400e0`, maps driver result
`0x1c` to this status. Decoder `0x4062f2ce` treats it as a generic chip fault.
The internal reason for driver result `0x1c` is not established; it is not proof
of a zero counter or an authentication failure. The fallback selects existing
counter mode without treating incomplete identification fields as valid data.
Native stop, blocked settings storage, inactive replies and other error statuses
preserve the original behavior. Native sensor classification is still executed.

A 16-byte volatile cache at `0x41c00da0`, immediately after the rule state and
maintenance token, records each color's original active reply status and kind
before policy conversion. Startup clears the full extended state area. The
authenticated native page displays these original observations under Details;
an inactive `0xff` reply does not erase the last active observation.

The shared cartridge module also hooks the original count routine and the shared fault aggregator at
`0x4062ecae`. Continue clears only the selected color's exhaustion bit for native
response status `0` or `0x46`. Aggregation recomputes the corresponding old latch
before the original checks reassert any other faults. Native stop keeps the
original checks. Hooking both routines covers the count callers `0x4062f6b6`
and `0x4062f6de`, as well as activation through `0x4062f55c`, which calls the
aggregator directly. These wrappers retain alternate-status handling and clear
stale latches. All overwritten prologues are exact-byte guarded and replayed
before returning to the native body. Chip transport and writes stay native.

Startup `0x404d999c` calls the count path and then `0x404d89de`, which can restore
class 5 from stored cartridge-error bytes `0x5d1/0x5d3/0x5d2/0x5d4`. The count
wrapper clears a stored value of 1 only for a Continue-selected, physically
present color with status 0/0x46 and no other fault bits. Native reads and writes
perform the change; absent cartridges and unrelated faults retain the marker.

Native ARM tests reproduce the original 0/5/6 boundary, exercise all 16 color
masks and 64-bit counts, run the response/count/aggregation chain, and check stale
exhaustion latches. The count and aggregation wrappers preserve other statuses;
the shared dispatcher additionally converts replies `2` and `33` as described above.
Tests execute the dispatcher through its original queue call, cover each affected
reply kind and unchanged failed/inactive statuses and unrelated messages, and
feed the clamped reply through the unmodified native count check. A native
startup-decoder/classifier test reproduces class 0 before the fallback and checks
the resulting classification for all four colors and sensor-bit combinations.
Tests also execute the original boot-time fault restoration and the activation
decoder/count/aggregator chain for reply 33, including Native Stop and unchanged
activation metadata.

### Cartridge hardware results

The sequence below explains why a count floor alone was insufficient. Detailed
native bindings live in `patches/mfc-j5730dw-za/cartridge.json`; the shared module
and installer are described in the [porting guide](porting-with-llm.md#reuse-the-cartridge-patch-with-one-target-profile).

| Change | Device result | Implication |
| --- | --- | --- |
| Exhaustion-bit bypass | No Cartridge after reinsertion | Clearing the empty bit did not resolve classification |
| Central count floor | Booted; No Cartridge (C), PJL `40410` | A numeric floor alone was insufficient |
| Reply-2 counter fallback | Reinstall reached Replace Ink (C) after USB recovery | Printing was still blocked |
| Stored-fault clearing | Internal class 2/error 0, but Cannot Detect `70053`, original reply 33/kind 1 | Internal class alone did not prove working detection |
| Reply-33 fallback | Cyan calibration succeeded, Ready returned and one color page printed | Working result for the installed cartridge |

The reply-33 test used candidate SHA-256
`5f5ea2454de42599021ba418ce636d67dc53f144a602e08548cb8c0287fe0318`.
After a complete TFTP transfer and the selected three-minute/30-second power
cycle, reset uptime confirmed boot. Cyan saved at 39%; other colors and saved
rules/revision were unchanged. One page increased total/color page counts and
Cyan consumption by 39,050; the queue emptied and Ready returned. The display then
showed 38%. The original reply remained 33/kind 1, so this did not repair or rewrite
the chip. Physical print quality was not inspected. Reinsertion, displayed 0%,
later depletion and long-term operation remain untested.

### Identification and version comparison

ZA contains explicit non-genuine classification paths: `0x404d9dd8` distinguishes
chip-reported status, refill detection and decrement-counter reset, with
`CART_NONGENUINE` diagnostics. `0x404d9cde` checks a per-color low-ink count and
near-empty flags for refill detection. This is more than a text-string match,
but classification alone is not a universal printing ban.

The response processing chain through `0x4062f55c` includes status decoding,
color validation (`0x4062f266`), mask compatibility (`0x4062f210`) and checks of
additional cartridge fields against allowed table values (`0x4062ef28`). The
complete meaning of those masks and table values remains unresolved. Aggregated faults reach
`0x4062ecae`, which sets persistent `set_cart_icerr` state and per-color bits
at `0x4283598b`. `0x404d4ab2` consumes those bits to set empty state and can
persist it at logical address `0x515`. The chip response producers and their
shared dispatcher are now mapped; any cryptographic authentication protocol
remains unresolved.

The independently signature-checked V2009141632 source also contains the
non-genuine/refill/reset diagnostics. Its status decoder at `0x40620f16` has
the same 644 instruction bytes as ZA's `0x4062f2ce`, excluding intervening
literal/padding ranges. Both native routines produced identical output in
2,048 bounded emulation comparisons: all 256 status values in each of four
color slots, with output state initially zero or all ones. Other input slots
were held at `0xff`. Color validation is also byte-identical across V/ZA.
These checks do not cover response generation, other caller-selected tables,
the complete print path or Y. They establish neither a new blanket ZA ban nor
the absence of chip-specific compatibility changes elsewhere.

A [J5730DW owner report](https://www.reddit.com/r/printers/comments/1j7vpec/problem_downgrading_mfcj5730dw/)
names Y2305151925 and unrecognized third-party cartridges, but provides no
working predecessor or successful downgrade result. The reported SPEC is 0115,
not this device's 0103. The often-cited
[BRAdmin downgrade](https://www.reddit.com/r/printers/comments/w60687/comment/ihkkjn9/)
uses L3770 laser MAIN/SUB firmware and does not validate an LC3219 counter fix.
These public reports do not establish that downgrading resolves this printer's
premature-empty symptom.

## Hardware checkpoint and remaining work

USB writes completed at the host without establishing an installed update.
IPv4 TFTP subsequently installed diagnostic and calibration builds, verified by
their authenticated native pages after confirmed restart. A hostname-based
attempt timed out at ACK 1 while the old page remained; a pinned IPv4 transfer
succeeded. This supports a transport-family issue without proving its exact cause.

Rule saves changed only the selected color. Calibration and subsequent printing
advanced the expected consumption counters. The original native page layout was
checked at 1440 pixels. Concurrency, reinsertion and long-term transitions remain
outside those observations; see [validation](validation.md).

### Head cleaning and service operations

The web adapter submits jobs 1 through 9 to the original PJL maintenance ring queue at
`0x423662b4` under the native scheduler mutex. It checks initialization, faults
and the scheduler's three operation resources. The scheduler rechecks them and
owns the asynchronous lifecycle; HTTP does not call the low-level pump driver.
A per-boot token rejects replay. Failed notification removes the new queue entry
under lock; uncertain removal/unlock blocks further custom actions until restart.
The adapter does not recalibrate or write rules.

Native queue tests cover all nine mappings, invalid arguments, wraparound, replay,
busy/fault rejection, notification failure, rollback and scheduler rechecks. Pumps,
OS scheduling and completion callbacks are mocked. Normal / Black completed both
a network-command test and the [web-form test](#hardware-validation-on-2026-12-07).
The other eight web choices have offline validation only.

Standard dispatch table `0x4102f7e0` has 68 entries: 36 documented names and 32
undocumented handlers. The separate Special Maintenance table at `0x428334f8`
has 36 entries with unverified meanings. The [catalogue](mfc-j5730dw-service-codes.md)
retains their model/mode restrictions. General remote launches lack a recovered
lifecycle. Initial fill/tube refill use about 27 ml across all colors according
to the service manual, chapter 5, pages 5-46 to 5-48. Waste-ink resets are not included.

### TFTP update procedure on macOS

Use the [macOS IPv4 TFTP procedure](installation.md#mfc-j5730dw-za), including
preflight, exact byte-count verification and the manual power cycle. No committed
automatic TFTP uploader is provided. A UDP 69 reply or completed USB write does
not prove installation.

### Manual power cycle after updating

The tested legacy TFTP path requires the [manual completion procedure](installation.md#manual-power-cycle).
The original receiver calls flash mode 1, setting the no-internal-reboot flag at
`0x41ea68a0`, calls the completion helper and loops at `0x4060a608`. Native instruction
tests cover the flag and loop, not the live program counter. Experimental reboot
hooks did not establish automatic restart and are not included.

The selected procedure observes three minutes after complete transfer, then
cycles power for 30 seconds if the display remains frozen/black without progress.
This is not an independent completion measurement. Never interrupt active progress
or use this interval after partial transfer; leave unexpected or unclear states powered.

## Native storage and synchronization

The percentage setter `0x4046cd44` rejects properties `0x1a` through `0x1d` while returning
zero; native execution confirms no calibration. `editdot` at `0x4059f294` accepts
four 64-bit totals and a mask, but can restore an old total in a native mode and
leaves fractions unchanged. It is insufficient for a coherent transaction without
sensor counters, state flags and exclusion.

Rules use two checksummed files and a cache in the startup alignment gap.
`ffs_Transact` at `0x40a00184` is required after close: without it, readable records
were lost on normal restart. The writer now verifies, commits the path, verifies
again, then publishes cache/success. Failure retains the old cache and blocks
custom storage writes until restart. Tests distinguish visible from committed
contents. A confirmed normal restart retained the exact revision and rules after
this fix; that does not establish arbitrary power-loss atomicity.

The EEPROM callback pair originally continued after failed semaphore acquisition.
Guarded patches stop both paths. A failed second-page write can also leave physical
bytes changed while cache remains old. The new writer checks the semaphore at
`0x41ecde04`, avoids recursive acquisition, verifies physical bytes, updates cache
and restores partial changes. It includes total/sensor slots and selected fields
at `0x596` and `0x515`.

Native tests cover eight slots, 1/4/32-byte boundaries, errors and mismatches.
The lower routine `0x40473a84` uses hardware callbacks, verifies writes and retries
a mismatch once; mode 0 bypasses cache. Bus operations are mocked.

The printer has separate control, sensor, image and cartridge tasks. Control
receive/dispatch (`0x404de8e2` / `0x404dd7f4`) alone would not exclude other writers.
The reservation covers examined clients, not every autonomous or interrupt path.

## Transport and flash readback limits

Normal USB interface 0/alternate 0 is printer class 7/1/2, bulk OUT `0x01`, IN
`0x82`. PJL responses must be drained and matched to avoid stale replies. Y queries
`RNVRAM ADDRESS=0` and `159` returned no data. The ZA handler reads one EEPROM
byte with a 16-bit address; it is not executable-flash readback. Native debug dump
uses a USB mass-storage file; no PC-cable debug console or installed-Y backup was
established.

`transfer_bh17_network.py` is an experimental guarded TCP sender, without a device
update test. Two normal USB transfers did not establish installation. These are
separate from the maintenance-loader recovery below.

## USB recovery from the striped loading screen

The [service manual SM-FAX173](https://www.ifixit.com/Document/OZOgF4AWdYWWYSyi/brother-mfc-j2330dw-j2730dw-j5330dw-j5335dw-j5730dw-j5830dw-j5930dw-service-manual.pdf)
shows the loading-screen stripes on printed page 4-4 (PDF 259). Pages 4-3/4-4
specify UPD transfer through maintenance USB; mode-28 USB-stick updating is a
separate procedure on page 5-17. Follow the [recovery steps](installation.md#usb-recovery-for-j5730dw).

The tested loader reported `04f9:0152`, `BHL2-Maintenance`, printer class 7/1/2,
interface 0/alternate 0, bulk OUT `0x01` and IN `0x82`, both 64-byte packets.
The normal Mac updater could not find it. The generic USB name does not establish
model compatibility; the physical model was checked separately.

Original `D0061H_ZA.djf` bytes 143 through 27,897,186 inclusive form the unchanged
27,897,044-byte recovery stream, SHA-256:

```text
a9680cb232c4d04abfe060bb8063c32592d311396c3ade4d9e757312b295e883
```

`UpdRom1Offset` and `UpdProgramFileSize` are relative to this stream's start.
Extraction verifies source identity/signature, frame and ROM checksums. It omits
the outer PJL, model/CRC wrapper and signature while preserving original firmware.

One direct USB transfer completed in about 29 seconds without USB reset, partial
retry or a power cycle. The first normal identity (`04f9:03d5`) was recorded
**2 minutes 10 seconds after transfer**. Moving stripes preceded normal boot;
model/SPEC/ZA and reset uptime confirmed recovery. The original firmware still
reported Cyan Cannot Detect, so recovery did not resolve cartridge compatibility.
Polling did not measure the exact flash-completion instant, and this duration
is not a TFTP completion guarantee.

An earlier TFTP power cycle about 41 seconds after transfer preceded the loader
state. Interrupted flashing is plausible, not proven. The selected TFTP procedure
now waits three minutes; USB recovery waits for normal boot and must not be
interrupted while stripes move.

`prepare_bh17_recovery.py` and `transfer_bh17_recovery.py` pin the original source,
extraction boundaries and tested stream hash/size. The public sender validates the
maintenance interface and physical-model confirmation and requires a new report.
It reproduces the private helper's transfer, with mock tests for enumeration,
success, partial writes, interruption and report failure. Its CLI refactor has no
separate hardware recovery run. Partial/interrupted-transfer retry is untested.

Brother's [failed-update FAQ](https://support.brother.com/g/b/sp/faqend.aspx?c=gb&lang=en&prod=mfcj5730dw_eu_as&faqid=faq00100273_001)
also documents official-tool USB retry for a vendor-update failure. That is not
evidence of recovery from every broken custom image.

## Hardware validation on 2026-12-07

Tested cleaning build from source [`47959dc`](https://github.com/TA2k/brother-firmware/commit/47959dc2e76b3a633893424f3a4022bf7be37ed5),
`MFC-J5730DW_ZA2509120535_ink-control.bin`, 27,897,159 bytes, SHA-256:

```text
63ed848dbe4fdee17d98866be3b2a99fc65213685a51e98b9284d9735f1e8faf
```

- Exact model MFC-J5730DW, SPEC `0103`, installed ZA and Ready/Online checked
  before one complete IPv4 TFTP transfer on the local network.
- The operator reported a frozen/black display without update progress and
  explicitly requested a restart. A 30-second power cycle restored the printer.
  Reset SNMP uptime independently confirmed boot; authenticated HTTP and
  PJL Ready/Online returned.
- All four calibration values and raw counters, saved rules and their revision
  matched the pre-update readings. The new page contained all nine cleaning
  choices and the 68 standard / 36 special service-code catalogue.
- One **Normal / Black** request through the authenticated web form was accepted.
  Replaying the same form was explicitly rejected. The printer reported
  **Reinigen** (Cleaning), then **Bereit** (Ready), with increased consumption
  counters and unchanged saved rules/revision. The operator confirmed it worked.

This is device evidence for the exact candidate above. The other eight cleaning
choices have offline validation only. No interrupted-flash recovery, general
service-code execution or complete concurrent-operation coverage was tested.
The successful boot does not provide an external flash-completion signal for
future updates. Private addresses, credentials and raw device logs are not published.

## Portable cartridge release

Tested release: [`mfc-j5730dw-za-47924885275-1`](https://github.com/TA2k/brother-firmware/releases/tag/mfc-j5730dw-za-47924885275-1),
source commit `ebbc03d2b1571fab30c440332e53c647fc6b801d`, candidate SHA-256:

```text
9cd2bb5a691b53ca3626b475b50447c61671934df787e84a0218e7ebf0bb5775
```

The downloaded release bytes passed checksum checks and completed TFTP. The
selected three-minute/30-second outlet cycle was followed by reset SNMP uptime,
normal model/SPEC/ZA, Ready/Online and the authenticated updated page. All four
percentages and raw counters, selected rules and saved revision matched pre-update
readings. This checks installation, boot and retention of the portable refactor.
No new calibration, print, cleaning or reinsertion test was performed in that run.
