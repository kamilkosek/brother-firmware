# Porting to another Brother model with an LLM

Port the exact firmware image, not a model name. Reuse request validation,
counter math and transaction structure; recover target-specific addresses,
storage, locks, startup and update transport. A profile centralizes bindings
but does not prove compatibility. Keep exact-source and hook-byte guards.

This repository contains two useful references:

| Reference | Implementation | What it establishes |
| --- | --- | --- |
| MFC-J5720DW R, SPEC `0003` | `patches/mfc-j5720dw-r/`, `patches/common/`, `tools/build_firmware.py` | ARMv5TE / Thumb-1, big-endian BE32; original calibration implementation |
| MFC-J5730DW ZA, SPEC `0103` | `patches/mfc-j5730dw-za/`, `tools/build_bh17_diagnostic.py` | ARM / Thumb-2, little-endian; separate container, storage and resource bindings |

Read [architecture](architecture.md), [firmware format](firmware-format.md) and
[validation scope](validation.md) first. The [J5730DW investigation](mfc-j5730dw-investigation.md)
records its additional evidence and remaining gaps. Neither target's bindings
are interchangeable with the other.

## Prepare the workspace and scope

Record the exact model, SPEC, cartridge family, installed firmware, symptoms and
original update SHA-256. State which device operations are authorized: reading,
firmware upload, calibration, printing, cleaning and restart are different
operations. Honor existing authorization throughout the task; ask again only
when the proposed action exceeds it or a physical step needs the operator.

```sh
uv run --no-project tools/firmware_download.py --printer PRINTER_ADDRESS --query-only
shasum -a 256 /path/to/original-update
```

The read-only query can include a serial number in its output. Keep original
images under ignored `inputs/`; use `analysis/` for decompilation, captures,
reviews and a running handoff, and `build/` for generated candidates. Store no
credentials, personal device data, vendor binaries or browser output in Git.
New target source belongs under `patches/<model>-<revision>/`, with tools,
tests and sanitized documentation alongside the existing target.

Use the [build requirements](building.md#requirements), shell access and Ghidra
or another disassembler/decompiler. Keep generated analysis separate from source.

Maintain a short handoff with the exact input/candidate hashes, completed checks,
known failures, active transfer state and next step. Continue authorized work
after research, previews, builds and reviews. None of those is the finished port.

## 1. Recover the container and startup layout

Establish the CPU instruction set, code/data byte order, ARM/Thumb state, ABI,
entry points and flash/RAM maps from the image. Separate file offsets, physical
flash addresses and runtime addresses. Decode framing, lengths, compression,
checksums, signatures and model checks before patching.

Reconstruct the unmodified container byte-for-byte where possible. Then check
modified containers by re-extracting all sections, preserving everything outside
the declared patch set. Exact source hashes and expected original hook bytes
must reject a different revision or an already patched source.

The J5730DW port exposed two particularly useful failure modes:

- A section table's RW source address was not the compressed stream's actual
  package offset. Complete builds preserve the original compressed-stream
  positions and fixed second program. If the payload cannot fit, the build fails.
- An address gap before initialized RW was partly used by startup. Trace native
  copy/zero operations and memory protection before placing code or state there.
  Reserved custom state must be initialized on every boot; its full extent must
  be included in the startup bounds.

Inspect veneers, literal alignment, branch range, Thumb bits and generated ELF
segments. Reject unresolved symbols, unexpected floating-point instructions and
unplanned writable data. An ELF link check or free flash space does not establish
loader capacity or successful boot.

### Ghidra setup and common traps

Import extracted code, not the signed/compressed update container. For the exact
J5730DW ZA image, first run `tools/extract_bh17.py` as shown in the investigation.
A raw application import can then be created without starting global analysis:

```sh
mkdir -p analysis/ghidra-project
GHIDRA_INSTALL=/path/to/ghidra
"$GHIDRA_INSTALL/support/analyzeHeadless" analysis/ghidra-project BrotherZA \
  -import build/j5730dw-za-analysis/ZlibRo.bin -loader BinaryLoader \
  -processor ARM:LE:32:v7 -cspec default -loader-baseAddr 0x40433e00 \
  -noanalysis
```

On the tested Homebrew installation, `GHIDRA_INSTALL` is
`/opt/homebrew/opt/ghidra/libexec`. Check the path for your own installation.
The import command was checked with Ghidra 12.2. `ARM:LE:32:v7` is an analysis
language for the observed instruction set, not identification of the exact CPU
core. The original J5720DW instead uses big-endian BE32 and Thumb-1; do not copy
this little-endian setup to it or select a BE8 language for that image.

Open the project in CodeBrowser and check the memory map against the extraction
manifest before analysis. Add the other extracted sections as initialized memory
blocks in the same program when tracing their data or cross-section calls:

| Exact ZA section | Runtime start | Use |
| --- | --- | --- |
| `KernelRo.bin` | `0x40400000` | Kernel code and cross-section calls |
| `ZlibRo.bin` | `0x40433e00` | Application, beginning with ARM startup code |
| `ZlibRw.bin` | `0x41c00e00` | Original initialized writable data |
| `Zlib2Rw.bin` | `0x4282c400` | Original initialized tables and globals |

Use runtime addresses, not the table's flash source addresses. Model ZI/RAM
ranges only after deriving their size and initialization. Avoid guessed filled
blocks that make unread data look like valid constants. `-noanalysis` only imports;
it does not produce recovered functions. Analyze established code ranges and
entry points next, retaining the extraction hash with the project.

ARM and Thumb coexist. An observed odd function pointer denotes Thumb code at
`pointer & ~1`; the stored pointer retains its low bit. Set Ghidra's `TMode=1`
at the established Thumb entry before disassembly/creating the function. Do not
force the entire image to Thumb: its startup contains ARM instructions. Check
literal pools and data boundaries before repairing an incorrectly decoded range.

For a missing caller or suspicious prototype, inspect raw instructions, branch
targets, register setup and the caller's stack arguments. In this port, a native
queue entry started four bytes before Ghidra's inferred function; using the
inferred start would have omitted argument setup. Raw Thumb branch scanning also
found real callers absent from the automatic cross-reference list. Define only
entries supported by instructions or observed pointers, then re-decompile the
caller and callee. Do not manufacture an ABI from a suggestive symbol name.

For repeated headless work, use `-process ZlibRo.bin -readOnly -noanalysis` with
your own targeted `-scriptPath` / `-postScript` exports. That avoids running all
analyzers again and keeps the saved project unchanged. Close a GUI project before
opening it headlessly. Save decompilation, disassembly, scripts and logs under
ignored `analysis/`; public documentation should contain the relevant binding
and evidence summary, not complete vendor-code exports.

## 2. Trace counters, decisions and native transactions

Start from the native percentage getter and web bars. Follow both readers and
writers to persistent and RAM state: color order, field width/endianness, total
usage, consumption since low ink, fractional/pending usage, thresholds, latches
and first-cartridge baselines. Raw counter values are not milliliters or pages.

Keep a binding table for each recovered function or field:

| Binding | Evidence to record |
| --- | --- |
| Address and mode | Exact image hash, load address, original instruction bytes |
| ABI | Argument widths, buffers, return convention, recovered callers |
| State | RAM/physical storage, color order, cache and pending writes |
| Synchronization | Task context, lock owner, resource reservation, cleanup order |
| Validation | Static observation, executed native instructions, mocks, hardware result |

Check decompiled claims against instructions and callers. A function can return
zero while doing nothing for an unsupported property. A cached readback can hide
an unsuccessful physical write. Missing decompiler cross-references do not prove
there are no callers; inspect branch targets and function boundaries when needed.

Keep consumption-based empty, optical near, missing cartridge, unreadable chip,
wrong color and non-genuine classification separate. A classification string
is not evidence of a printing ban. Compare actual paths between firmware
revisions before claiming that a downgrade fixes a cartridge problem.

### Reuse the cartridge patch with one target profile

The cartridge patch is separate from percentage calibration, storage of the
user's rules, and the web interface. `patches/common/cartridge.c` contains the shared
behavior. `patches/mfc-j5730dw-za/cartridge.json` is the single source for its
ZA bindings, expected instructions and response layout. `tools/cartridge_profile.py`
generates the C bindings and installation patches from that same file; do not
copy addresses into the shared C code or patch installer.

The three hooks have separate jobs and are installed together:

| Hook | Purpose |
| --- | --- |
| `response` | Record the original chip reply, clamp valid remaining counts, and select native counter mode for explicitly listed errors |
| `count` | Apply Continue to the native count check and clear an eligible stored error before startup restores it |
| `faults` | Recompute the selected old empty latch while retaining other native fault checks |

A response-only clamp does not cover the native counter-mode consumption check
or previously stored errors. Keep these responsibilities even when another
revision uses different addresses. The shared code never writes the chip's
remaining count; its native storage calls clear a qualifying printer-side error.

For another revision with the **same recovered ABI**, copy the profile and edit
that one file. It owns the application hash/bounds, all three hook addresses and
prologues, the error reader/writer, error keys, color IDs/bits, presence bitmap,
16-byte observation area, reply kinds/statuses and counter offsets/widths.
Fallback statuses may be an empty list. Re-derive their meanings before enabling
them: status 33 on ZA does not establish what 33 means on another target.

The current adapter supports four colors, little-endian counts up to eight bytes,
Thumb-2 hooks and the native four-byte fault layout: the low nibble identifies
colors, the high nibble of byte 2 is counter exhaustion, and byte 3 also contains
other high-nibble faults. A set presence bit means absent. Verify the callback
ABIs, fault polarity, task/storage context and those semantics for the new target.
This is not an automatic port to the J5720DW's Thumb-1/BE32 architecture or to
an unrelated cartridge protocol; those need a different adapter.

Generate the bindings after extracting the exact original application:

```sh
uv run --no-project tools/cartridge_profile.py \
  patches/mfc-j5730dw-za/cartridge.json \
  build/j5730dw-za-analysis/ZlibRo.bin build/cartridge-bindings
```

This command validates the profile, application hash and original bytes, then
writes `cartridge_target.h`. It does not build a complete update or access the
printer. Hook continuation addresses are derived from the guarded prologue size.
Only supported position-independent prologue instructions may be replayed;
PC-relative loads and branches are rejected. Choose a suitable hook rather than
disabling that check. The builder also compares the compiled replay bytes with
the original instructions and requires the exact return jump immediately after
them, before producing the firmware package. Extra replay instructions are rejected.

Compile `patches/common/cartridge.c` with the generated header directory and one policy
provider implementing `cfw_cartridge_continue_colors()` from `patches/common/cartridge.h`.
It returns bits 0-3 for the four logical colors, or zero when policy use is
blocked. The ZA provider in `patches/mfc-j5730dw-za/chip.c` reads saved rules.
A standalone port can use a fixed mask instead;
it does not need the calibration backend or HTML. Reserve and zero the profile's
16-byte observation area during native startup, without overlapping other state.

The target's existing builder links the payload for its verified location, keeps
ELF function symbols (`-g` in the reference build), and uses the shared installer:

```python
from cartridge_profile import HOOK_SYMBOLS, load_profile

target = load_profile(profile_directory / "cartridge.json")
target.verify_source(original_application)
target.write_header(output_directory / "cartridge_target.h")
# Compile the shared module and policy provider with the target's build flags.
target.verify_replays(payload, payload_address, symbol_address)
changes = target.patches(
    original_application,
    {role: symbol_address(name) for role, name in HOOK_SYMBOLS.items()},
    payload_address,
    payload_address + len(payload),
)
```

Here `symbol_address(name)` resolves a function in that compiled ELF. `changes`
contains `(runtime_address, expected_bytes, replacement_bytes)` for the target's
container builder. All three destinations must lie inside the appended payload.
The complete firmware still needs the target's container, startup and update
integration; the ZA builder deliberately remains pinned to its exact source.
It records the profile and generator hashes with its source inputs.

`tests/test_cartridge_profile.py` compiles the unchanged module for a synthetic
second target with relocated hooks, storage and RAM, different color IDs/bits,
reply kinds and counter offsets. It checks the fallback, count floor, error
clearing and absence guard without any calibration or UI module. The exact-ZA
native tests additionally exercise the original surrounding code. A synthetic
target demonstrates reuse, not compatibility with an untested printer.

## 3. Integrate a small read-only native page

Trace the real route, wrapper, renderer, authentication, request body reader and
POST dispatch. Reuse the original page and native login state. Test missing
login, invalid method/Origin/content type, duplicate fields, oversized bodies,
output failure and error returns through the actual surrounding wrapper.

Render English native HTML controls without frameworks or external assets.
Measure the compiled panel and container, not a standalone preview. Check its
placement with the original page styles. A preview is local development output;
it must not become a build or test dependency.

Validate the diagnostic build on hardware through an authorized update path.
Continue independent offline work while waiting for a physical step, but do not
mark live integration complete from a compiled mock or successful upload.

## 4. Add calibration and persistent rules separately

Reuse the J5720DW counter model and transaction sequence where the target
behavior matches. For one selected color: reserve native printer resources,
reject stale/faulted state, snapshot all related fields, derive a representable
counter plan, write and read back physical storage, publish coherent RAM and
pending state, then check the original percentage getter. On failure, attempt
verified restoration; report an uncertain restore or unlock distinctly.

An object mutex alone may not exclude printing or maintenance. Trace other
writers, callers, task ownership and nested locks. Check acquisition, release
and cleanup results on every path. Keep blocking storage outside bounded
IRQ/dispatch-disabled sections. Do not call a native wrapper recursively if it
would acquire an already held nonrecursive lock.

Keep calibration and rule saves separate. Label each Save button with its color
and purpose. Selections and confirmation checkboxes do not save; refresh only
reads. Returning to native low/empty rules does not undo a calibration and need
not immediately change the displayed percentage.

For persistent rules, trace the complete native filesystem transaction. On the
J5730DW, closing and reading back a record succeeded while a subsequent normal
restart lost it. The missing native commit was the cause. Tests must distinguish
visible data from committed data and simulate restart from the latter. Check
both values and revision after a confirmed restart: defaults can look like a
successfully retained configuration. Multi-field EEPROM writes remain vulnerable
to power loss even when runtime rollback works.

## 5. Route maintenance through its native lifecycle

A service-code table provides an inventory, not a callable web API. Recover the
queue, task/UI setup, resource checks, asynchronous completion and error cleanup
before exposing an operation. Never run a blocking dispatcher or low-level pump
driver directly from HTTP. Keep undocumented entries and model restrictions
explicit in the catalogue.

Cleaning needs authenticated validated POST, an explicit action, busy/fault
checks and protection against replay. A queued response is not proof of
completion. Observe the actual cleaning state, return to Ready and counter
changes. Do not retry an uncertain action automatically. Testing one normal
clean does not validate every strength or destructive service operation.

## 6. Verify the exact generated package

Use three layers and state what each excludes:

1. **Source tests:** parsers, arithmetic, synthetic container boundaries and
   negative guards. These must run from a clean source checkout without HTML
   previews, private firmware or browser sessions.
2. **Compiled/native emulation:** execute the generated payload and relevant
   original callers. Cover every color, normal/near transitions, stale/busy/fault
   rejection, each storage failure, rollback, lock cleanup and replay. Record
   which OS, bus and device functions are mocked.
3. **Package/startup/receiver checks:** bind reports to the actual source and
   candidate hashes, verify unchanged sections and exercise recovered startup
   and receiver paths. A hook that stops at flash entry does not test flashing.

Run existing target tests after shared-parser changes. Review the diff and its
surrounding callers independently; fix confirmed occurrences of the same failure
cause within scope. Passing tests and a review cover only the paths examined.

Use the [build and check commands](building.md) for the reference targets.
Output/report paths must be new. Private integration tests require the exact
originals; explicitly report skipped targets.

## 7. Validate transport, installation and retention independently

Keep the builder offline. Before an authorized upload, check model, SPEC,
installed version, Ready state and exact candidate/report hashes. Snapshot
readings and saved-rule revision before changing the device. Use only the
transport established for that receiver; USB, TCP 9100 and TFTP are not
interchangeable simply because bytes can be sent over each.

Distinguish the **candidate being sent** from the **currently running receiver**.
Changing receiver behavior in a candidate affects later updates, after it boots.
For J5730DW, follow [TFTP installation](installation.md#mfc-j5730dw-za) and its
[manual power cycle](installation.md#manual-power-cycle). This is the expected
final step for the tested legacy path. Preserve the native completion behavior;
transfer completion alone does not establish that flashing has finished.

Record the failing phase of a network request: connect, authentication, response
headers, body, transfer acknowledgement or post-update startup. Allow for slow
native web responses. Check the actual route and address family. TFTP uses a
new server UDP port after the initial request; a reply from UDP 69 alone does
not establish that a VPN/NAT path can complete a write. A failed transport does
not prove the candidate was rejected or installed. Never blindly resend while
update state is uncertain.

After installation, verify the authenticated page and untouched counters/rules
before making a new change. Test one selected-color save, delayed refresh,
confirmed restart, retained revision/values and subsequent printed consumption.
An HTTP outage followed by recovery is not a boot marker. Use physical restart
confirmation or independently measured boot/uptime evidence. Report remaining
concurrency, physical I/O and recovery limits explicitly.

## Reusable LLM prompt

```text
I own a Brother [MODEL] with [CARTRIDGE FAMILY], firmware [VERSION], SPEC [SPEC].
The original update SHA-256 is [HASH]. My symptom is [SYMPTOM]. I want [FEATURES].
Authorized device actions: [READ / UPLOAD / CALIBRATE / PRINT / CLEAN / RESTART].
Available connection and recovery information: [DETAILS OR UNKNOWN].

Read README, project instructions and docs/porting-with-llm.md. Keep existing
model support intact. Reuse the reference parser, counter math and transaction
structure where they match; re-derive every target-specific binding and guard.
For the compatible cartridge ABI, reuse patches/common/cartridge.c and keep recovered
bindings in one cartridge.json. Generate the trampolines and installer from it;
do not spread duplicated addresses across C, Python and generated files. Keep
the cartridge policy independent from optional percentage calibration and UI.
Do not infer capabilities or compatibility from filenames, strings or a profile.

Maintain a private analysis handoff with evidence, hashes, active operations,
completed checks and remaining work. Continue authorized implementation after
research, previews and reviews. Ask only for missing physical actions or decisions
that cannot be established from code and existing instructions. Do not repeat
permission requests for actions already authorized.

Recover container/startup invariants and the complete native read/write lifecycle.
Validate read-only integration, then calibration, persistent policies and any
maintenance adapter. Keep the English native UI small. Separate counter-empty
from cartridge faults and catalogue entries from remotely executable operations.

Test source-only behavior from a clean checkout, then the actual compiled
payload, native callers, startup and receiver. Review surrounding failure paths.
State all mocked dependencies and hardware gaps. Preserve exact-source, hook,
model and version guards. Never infer installation, durability or recovery from
successful compilation, cached readback or a completed transfer.

Publish authored source, tests and sanitized documentation only. Keep firmware,
credentials, captures, standalone HTML previews and browser artifacts ignored.
Report implemented features, tested artifacts and genuinely remaining work.
```
