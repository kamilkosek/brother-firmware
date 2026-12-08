# Brother Ink Control

Ink cartridges can still be half full when the printer refuses to use them
because of an incorrect ink-level estimate or an exhausted cartridge chip counter.
Brother Ink Control addresses this premature lockout with experimental firmware
for the **Brother MFC-J5720DW** and **MFC-J5730DW**, adding English ink controls
to the printer's existing authenticated web interface.

The [patch source](patches/) is maintained here. Local builds unpack a separately
obtained Brother image; release workflows download it first. Original images
and extracted files stay in ignored directories and are not committed.

- Calibrate each color from **1% to 100%** using the printer's consumption counters.
- Use consumption-based low-ink detection.
- On the **J5730DW**, save per-color low/empty rules, bypass supported chip-counter
  exhaustion checks, and start print-head cleaning from the web page.

Calibration changes the printer's estimate; it does not measure actual ink or
rewrite the cartridge chip. On J5730DW, the cartridge policy works independently
of calibration.

## Supported printers

| | MFC-J5720DW | MFC-J5730DW |
| --- | --- | --- |
| Base firmware | `R2401191337:F58C` | `ZA2509120535` |
| SPEC | `0003` | `0103` |
| Calibration | Per color, 1% to 100% | Per color, 1% to 100% |
| Low/empty rules | Fixed consumption-based behavior | Selectable and persistent per color |
| Chip-counter policy | Not included | Continue rule |
| Web cleaning | Not included | Normal, Strong, Strongest; Black, Colors, All |
| Installation | Guarded TCP 9100 uploader | IPv4 TFTP, then manual power cycle |

**Use the package for your exact model and SPEC.** Other models and source
revisions need their own port. Modified firmware can leave a printer unable to
boot; read the model-specific installation instructions before updating.
The documented USB recovery applies only to J5730DW.

## Download and install

Get the firmware, `manifest.json`, `LICENSE` and `SHA256SUMS` together from
[Releases](https://github.com/TA2k/brother-firmware/releases).
Choose the package matching your printer:

<a id="mfc-j5720dw-r-build-and-install"></a>
<a id="4-review-and-upload-explicitly"></a>

- **MFC-J5720DW:** `MFC-J5720DW_R2401191337-F58C_ink-control.bin`.
  Follow [TCP 9100 installation](docs/installation.md#mfc-j5720dw-r).
  The installed version must match the release manifest's guard.

<a id="mfc-j5730dw-za-build-and-install"></a>

- **MFC-J5730DW:** `MFC-J5730DW_ZA2509120535_ink-control.bin`.
  Follow [IPv4 TFTP installation](docs/installation.md#mfc-j5730dw-za).
  This path requires a manual power cycle after updating. Allow **3 minutes
  after complete transfer** for observation; never interrupt active update progress.

Only the firmware file is transmitted. GitHub's automatic source archives are
not firmware packages. [Build locally](docs/building.md) or use the
[GitHub Actions release workflows](docs/firmware-releases.md) to make a new package.

## Use Ink Control

Open `http://PRINTER_ADDRESS/general/status.html` and sign in with the printer's
administrator credentials. On the J5730DW, the default password is printed on
the label on the back of the printer, marked **Pwd**. If you changed it, use your
current password. Check the cartridge's actual ink before calibrating.

On the J5730DW, **Save COLOR level** changes only that color's calibration;
**Save COLOR rules** changes its low/empty behavior. Selecting or ticking an
option does not save. **Refresh readings** only reads. On the J5720DW, use the
selected row's **Save** button.

See [controls, counters and cleaning](docs/ink-control-options.md) for details.

<a id="recover-a-j5730dw-showing-vertical-stripes"></a>

## Recovery

For a J5730DW showing alternating vertical stripes, use the
[direct USB recovery procedure](docs/installation.md#usb-recovery-for-j5730dw).
It restores the exact original ZA firmware without Ink Control. Keep power and
USB connected while stripes move. A USB stick uses a different maintenance-menu
procedure and is not the recovery method for that screen.

## Validation and limits

J5730DW hardware checks cover installation, restart, retained counters/rules,
selected-color calibration, printing and Normal / Black web cleaning across the
[recorded builds](docs/validation.md). The current portable build was checked for
installation, restart and retention. The other eight cleaning choices have
offline validation only. Reinsertion, printing at displayed 0%, later depletion
and long-term cartridge operation remain untested.

The current English J5720DW build has offline validation only. An offline pass
or a completed transfer does not establish hardware operation of a new build.

## Development

- [Build and test](docs/building.md)
- [Port to another model with an LLM, including Ghidra setup](docs/porting-with-llm.md)
- [Architecture](docs/architecture.md) and [container format](docs/firmware-format.md)
- [J5730DW native bindings and evidence](docs/mfc-j5730dw-investigation.md)
- [Maintenance-code catalogue](docs/mfc-j5730dw-service-codes.md)
- [Create a release](docs/firmware-releases.md)

### Repository layout

```text
patches/                   Project firmware additions and target bindings
  common/                  Shared cartridge policy, counter math and requests
  mfc-j5720dw-r/            J5720DW patch code and exact-R profile
  mfc-j5730dw-za/           J5730DW patch code and exact-ZA profile
tools/                     Download, extract, build, verify and transfer tools
tests/                     Host tests and native-code emulation
docs/                      User and developer guides
inputs/                    Original manufacturer images (ignored)
build/                     Generated firmware and reports (ignored)
analysis/                  Private reverse engineering and previews (ignored)
```

Commit project source, tests and sanitized documentation only. The README in
`inputs/` is tracked; its firmware contents are not. Publish this repository on `master`.

## License

Project source and documentation use the [MIT License](LICENSE).
Manufacturer firmware and third-party dependencies retain their own licenses;
MIT does not grant rights to redistribute Brother's content. See
[licensing scope](docs/licensing.md). This project is not affiliated with Brother.
