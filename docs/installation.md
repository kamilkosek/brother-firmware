# Installation and recovery

Use only the exact model, SPEC and firmware package listed in the
[README](../README.md#supported-printers). The two printers use different upload
paths. A completed transfer confirms receipt, not successful flashing or boot.

## Prepare

1. Download the firmware, `manifest.json`, `LICENSE` and `SHA256SUMS` into one
   directory from the same release. Verify them there:

   ```sh
   shasum -a 256 -c SHA256SUMS
   ```

   On Linux, use `sha256sum -c SHA256SUMS`.
2. Use the source checkout matching the release's `release_build.commit`
   when running its tools. Commands below run from the repository root and use
   [uv](https://docs.astral.sh/uv/getting-started/installation/).

   For a new checkout, replace `SOURCE_COMMIT` with that manifest value:

   ```sh
   git clone https://github.com/TA2k/brother-firmware.git
   cd brother-firmware
   git checkout --detach SOURCE_COMMIT
   ```

3. Query the printer without updating it:

   ```sh
   uv run --no-project tools/firmware_download.py --printer PRINTER_ADDRESS --query-only
   ```

   Check model, SPEC and installed version. Query output can contain a serial
   number; keep it private. A normal firmware download request, unlike
   `--query-only`, contacts Brother and can include that serial number.
4. Confirm Ready/Online with no active jobs and record the displayed ink levels.
   If Ink Control is already installed, also record raw counters and, on J5730DW,
   saved rules and their revision. Stock firmware does not expose those controls.

Local builds use their own output directory and manifest. Follow the
[build checks](building.md) before sending a newly generated candidate.

## MFC-J5720DW R

Target: **MFC-J5720DW, SPEC 0003**. The release filename identifies the original
source revision. The uploader separately enforces `required_installed_firmware`
from its manifest, including the checksum suffix.

If another R checksum is installed, create a [matching release](firmware-releases.md#mfc-j5720dw-r)
or [rebuild](building.md#mfc-j5720dw-r) with that exact `--installed-firmware` value.
Do not bypass the guard. No recovery procedure is validated for J5720DW here;
arrange recovery for that model before updating.

Inspect the package without connecting to the printer:

`RELEASE_DIRECTORY` is the download directory, or a local output such as `build/control`.

```sh
uv run --no-project tools/transfer_firmware.py RELEASE_DIRECTORY
```

Send through TCP 9100:

```sh
uv run --no-project tools/transfer_firmware.py RELEASE_DIRECTORY \
  --host PRINTER_ADDRESS --send \
  --report RELEASE_DIRECTORY/upload-report.json
```

The uploader checks the package and live model, SPEC and installed version before
sending. It does not retry failed transfers. Keep its report private. After the
update finishes and the printer restarts, query the version and compare it with
`candidate_firmware` in the manifest. The J5730DW power-cycle procedure below
has not been established for this model.

## MFC-J5730DW ZA

Target: **MFC-J5730DW, SPEC 0103**, built from `D0061H_ZA.djf` / `ZA2509120535`.
The tested path uses the macOS `/usr/bin/tftp` client over IPv4 on the local LAN.
USB and experimental TCP senders are not substitutes for this procedure.
For the current calibration build, start from `ZA2509120535` (original or an
earlier Ink Control ZA build). Installation from `Y2305151925` was established
only for an earlier diagnostic candidate. Other running receivers are outside
this procedure; do not assume their update behavior matches ZA.

1. Use the printer's verified IPv4 address. Check `route -n get PRINTER_IPV4`.
   TFTP starts on UDP 69 and receives replies from a new server port; working
   HTTP over a VPN does not prove this transfer can complete.
2. Start the client:

   ```sh
   /usr/bin/tftp PRINTER_IPV4
   ```

3. At its prompt, enter:

   ```text
   binary
   options off
   rexmt 2
   timeout 10
   put FIRMWARE_FILE ADMIN_PASSWORD
   quit
   ```

   Replace `FIRMWARE_FILE` with the downloaded
   `MFC-J5730DW_ZA2509120535_ink-control.bin` or the checked local build's
   `experimental-firmware.bin`. **The remote filename is the current printer
   administrator password.** This client syntax was tested with paths/passwords
   without whitespace or quoting characters. It uses 512-byte blocks without
   option negotiation. Other clients need separate validation.

   TFTP sends the password unencrypted; use a trusted network and keep it out of
   shell arguments, transcripts and public logs.
4. Compare `Sent N bytes` with `candidate_size` in the manifest. On a timeout or
   partial transfer, record the failure and check the printer's update state;
   do not automatically resend or power-cycle.
5. After a complete transfer, follow the power-cycle procedure below.

### Manual power cycle

This tested legacy path does not restart automatically. A frozen or black display
is the expected completion behavior; a manual power cycle starts the new firmware.

1. Keep power connected throughout transfer and displayed update progress.
2. Observe the printer for **3 minutes after the complete transfer**. This is the
   selected workflow interval, not an independent flash-completion measurement.
3. Check the display after the interval. **Never interrupt `Program Updating`
   or other active update progress.** If progress is visible, keep waiting.
   If the display remains frozen or black with no progress after a complete
   transfer and the three-minute interval, disconnect power for **30 seconds**,
   then reconnect. If the state differs or is unclear, leave power connected.
   The power button did not restart the printer in the tested completion state.
4. Confirm the home screen and model/SPEC/ZA identity. Sign in again and verify
   the expected Ink Control page. When upgrading an existing Ink Control build,
   compare the recorded counters, saved rules and revision.

A frozen display and elapsed time are not a measured completion signal; the
steps above describe the selected procedure for this tested path. The original
receiver and its completion behavior are described in the
[investigation](mfc-j5730dw-investigation.md#manual-power-cycle-after-updating).

## USB recovery for J5730DW

Use this procedure for the alternating vertical-stripe firmware-loading screen.
It restores **original ZA**, removing Ink Control. The maintenance USB identity
`04f9:0152` / `BHL2-Maintenance` is generic: check the physical **MFC-J5730DW**
model label separately. This recovery was tested only on SPEC `0103`.

1. Connect the printer directly to the computer by USB and close the vendor
   updater. On macOS, install `libusb` if needed (`brew install libusb`).
2. Obtain the [exact original ZA image](building.md#original-images). Prepare a
   new recovery directory and inspect it without sending:

   ```sh
   uv run --no-project tools/prepare_bh17_recovery.py \
     inputs/mfc-j5730dw/D0061H_ZA.djf build/j5730dw-recovery
   uv run --no-project tools/transfer_bh17_recovery.py \
     inputs/mfc-j5730dw/D0061H_ZA.djf build/j5730dw-recovery
   ```

   This extracts the unchanged verified update stream into
   `MFC-J5730DW_ZA2509120535_original-recovery.upd`. Renaming the DJF is insufficient.
3. Confirm the physical model and send once:

   ```sh
   uv run --no-project --with pyusb tools/transfer_bh17_recovery.py \
     inputs/mfc-j5730dw/D0061H_ZA.djf build/j5730dw-recovery \
     --send-original --confirm-model MFC-J5730DW \
     --report build/j5730dw-recovery/transfer.json
   ```

4. **Leave power and USB connected while stripes move.** Wait for normal boot;
   the TFTP three-minute power-cycle interval does not apply to USB recovery.
   Then query model, SPEC `0103` and firmware `ZA2509120535`. The normal USB
   identity on the tested printer is `04f9:03d5`.

The sender requires one matching Brother maintenance interface, validates the
original bytes, and stops on a failed or partial write. If preparation fails,
use a new output directory. If a send fails before `transfer_started`, correct
the error and use a new report for another attempt. After transmission starts,
a failure leaves loader state uncertain: preserve the report, do not automatically
resend or cycle power, and keep power/USB connected during moving stripes.
`bytes_sent` counts confirmed bytes and may be a lower bound after a USB error.
A completed transfer without normal boot needs diagnosis; partial-transfer retry
has not been hardware-tested.

The service manual also documents Windows FILEDG32 with the Brother Maintenance
USB Printer driver. The public Python sender reproduces a tested direct USB
recovery; its CLI refactor has mock transport tests, not a separate device run.
See [recovery evidence and source](mfc-j5730dw-investigation.md#usb-recovery-from-the-striped-loading-screen).

### USB stick alternative

The service manual documents a separate method when the normal maintenance menu
is accessible: put the original model-matching `.djf` in a top-level `BROTHER`
folder, enter mode **28**, select the file and press **Mono Start**. This method
has not been hardware-tested here and is not the striped-screen recovery above.
