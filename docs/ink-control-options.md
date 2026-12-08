# Ink Control options

Open `http://PRINTER_ADDRESS/general/status.html` and sign in normally.
The controls below describe **MFC-J5730DW ZA**. The J5720DW supports per-color
calibration with fixed consumption-based low/empty behavior, without rule or
cleaning forms.

## Calibration and rules

| Control | Choices | Effect |
| --- | --- | --- |
| Actual remaining ink | 1% to 100% | Recalibrate the selected color's printer consumption counters |
| Low-ink source | Counter / Native sensor | Choose what drives the low-ink decision |
| Calculated-empty action | Continue / Native stop | Bypass supported consumption/chip exhaustion stops, or retain native checks |

- **Save COLOR level** changes one color's calibration. Check actual ink first.
- **Save COLOR rules** changes its two rules without recalibrating.
- Checkboxes and selections do not save. **Refresh readings** only reads.
- **Total used** and **Since low** are raw consumption counters, not milliliters
  or pages. Since low tracks consumption after the low-ink transition.

Calibration is optional: it aligns the printer's estimate with your estimate of
actual remaining ink. It neither measures liquid nor writes the cartridge chip.
The cartridge policy works independently of calibration.

Saving **Native sensor** changes the low-ink decision, but need not immediately
change the displayed percentage. Returning rules to native behavior does not
undo calibration or restore original firmware. There is no calibration undo.
When no settings exist, all colors default to **Counter / Continue**.

## What Continue changes

Continue bypasses the selected color's calculated-empty and chip-counter
exhaustion stops, including eligible old exhaustion errors. Valid chip remaining
counts below 6 are presented to the firmware as 6; larger readings are unchanged.
This is a **raw count, not 6% ink**, and does not rewrite the chip.

For configured ZA replies `2` and `33`, the patch selects the firmware's existing
counter mode. Other communication, identification and compatibility errors keep
native handling. The underlying cause of reply 33 is unresolved. **Native stop**
preserves the original checks. Counter details show the original chip replies
before policy conversion; see [implementation evidence](mfc-j5730dw-investigation.md#chip-remaining-counter).

## Saving and persistence

Wait for the Save result. A stale form, missing authentication, busy printer or
blocking fault rejects the request. Refresh and check values after a successful
save. To verify persistence, restart normally and check the calibrated level,
raw counters, rule values and saved revision; defaults alone can resemble a
retained configuration.

Active values, confirmed readback and retention after restart are separate checks.
Uncertain storage or lock failures block further custom storage actions until
restart. Calibration writes have rollback but are not power-loss atomic.

On the J5720DW, use the color row's **Save** and expect **Saved and read back**.
A 100% calibration sets total and sensor counters to zero. Some first-cartridge
baseline transitions reject partial targets; 100% is the supported initial
calibration. If restoration fails, preserve the error and current values before
making further changes.
After a normal restart, confirm the calibrated value persists before relying on it.

## Head cleaning

Choose **Normal**, **Strong** or **Strongest**, for **Black**, **Colors** or **All**.
Colors means Cyan, Magenta and Yellow together. Start with Normal; cleaning uses
ink, and Black cleaning can also consume color ink.

Select the operation, confirm actual ink and click **Start cleaning** once.
Wait until the printer returns to Ready. Refreshing reads status without starting
another job; a per-boot token rejects replay of a submitted form. Cleaning consumes
ink through the native scheduler but does not recalibrate or save rules.

Normal / Black has a completed web-form hardware test. The other eight choices
have offline validation only; see [validation coverage](validation.md).

## Service catalogue and limits

The [service catalogue](mfc-j5730dw-service-codes.md) lists 68 standard and 36
special entries. These are reference entries, without general remote start buttons.

Chip writing/resetting, custom warning thresholds, authentication exceptions and
JSON import/export are not implemented. Reinsertion, printing at displayed 0%,
later depletion and long-term cartridge operation remain untested. Separate
cartridge faults are not all resolved by Continue.
