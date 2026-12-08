# Firmware releases with GitHub Actions

Two manual workflows download a pinned original, build its matching patch and
publish an experimental pre-release. They do not connect to a printer.

## Run a workflow

1. Open **Actions** in this repository or your fork. In a fork, enable Actions;
   the workflow must exist on the default branch for **Run workflow** to appear.
2. Select the workflow below, choose `master` for this repository, and start it.
3. After build and publishing succeed, open the release URL in the run summary.

| Workflow | Target | Required input |
| --- | --- | --- |
| **Build and release MFC-J5720DW R firmware** | SPEC 0003, original R2401191337 | Exact installed version; default `R2401191337:F58C` |
| **Build and release MFC-J5730DW ZA firmware** | SPEC 0103, original ZA2509120535 | None |

Workflow files are [firmware-release-j5720dw.yml](../.github/workflows/firmware-release-j5720dw.yml)
and [firmware-release.yml](../.github/workflows/firmware-release.yml).
Ordinary pushes and pull requests do not publish releases.

### MFC-J5720DW R

Enter the full version reported by the printer, including its checksum suffix.
A custom R build may report a different suffix from original R. The uploader
enforces this value through `required_installed_firmware`; changing it does not
choose another source or enable a downgrade from another firmware family.

### MFC-J5730DW ZA

The workflow builds calibration, persistent per-color rules, cartridge policies
and cleaning controls. Counter/Continue defaults apply only when no valid saved
rules exist. Existing settings take precedence.

## Release files

Each release has four assets:

| File | Purpose |
| --- | --- |
| `MFC-J5720DW_R2401191337-F58C_ink-control.bin` **or** `MFC-J5730DW_ZA2509120535_ink-control.bin` | Firmware for the named target |
| `manifest.json` | Candidate identity, hashes, features, limits and `release_build` provenance |
| `LICENSE` | License for this project's code |
| `SHA256SUMS` | Checksums for the other assets |

Download the four files together and follow the [installation guide](installation.md).
Only the firmware is transmitted. Emulation reports stay in the workflow; original
images, expanded firmware, compiler output, previews and browser artifacts are
not release assets. GitHub's automatic source archives are not firmware packages.

Tags use `mfc-j5720dw-r-RUN_ID-RUN_ATTEMPT` or
`mfc-j5730dw-za-RUN_ID-RUN_ATTEMPT` and reference the checked-out commit. Reruns
create new tags. Releases are pre-releases and are not marked Latest.

## Build and publication checks

Both workflows:

1. Download from a fixed official HTTPS URL and verify the
   [exact source hash](building.md#original-images). A changed or unavailable
   source stops the run.
2. Build with pinned dependencies and run source, C and target-specific
   private-image tests. Other targets' tests are skipped when their inputs are absent.
3. Emulate the compiled R payload, or the ZA startup and update receiver.
   Check the package against the payload and hash-bound reports.
4. Transfer only the selected assets from a read-only build job to a publishing
   job. Check them again after downloading from the draft release, then publish.

The publishing job uses `GITHUB_TOKEN` with `contents: write`; it needs no personal
access token or printer credentials. A failed publication may leave a draft for
inspection; the workflow does not overwrite or automatically delete it.

## Validation and licensing

CI establishes [offline coverage](validation.md), not a new device test. Build-time
validation flags remain in the manifest; subsequent hardware results identify the
exact candidate in the investigation and release notes. See the
[recorded J5730DW builds](mfc-j5730dw-investigation.md#hardware-validation-on-2026-12-07).

Packages contain manufacturer content and are not manufacturer-signed or supported.
The project's MIT license does not grant redistribution rights for that content;
see [licensing scope](licensing.md).
