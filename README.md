# Proxmark3 Mini App

Small macOS helper for RRG/Iceman Proxmark3 tooling. It can install/check tools,
sync the official source repo, diagnose the connected device, flash stable
Homebrew or size-matched generic firmware, and open guided menus for owned or
authorized test cards.

## Commands

```sh
./pm3mini
./pm3mini --autonomous
./pm3mini --install-tools
./pm3mini --sync-source
./pm3mini --diagnose
./pm3mini --detect-hardware
./pm3mini --firmware-info
./pm3mini --build-firmware-profile generic-256-lf
./pm3mini --build-firmware-profile generic-256-hf-mf
./pm3mini --repair-firmware --firmware-profile generic-256-lf
./pm3mini --flash-firmware
./pm3mini --scan-card hf
./pm3mini --scan-card lf
./pm3mini --scan-card both
./pm3mini --dry-run --autonomous
```

Use `--yes` only when you want to bypass destructive confirmation prompts.
Firmware flashing, tag writes, wipes, and restores are otherwise gated by typed
confirmation.

## Guided Workflows

The main menu exposes:

- `Start here`: scans the card and recommends the correct next menu.
- `Scan only`: runs `hw tune`, then guided HF/LF scans and summarizes protocol, UID/ID, and next action.
- `Clone LF Card`: reads EM410x, HID Prox, or AWID source cards first, asks for blank type, detects writable blanks, writes only after `WRITE`, then reads back.
- `MIFARE Classic Lab Copy`: identifies cards, then the recommended dump flow automatically runs `hf mf fchk <size> --dump`, uses the generated key file, and saves the dump under `data/cards/`.
- Other common HF/LF types such as NTAG/Ultralight, DESFire, ISO15693, iCLASS, FeliCa, LEGIC, Indala, ioProx, and similar LF formats are identified with a plain explanation, but no one-click clone flow is exposed in v1.
- `Troubleshoot / firmware repair`: installs/checks tools, syncs source, detects hardware, verifies firmware fit, and diagnoses PM3 output.
- `Advanced / Raw PM3`: opens maintenance commands and a raw PM3 shell.

The app intentionally does not expose brute-force, reader-attack, sniffing, or
unattended credential-harvesting workflows in v1.

## Data

Runtime logs are written to `data/logs/`. Proxmark commands launched by this app
run from `data/`, so generated dumps and key files stay inside the project.
If the app cannot write to `data/`, it falls back to `~/.pm3mini/ProxMark3 RDV/`.

For MIFARE Classic, each automatic dump attempt creates a timestamped
`data/cards/<timestamp>/summary.json`. If PM3 reports a missing
`hf-mf-<UID>-key.bin`, rerun the recommended auto dump path; the manual dump
option is only for key files you already have.

## Firmware Selection And Repair

Firmware is selected from live device evidence and installed/synced files, not
from photos. The app first tries `hw version`; if the client cannot handshake,
it uses recent Proxmark bootloader logs such as `Permitted flash range:
0x00100000-0x00140000`.

For a detected 256 KB generic Proxmark3, the full Homebrew image is too large.
The app builds and caches smaller source-based profiles under `data/firmware/`:

- `generic-256-lf`: LF-focused image.
- `generic-256-hf-mf`: ISO14443A/MIFARE-focused image.

For RDV4 or other large-flash boards, the default firmware bundle is the stable
RRG/Iceman Homebrew install:

```text
/opt/homebrew/share/proxmark3/firmware/bootrom.elf
/opt/homebrew/share/proxmark3/firmware/fullimage.elf
```

Run `./pm3mini --firmware-info` to see the exact bundle, version, paths, and
short SHA-256 hashes before flashing. Run `./pm3mini --repair-firmware` to
detect hardware, reject non-fitting images, and flash bootrom then fullimage
separately after destructive confirmation.

## Source Sync

`--sync-source` searches this workspace for an existing Git checkout whose
remote matches `RfidResearchGroup/proxmark3`. If none is found, it clones:

```text
https://github.com/RfidResearchGroup/proxmark3.git
```

Dirty source checkouts are fetched but not pulled unless `--yes` is supplied.

## Tests

```sh
python3 -m unittest discover -s tests -v
```
