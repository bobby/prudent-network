#!/usr/bin/env bash
#
# Install the MM8108 firmware + board-config files (BCFs) the Morse driver
# loads. Run ON the node. PUBLIC prebuilt binaries (no portal/EULA).
#
# IMPORTANT (found on the GW16167 bench, 2026-06): the repo Makefile's
# `install` target hardcodes ONLY firmware/mm6108.bin, so `make install` does
# NOT lay down the MM8108 firmware the GW16167 needs — the driver then requests
# morse/mm8108b2-rl.bin and fails -2. The mm8108 blobs AND per-board BCFs
# (e.g. bcf_boardtype_0807.bin) DO exist in the repo, just uninstalled. So we
# copy ALL firmware/*.bin + ALL bcf/**/*.bin into MORSE_FW_DIR explicitly.

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
source "$SCRIPT_DIR/../pins.env"

SRC="$HOME/morse-firmware"
echo "==> cloning $MORSE_FW_REPO @ $MORSE_FW_REF"
rm -rf "$SRC"
git clone --depth 1 --branch "$MORSE_FW_REF" "$MORSE_FW_REPO" "$SRC"
cd "$SRC"

echo "==> installing ALL firmware + BCFs → $MORSE_FW_DIR (not just make install's mm6108 subset)"
sudo install -d -m0755 "$MORSE_FW_DIR"
# Flatten every firmware blob + every BCF into MORSE_FW_DIR. The driver loads
# them by bare filename (morse/mm8108b2-rl.bin, morse/bcf_boardtype_0807.bin),
# so a flat copy of the whole set lets it pick what the detected chip+board need.
# `-xtype f` (NOT `-type f`): the per-board BCFs are SYMLINKS into the generic
# set (e.g. bcf_boardtype_0807.bin -> bcf_mf15457.bin). `-type f` skips symlinks,
# so the driver's requested morse/bcf_boardtype_0807.bin ends up missing and the
# probe fails -2 even though the firmware loaded. `-xtype f` matches symlinks
# whose target is a regular file; `install` then copies the dereferenced content.
# (Found on the GW16167 Armbian bench, 2026-06.)
find firmware bcf -xtype f -name '*.bin' -print0 | sudo xargs -0 -I{} install -m0644 {} "$MORSE_FW_DIR/"

# `|| true`: diagnostic listing — don't let `set -o pipefail` abort the
# (already-successful) install if the pipe closes early (SIGPIPE on ls).
echo "==> installed $(ls -1 "$MORSE_FW_DIR" 2>/dev/null | wc -l | tr -d ' ') files; MM8108 + boardtype BCFs:"
{ ls -1 "$MORSE_FW_DIR" 2>/dev/null | grep -E 'mm8108|boardtype' | sed 's/^/  /'; } || true
echo
echo "NOTE: the driver auto-selects the BCF by detected board type (the GW16167"
echo "      reports 0807 → bcf_boardtype_0807.bin, now installed). All board"
echo "      types are present; confirm TX power/antenna/region suit your region"
echo "      (see morse_driver firmware.c for the selection logic)."
