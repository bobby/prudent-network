#!/usr/bin/env bash
#
# Install the MM8108 firmware + board-config files (BCFs) the Morse driver
# loads. Run ON the node. PUBLIC prebuilt binaries (no portal/EULA) — the
# repo's Makefile installs the standard firmware (mm8108b2-rl.bin) + BCFs to
# /lib/firmware/morse (= MORSE_FW_DIR the driver reads).

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
source "$SCRIPT_DIR/../pins.env"

SRC="$HOME/morse-firmware"
echo "==> cloning $MORSE_FW_REPO @ $MORSE_FW_REF"
rm -rf "$SRC"
git clone --depth 1 --branch "$MORSE_FW_REF" "$MORSE_FW_REPO" "$SRC"
cd "$SRC"

echo "==> make install → $MORSE_FW_DIR"
sudo make install

# `|| true`: this is a diagnostic listing — don't let `set -o pipefail` abort
# the (already-successful) install if MORSE_FW_DIR is absent or `head` closes
# the pipe early (SIGPIPE on ls/sed).
echo "==> installed:"; { ls -1 "$MORSE_FW_DIR" 2>/dev/null | sed 's/^/  /' | head -20; } || true
echo
echo "NOTE: confirm the right board-config (BCF) for the GW16167 is present"
echo "      (TX power, antenna, region) — see the repo's bcf/ subdirs. If the"
echo "      GW16167 needs a specific bcf_*.bin, copy it into $MORSE_FW_DIR"
echo "      (the driver picks bcf by board id/serial; see morse_driver firmware.c)."
