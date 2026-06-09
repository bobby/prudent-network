#!/usr/bin/env bash
#
# Build + install the Morse Micro HaLow driver for the GW16167 (MM8108, USB)
# on a Radxa Debian (BSP) ROCK 2A node. Run ON the node.
#
# Gateworks confirmed no prebuilt package exists for generic Debian — build
# from source, from the GATEWORKS fork (GW16167-correct config). The first
# manual attempt failed on `mmrc-submodule/src/core/mmrc.h: No such file`
# because of a --depth-1 clone WITHOUT submodules; this script clones with
# --recurse-submodules. Native aarch64 build for USB (no cross-compile).
#
# Prereqs (present on the Radxa BSP image): gcc make git +
# linux-headers-$(uname -r) (/lib/modules/$(uname -r)/build).
#
# Run firmware install FIRST (../morse/install-firmware.sh) or alongside —
# the .ko won't bring a phy up without /lib/firmware/morse populated.

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
source "$SCRIPT_DIR/../pins.env"

KSRC="/lib/modules/$(uname -r)/build"
[ -d "$KSRC" ] || { echo "kernel headers missing at $KSRC (apt install linux-headers-$(uname -r))" >&2; exit 1; }

SRC="$HOME/morse_driver"
echo "==> cloning $MORSE_DRIVER_REPO @ $MORSE_DRIVER_REF (with submodules)"
rm -rf "$SRC"
git clone --recurse-submodules --branch "$MORSE_DRIVER_REF" "$MORSE_DRIVER_REPO" "$SRC"
cd "$SRC"
# Belt + suspenders in case the branch's .gitmodules needs an explicit init.
git submodule update --init --recursive

echo "==> building (native aarch64, USB)"
# CONFIG_MORSE_VENDOR_COMMAND=y is REQUIRED: wiphy.c/mesh.c/bss_stats.c call
# morse_vendor_* unconditionally, but vendor.o is gated on this flag — without
# it the per-object build succeeds then modpost dies with ~10 undefined
# morse_vendor_* symbols. (Found on the GW16167 bench, 2026-06.)
make KERNEL_SRC="$KSRC" \
     CONFIG_WLAN_VENDOR_MORSE=m \
     CONFIG_MORSE_USB=y \
     CONFIG_MORSE_USER_ACCESS=y \
     CONFIG_MORSE_VENDOR_COMMAND=y \
     -j"$(nproc)"

echo "==> built modules:"; find . -name '*.ko' -printf '  %p\n'

echo "==> installing modules + depmod"
# Don't hide the modules_install error (no 2>/dev/null): if it falls back to
# the manual copy, the operator needs to see WHY the proper install failed.
if ! sudo make KERNEL_SRC="$KSRC" modules_install; then
    echo "==> modules_install failed; falling back to manual copy into extra/"
    DST="/lib/modules/$(uname -r)/extra"; sudo mkdir -p "$DST"
    kos="$(find . -name '*.ko')"
    [ -n "$kos" ] || { echo "no .ko built — build did not produce modules" >&2; exit 1; }
    find . -name '*.ko' -exec sudo cp {} "$DST/" \;
fi
sudo depmod -a

echo "==> done. After firmware is in $MORSE_FW_DIR:"
echo "      sudo modprobe morse            # USB is built into morse.ko (NOT morse_usb);"
echo "                                     # pulls in dot11ah. Creates wlanN (Morse OUI 0c:bf:74)."
echo "      /sbin/iw dev                   # HaLow netdev (iw lives in /sbin, off the ssh PATH)"
echo "      dmesg | grep -i morse          # MM8108 registering + firmware/BCF load"
echo "  NOTE: the phy presents dot11ah-TRANSLATED 5 GHz channels to mac80211;"
echo "        the RF is really sub-1 GHz S1G. Use morse_cli for real S1G channels."
