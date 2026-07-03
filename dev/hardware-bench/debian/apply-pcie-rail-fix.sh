#!/usr/bin/env bash
#
# apply-pcie-rail-fix.sh — run ON a Radxa Debian (BSP) ROCK 2A node.
#
# One-time bench bring-up step: enable the PCIe overlay and force the
# slot's `vcc3v3_pcie` rail `regulator-always-on`, so a USB card on the
# M.2-E/PCIe slot (the Gateworks GW16167 HaLow via a Waveshare
# PCIe-to-M.2-E HAT) stays powered. Without this the rk-pcie driver
# disables the rail ~2s after the (inevitable, no-PCIe-device) link-fail
# and the GW16167 USB drops off. See overlays/rock-2a-enable-pcie-rail-
# always-on.dts and the README for the full why.
#
# Idempotent: re-running when already applied is a no-op. Keeps a .orig
# backup. Requires sudo (use the NOPASSWD bench sudoers from the README).
#
# Usage (on the node):   sudo ./apply-pcie-rail-fix.sh   (then reboot)
# Or from the Mac:       scp apply-pcie-rail-fix.sh radxa@<ip>: && \
#                        ssh radxa@<ip> 'sudo bash apply-pcie-rail-fix.sh'

set -euo pipefail
DTBO_DIR=/boot/dtbo
NAME=rock-2a-enable-pcie
LIVE="$DTBO_DIR/$NAME.dtbo"
DISABLED="$DTBO_DIR/$NAME.dtbo.disabled"

command -v dtc >/dev/null || { echo "need dtc (apt install device-tree-compiler)"; exit 1; }

# Resolve the stock overlay (enabled or still .disabled on a fresh image).
SRC=""
[ -f "$LIVE" ] && SRC="$LIVE"
[ -z "$SRC" ] && [ -f "$DISABLED" ] && SRC="$DISABLED"
[ -n "$SRC" ] || { echo "no $NAME overlay found in $DTBO_DIR"; exit 1; }

# Already patched + enabled? (decompile the live one and grep)
if [ -f "$LIVE" ] && dtc -I dtb -O dts "$LIVE" 2>/dev/null | grep -q regulator-always-on; then
    echo "already applied: $LIVE has regulator-always-on"
    grep -q fdtoverlays /boot/extlinux/extlinux.conf && { echo "and overlay is in extlinux — nothing to do."; exit 0; }
fi

tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
cp "$SRC" "$tmp/in.dtbo"
dtc -I dtb -O dts "$tmp/in.dtbo" -o "$tmp/in.dts" 2>/dev/null

# Add regulator-always-on to the vcc3v3_pcie regulator if not present.
if ! grep -q regulator-always-on "$tmp/in.dts"; then
    sed -i '/regulator-name = "vcc3v3_pcie";/a regulator-always-on;' "$tmp/in.dts"
fi
grep -q regulator-always-on "$tmp/in.dts" || { echo "FAILED to insert regulator-always-on"; exit 1; }

dtc -I dts -O dtb "$tmp/in.dts" -o "$tmp/out.dtbo" 2>/dev/null
# Sanity: recompiled overlay must keep the gpio/supply fixups.
dtc -I dtb -O dts "$tmp/out.dtbo" 2>/dev/null | grep -q 'vcc3v3-pcie:gpio' \
    || { echo "recompiled overlay lost its fixups — refusing to install"; exit 1; }

# Back up the pristine stock overlay (whether it was $LIVE or still
# $DISABLED) before overwriting/removing it, so there's a recovery copy.
[ -f "$LIVE.orig" ] || cp "$SRC" "$LIVE.orig"
cp "$tmp/out.dtbo" "$LIVE"
[ -f "$DISABLED" ] && rm -f "$DISABLED" || true   # ensure it's the enabled name
u-boot-update
echo "==> installed $LIVE (vcc3v3_pcie regulator-always-on) + ran u-boot-update."
echo "    REBOOT, then verify:"
echo "      cat /sys/class/regulator/regulator.*/name | ... ; vcc3v3_pcie state should be 'enabled'"
echo "      lsusb | grep -i 325b   # GW16167 MM81xx HaLow present + stays"
