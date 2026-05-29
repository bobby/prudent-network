#!/usr/bin/env bash
#
# Build a flashable OpenWrt image for the Radxa ROCK 2A carrying
# prudent-meshd, for the H1 hardware bench. Adapted from
# glassfire/mesh/image/build-image.sh.
#
# Two paths:
#   (default) ImageBuilder fast path — assembles prebuilt OpenWrt
#             packages + our rootfs overlay (which carries the
#             host-cross-compiled prudent-meshd binary). Good for
#             Stages 1-2 (boot + Ethernet TOFU peering). Does NOT
#             include the HaLow driver.
#   --from-source — full openwrt.git build with the morsemicro-mm8108
#             kmod + mac80211 S1G patches. Required for Stages 3-5
#             (HaLow). Slow (~1h) and needs ~20-30 GB free disk.
#
# The prudent-meshd binary is cross-compiled on the HOST via
# cargo-zigbuild to aarch64-unknown-linux-musl (statically linked), NOT
# in Docker (ADR-0073). Requires: cargo-zigbuild, zig, docker, the
# aarch64-unknown-linux-musl rustup target.
#
# Usage:
#   ./build-image.sh                 # ImageBuilder fast path (Stages 1-2)
#   ./build-image.sh --from-source   # full build incl. HaLow driver (Stages 3+)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$SCRIPT_DIR"
# shellcheck source=/dev/null
source "$SCRIPT_DIR/pins.env"

FROM_SOURCE=0
[[ "${1:-}" == "--from-source" ]] && FROM_SOURCE=1

require() { command -v "$1" >/dev/null 2>&1 || { echo "missing prerequisite: $1" >&2; exit 1; }; }
require cargo-zigbuild
require docker

# 1) Cross-compile prudent-meshd → aarch64-musl (TOFU build: NO
#    admission-trust feature → TrustMode::TofuOpen).
echo "==> cross-compiling prudent-meshd → $RUST_TARGET (cargo-zigbuild, TOFU)"
( cd "$REPO_ROOT" && cargo zigbuild \
    -p prudent-mesh --features daemon --bin prudent-meshd \
    --target "$RUST_TARGET" --release )
BIN="$REPO_ROOT/target/$RUST_TARGET/release/prudent-meshd"
[[ -f "$BIN" ]] || { echo "cross-compiled binary missing: $BIN" >&2; exit 1; }
echo "    $(file "$BIN")"

# 2) Stage the rootfs overlay: copy openwrt/files/ + drop the binary.
STAGING="$SCRIPT_DIR/target/.staging"
rm -rf "$STAGING"; mkdir -p "$STAGING/usr/bin"
cp -R "$SCRIPT_DIR/openwrt/files/." "$STAGING/"
cp "$BIN" "$STAGING/usr/bin/prudent-meshd"
chmod +x "$STAGING/usr/bin/prudent-meshd"
find "$STAGING/etc/init.d" "$STAGING/etc/uci-defaults" -type f -exec chmod +x {} +
echo "==> staged rootfs overlay at $STAGING"

mkdir -p "$SCRIPT_DIR/target"
IMG_OUT="$SCRIPT_DIR/target/image-prudent-${IMAGE_REV}.img"

if [[ "$FROM_SOURCE" -eq 1 ]]; then
    cat >&2 <<'EOF'
==> --from-source: full openwrt.git build (HaLow driver path).
    This integrates morsemicro-mm8108 (morse.ko + dot11ah.ko) + the
    mac80211 S1G patches required for the GW16167. It is NOT yet
    scripted end-to-end — see dev/hardware-bench/README.md "Stage 3:
    HaLow driver" for the steps (clone OpenWrt @ $OPENWRT_REV, add the
    morse_driver package + Morse mac80211 patches, select
    kmod-morsemicro-mm8108, `make`). Pin MORSE_DRIVER_REV in pins.env
    first. Needs ~20-30 GB free disk.
EOF
    exit 2
fi

# 3) ImageBuilder fast path (Stages 1-2). Base packages only — no HaLow.
echo "==> OpenWrt ImageBuilder ($IMAGEBUILDER_DOCKER) profile=$OPENWRT_PROFILE"
IB_OUT="$SCRIPT_DIR/target/.imagebuilder"; rm -rf "$IB_OUT"; mkdir -p "$IB_OUT"
PKGS="base-files busybox dropbear dnsmasq mtd netifd uci ca-bundle \
wpa-supplicant-mesh hostapd kmod-mac80211 wireless-tools iw procd bash \
kmod-tun kmod-usb-core kmod-usb2"
docker run --rm \
    -v "$STAGING:/prudent-files:ro" \
    -v "$IB_OUT:/builder/bin" \
    "$IMAGEBUILDER_DOCKER" \
    sh -c "make image PROFILE='$OPENWRT_PROFILE' PACKAGES='$PKGS' FILES=/prudent-files EXTRA_IMAGE_NAME='prudent-${IMAGE_REV}'"

# 4) Locate + gunzip the rockchip sysupgrade image.
SEARCH="$IB_OUT/targets/$OPENWRT_TARGET"
FOUND=""
for v in ext4-sysupgrade squashfs-sysupgrade ext4-combined squashfs-combined; do
    for c in "$SEARCH"/*prudent-${IMAGE_REV}*"$v"*.img.gz; do
        [[ -f "$c" ]] && { FOUND="$c"; break 2; }
    done
done
[[ -n "$FOUND" ]] || { echo "no image produced in $SEARCH" >&2; ls -la "$SEARCH" >&2; exit 1; }
# OpenWrt combined images carry trailing padding → gunzip exits 2 with
# "trailing garbage"; accept that.
gunzip -c "$FOUND" > "$IMG_OUT" || { rc=$?; [[ "$rc" -eq 2 ]] || exit "$rc"; }

if command -v sha256sum >/dev/null; then sha256sum "$IMG_OUT" > "$IMG_OUT.sha256";
else shasum -a 256 "$IMG_OUT" > "$IMG_OUT.sha256"; fi

echo "==> built $IMG_OUT"
echo "    flash with: ./flash-device.sh --device=/dev/diskN --serial=PM-HW-0001 \\"
echo "                  --network-gid=cafebabe11 --mesh-psk=<psk>"
