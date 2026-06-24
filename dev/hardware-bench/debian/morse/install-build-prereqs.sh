#!/usr/bin/env bash
#
# install-build-prereqs.sh — make an Armbian (Ubuntu Resolute) minimal ROCK 2A
# node ready to build the out-of-tree Morse HaLow driver. Run ON the node (root).
#
# Why this exists (Armbian gap): the minimal image ships no compiler and no
# kernel headers, and the kernel is our CUSTOM mesh build — so the headers must
# come from the matching `linux-headers-vendor-rk35xx` .deb we built alongside
# the image, NOT from apt (apt's headers are a different build → vermagic /
# Module.symvers mismatch → morse.ko won't load). build-morse-driver.sh then
# finds /lib/modules/$(uname -r)/build and builds natively.
#
# The headers .deb MUST match the running kernel. For the current image that is
# the S95e8 build:
#   linux-headers-vendor-rk35xx_26.08.0-trunk_arm64__6.1.115-S95e8-*.deb
# (from dev/hardware-bench/armbian/output/debs/ — copy it to the node first).
#
# Usage (on the node):
#   ./install-build-prereqs.sh --headers-deb /tmp/linux-headers-vendor-rk35xx_*.deb
#
# Copy it over first, e.g. from the build host:
#   scp armbian/output/debs/linux-headers-vendor-rk35xx_*__6.1.115-S95e8-*.deb root@<ip>:/tmp/

set -euo pipefail

HEADERS_DEB=""
while [[ $# -gt 0 ]]; do
	case "$1" in
		--headers-deb) HEADERS_DEB="$2"; shift 2 ;;
		--headers-deb=*) HEADERS_DEB="${1#*=}"; shift ;;
		*) echo "install-build-prereqs.sh: unknown arg $1" >&2; exit 1 ;;
	esac
done

[[ "$(id -u)" -eq 0 ]] || { echo "run as root" >&2; exit 1; }

# 1. Build toolchain + wireless userspace the morse build/bring-up needs.
#    (iw for netdev mgmt; build-essential/bc/git/kmod/libssl-dev for the module.)
export DEBIAN_FRONTEND=noninteractive
echo "==> apt: installing build toolchain + iw + HaLow userspace build deps"
apt-get update
# build-essential…iw: morse_driver out-of-tree build + basic wireless tooling.
# libusb-1.0-0-dev: morse_cli (USB transport). pkg-config + the three libnl-3
# dev packages: wpa_supplicant_s1g (Morse hostap fork) link deps —
# libnl-route-3-dev is the easy-to-miss one; without it the wpa_supplicant_s1g
# target fails to link with `cannot find -lnl-route-3`.
apt-get install -y --no-install-recommends \
	build-essential bc git kmod libssl-dev iw pkg-config \
	libusb-1.0-0-dev libnl-3-dev libnl-genl-3-dev libnl-route-3-dev

# 2. Matching kernel headers (our custom build — install from the .deb).
KVER="$(uname -r)"
if [[ -d "/lib/modules/${KVER}/build" ]]; then
	echo "==> kernel headers already present: /lib/modules/${KVER}/build"
else
	[[ -n "$HEADERS_DEB" && -f "$HEADERS_DEB" ]] || {
		echo "ERROR: /lib/modules/${KVER}/build missing and no --headers-deb given." >&2
		echo "  Copy the MATCHING headers .deb to the node and pass --headers-deb <path>." >&2
		echo "  It must match the running kernel (${KVER}); for the current image:" >&2
		echo "    linux-headers-vendor-rk35xx_*__6.1.115-S95e8-*.deb" >&2
		exit 1; }
	echo "==> dpkg -i $HEADERS_DEB"
	dpkg -i "$HEADERS_DEB" || apt-get -f install -y
fi

# 3. Verify the build symlink resolves (the thing build-morse-driver.sh checks).
KSRC="/lib/modules/${KVER}/build"
if [[ -d "$KSRC" && -f "$KSRC/Module.symvers" ]]; then
	echo "==> ready: $KSRC (Module.symvers present)"
	echo "    next: morse/install-firmware.sh && morse/build-morse-driver.sh"
else
	echo "ERROR: $KSRC incomplete (no Module.symvers) — wrong headers .deb for ${KVER}?" >&2
	exit 1
fi
