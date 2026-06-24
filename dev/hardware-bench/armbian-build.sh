#!/usr/bin/env bash
# armbian-build.sh — build the H1 HaLow bench image for the Radxa ROCK 2A.
#
# Produces an Armbian Ubuntu Resolute (minimal/CLI) image on the rk35xx `vendor`
# kernel (6.1) with 802.11s mesh compiled in (CONFIG_MAC80211_MESH=y), via the
# `prudent-mesh-kernel` userpatches extension. No rk3528 distro ships mesh, so
# this rebuild is the whole point of the Armbian pivot — see ARMBIAN-HANDOFF.md.
#
# The Armbian build framework lives in the `armbian/` git submodule and forces
# USERPATCHES_PATH=${SRC}/userpatches (read-only). To keep OUR customization
# tracked in the prudent repo (and out of the submodule), the canonical config
# lives in `armbian-config/` and we MIRROR it into the submodule's `userpatches`
# before each build. (A symlink won't do: the build runs in Docker and Armbian
# bind-mounts ${SRC}/userpatches — a symlink pointing outside the submodule
# dangles inside the container. `userpatches/` is gitignored in the submodule,
# so the mirrored copy never dirties it.)
#
# On macOS, compile.sh auto-dispatches the actual build into Docker (OrbStack).
# Make sure the Docker daemon is running first.
#
# Usage:
#   dev/hardware-bench/armbian-build.sh                 # full build
#   dev/hardware-bench/armbian-build.sh KERNEL_ONLY=yes # just the kernel/deb
#   dev/hardware-bench/armbian-build.sh <EXTRA_VARS...> # any extra compile.sh args
set -euo pipefail

# Armbian's compile.sh demands Bash 5.x + GNU coreutils, which macOS lacks
# (system Bash is 3.2). If we're on stock macOS Bash, prepend the Homebrew
# bash/coreutils to PATH and re-exec ourselves under Bash 5.x.
if [[ "${BASH_VERSINFO[0]:-0}" -lt 5 && "$(uname)" == "Darwin" ]]; then
	BREW_PREFIX="$(/usr/bin/env brew --prefix 2>/dev/null || echo /opt/homebrew)"
	if [[ -x "${BREW_PREFIX}/bin/bash" ]]; then
		export PATH="${BREW_PREFIX}/opt/coreutils/libexec/gnubin:${BREW_PREFIX}/bin:${PATH}"
		exec "${BREW_PREFIX}/bin/bash" "${BASH_SOURCE[0]}" "$@"
	fi
	echo "ERROR: need Bash 5.x — run: brew install bash coreutils git" >&2
	exit 1
fi

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ARMBIAN_DIR="${HERE}/armbian"
USERPATCHES_SRC="${HERE}/armbian-config"

if [[ ! -x "${ARMBIAN_DIR}/compile.sh" ]]; then
	echo "ERROR: ${ARMBIAN_DIR}/compile.sh not found — is the submodule checked out?" >&2
	echo "  git submodule update --init dev/hardware-bench/armbian" >&2
	exit 1
fi

# Stage the HaLow-stack build inputs into the overlay dir (bind-mounted to
# /tmp/overlay inside the rootfs chroot, where customize-image.sh reads them).
# Single source of truth: debian/pins.env, debian/timesync/chrony-prudent.conf,
# and the PCIe overlay .dts — copied fresh each build so they never drift.
OVERLAY_STAGE="${USERPATCHES_SRC}/overlay"
mkdir -p "${OVERLAY_STAGE}"
cp "${HERE}/debian/pins.env"                                   "${OVERLAY_STAGE}/pins.env"
cp "${HERE}/debian/timesync/chrony-prudent.conf"              "${OVERLAY_STAGE}/chrony-prudent.conf"
cp "${USERPATCHES_SRC}/overlays/rk3528-rock-2a-enable-pcie-alwayson.dts" \
	"${OVERLAY_STAGE}/rk3528-rock-2a-enable-pcie-alwayson.dts"

# Mirror our config in as the submodule's userpatches (real dir, gitignored
# there). --delete so removed files don't linger; exclude the symlink-from-an-
# earlier-run and any build droppings.
rm -f "${ARMBIAN_DIR}/userpatches" 2>/dev/null || true # clear a stale symlink, if any
mkdir -p "${ARMBIAN_DIR}/userpatches"
rsync -a --delete \
	--exclude '.DS_Store' \
	"${USERPATCHES_SRC}/" "${ARMBIAN_DIR}/userpatches/"

# Armbian loop-mounts the rootfs (ext4) using the BUILD HOST kernel. Under
# OrbStack the VM kernel ships ext4 as a *module* the build container can't find
# on its own, so Armbian's host-compat `modprobe ext4` fails even though the VM
# supports it. Pre-load ext4 into the VM kernel (idempotent — persists until
# OrbStack restarts) so it appears in the kernel-wide /proc/filesystems and
# Armbian's `grep` passes before it ever reaches that failing modprobe.
if [[ "$(uname)" == "Darwin" ]] && command -v docker > /dev/null 2>&1; then
	if ! docker run --rm alpine grep -qw ext4 /proc/filesystems 2> /dev/null; then
		echo "[armbian-build] pre-loading ext4 into the Docker VM kernel…"
		docker run --rm --privileged -v /lib/modules:/lib/modules:ro alpine modprobe ext4 \
			|| echo "[armbian-build] WARN: ext4 pre-load failed; host-compat check may abort the build" >&2
	fi
fi

# Pre-flight: the rootfs apt step fails ("no installation candidate") when the
# build container is handed a dead HTTP proxy. That proxy is NOT from our shell
# env (an `unset http_proxy` does nothing) — OrbStack propagates the Mac's
# *active* HTTP proxy into containers at the daemon level. On the bench Mac the
# corporate VPN advertises an apt-cacher at 10.0.40.2:3142 that the container
# can't route to. So detect the real failure condition directly — a throwaway
# container being handed any proxy — and abort with the fix instead of burning a
# ~20-minute run. (When the VPN/proxy is off, no proxy is injected and apt goes
# direct.)
if [[ "$(uname)" == "Darwin" ]] && command -v docker > /dev/null 2>&1; then
	injected_proxy="$(docker run --rm busybox sh -c 'printf %s "${http_proxy}${HTTP_PROXY}${https_proxy}${HTTPS_PROXY}"' 2> /dev/null || true)"
	if [[ -n "${injected_proxy}" ]]; then
		echo "ERROR: the Docker VM is injecting an HTTP proxy into containers: ${injected_proxy}" >&2
		echo "       Armbian will point the image's apt at it and the rootfs build will fail." >&2
		echo "       Source is the Mac's active VPN / corporate proxy. Before building, either:" >&2
		echo "         • disconnect the VPN (or disable its HTTP-proxy push), or" >&2
		echo "         • disable OrbStack's proxy propagation, then retry." >&2
		exit 1
	fi
fi

cd "${ARMBIAN_DIR}"
exec ./compile.sh build \
	BOARD=rock-2a \
	BRANCH=vendor \
	RELEASE=resolute \
	BUILD_MINIMAL=yes \
	BUILD_DESKTOP=no \
	KERNEL_CONFIGURE=no \
	INSTALL_HEADERS=yes \
	ENABLE_EXTENSIONS=prudent-mesh-kernel \
	COMPRESS_OUTPUTIMAGE=sha,img \
	"$@"

# NB: INSTALL_HEADERS=yes is REQUIRED — BUILD_MINIMAL omits the kernel headers by
# default, but customize-image.sh builds the out-of-tree morse driver against
# them (/lib/modules/$kver/build). Without headers the image build aborts in the
# HaLow-stack step.
