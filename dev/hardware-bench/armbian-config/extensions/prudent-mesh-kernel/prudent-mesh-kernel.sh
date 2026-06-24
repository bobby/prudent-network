#!/usr/bin/env bash
# prudent-mesh-kernel — Armbian userpatches extension for the H1 HaLow bench.
#
# Why this exists: NO rk3528 distro ships CONFIG_MAC80211_MESH, and `mac80211`
# is the load-bearing piece for *real* 802.11s over the Gateworks GW16167
# (Morse MM8108) HaLow radio. `mac80211` is built into the kernel, so there is
# no module/overlay shortcut — the mesh code must be compiled in at kernel-build
# time. This extension does exactly that, plus neutralizes a build-environment
# apt-proxy hazard (see the proxy hooks below).
#
# See dev/hardware-bench/ARMBIAN-HANDOFF.md for the full bench context.

# --- 1. Enable 802.11s mesh in the kernel ------------------------------------
#
# The `custom_kernel_config` hook point is invoked by
# lib/functions/compilation/kernel-config.sh::call_extensions_kernel_config,
# which declares the opts_y/opts_m/opts_n arrays in the parent scope and applies
# them (only when a .config is present) before `make olddefconfig`. Appending to
# those arrays is the idiomatic, twice-call-safe path.
function custom_kernel_config__prudent_enable_80211s_mesh() {
	display_alert "prudent-mesh-kernel" "enabling 802.11s mesh (CONFIG_MAC80211_MESH=y)" "info"

	# The rk35xx vendor config is a savedefconfig-style minimal config that omits
	# the soft-MAC parents (they appear only via their *_DEBUGFS children). Force
	# the wireless stack present so olddefconfig keeps MAC80211_MESH instead of
	# silently dropping it for an unmet dependency.
	opts_m+=("CONFIG_CFG80211" "CONFIG_MAC80211")

	# The payoff: 802.11s mesh networking compiled into mac80211.
	opts_y+=("CONFIG_MAC80211_MESH")
}

# --- 2. Keep a build-host apt proxy out of the image -------------------------
#
# Root cause we hit and fixed: when the bench Mac's VPN is active it advertises
# an apt-cacher proxy (10.0.40.2:3142) that the build container can't route to.
# If Armbian sees that proxy at rootfs-creation time it (a) derives APT_PROXY_ADDR
# from http_proxy and (b) mmdebstrap BAKES `Acquire::http::Proxy` into the
# rootfs's /etc/apt/apt.conf.d/99mmdebstrap. That rootfs gets CACHED, so every
# later build inherits the dead proxy and the apt step fails with "no
# installation candidate" — even with all proxy env vars empty. Two guards:

# Preventive: force the build container's proxy env empty so APT_PROXY_ADDR is
# never derived (so a fresh rootfs is never poisoned). Runs on the host stage
# just before `docker run`; docker.sh adds its own `--env http_proxy=...` first,
# and Docker honours the LAST --env, so these empties win.
function host_pre_docker_launch__prudent_no_apt_proxy() {
	DOCKER_EXTRA_ARGS+=(
		"--env" "http_proxy="
		"--env" "https_proxy="
		"--env" "HTTP_PROXY="
		"--env" "HTTPS_PROXY="
		"--env" "APT_PROXY_ADDR="
	)
}

# Curative: strip any baked-in apt proxy drop-in from the (possibly cached)
# rootfs before the distribution-agnostic apt step, so apt goes direct. Runs
# inside the container with the chroot at ${SDCARD}.
function pre_install_distribution_specific__prudent_strip_apt_proxy() {
	declare proxy_files
	proxy_files="$(grep -rlsiE 'Acquire::[a-z]*::?Proxy' "${SDCARD}/etc/apt/" 2> /dev/null || true)"
	if [[ -n "${proxy_files}" ]]; then
		display_alert "prudent-mesh-kernel" "removing stale apt proxy drop-in(s): ${proxy_files//$'\n'/ }" "warn"
		# shellcheck disable=SC2086
		run_host_command_logged rm -fv ${proxy_files}
	fi
}
