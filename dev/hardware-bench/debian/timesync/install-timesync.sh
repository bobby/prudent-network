#!/usr/bin/env bash
# install-timesync.sh — install + activate the Prudent bench time-sync layer on a
# booted ROCK 2A. Run on the device (as root). Idempotent.
#
# Fixes the clock-skew trap: RK3528 has no battery RTC, so without this every
# reboot resets the clock and a >60 s inter-board skew silently rejects every
# RootAnnouncement -> no tree routing. See chrony-prudent.conf for the full why.
#
# Layers installed:
#   1. chrony      — track public NTP over the WiFi substrate + symmetric-peer the
#                    OTHER bench node over its static HaLow ULA (consensus if the
#                    internet blips). Steps the clock at any offset.
#   2. fake-hwclock— persist the clock across reboots so a cold boot starts near the
#                    last-known time instead of the build epoch.
#   3. prudent-timesync.service + a prudent-meshd drop-in — order the mesh daemon
#                    AFTER the clock is stepped/synced.
#
# Usage:  ./install-timesync.sh [--peer-ula <ULA>]
#   --peer-ula  override the auto-derived peer address (default: the 2-node
#               complement of this board's MESH_ULA in /etc/prudent-mesh/mesh.env).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
DEBIAN_DIR="$(cd "$HERE/.." && pwd)"
MESH_ENV=/etc/prudent-mesh/mesh.env
PEER_ULA=""

while [ $# -gt 0 ]; do
	case "$1" in
		--peer-ula) PEER_ULA="$2"; shift 2 ;;
		*) echo "install-timesync.sh: unknown arg $1" >&2; exit 1 ;;
	esac
done

# 1. Derive this board's HaLow host id from mesh.env, then the peer (2-node
#    complement: 1<->2). MESH_ULA looks like fdab:cdef:1234:ffff::1/64.
if [ -z "$PEER_ULA" ]; then
	[ -r "$MESH_ENV" ] || { echo "ERROR: $MESH_ENV not found and no --peer-ula given" >&2; exit 1; }
	# shellcheck disable=SC1090
	. "$MESH_ENV"
	prefix="${MESH_ULA%::*}"                 # fdab:cdef:1234:ffff
	host="${MESH_ULA##*::}"; host="${host%%/*}"   # 1 (or 2)
	case "$host" in
		1) peer_host=2 ;;
		2) peer_host=1 ;;
		*) echo "ERROR: unexpected MESH_ULA host '$host'; pass --peer-ula explicitly" >&2; exit 1 ;;
	esac
	PEER_ULA="${prefix}::${peer_host}"
fi
echo "==> this board MESH_ULA=${MESH_ULA:-?}  ->  chrony peer = $PEER_ULA"

# 2. Packages.
echo "==> apt: chrony + fake-hwclock"
apt-get update -qq
apt-get install -y --no-install-recommends chrony fake-hwclock

# 3. chrony config (back up the distro original once, then install ours).
if [ -f /etc/chrony/chrony.conf ] && [ ! -f /etc/chrony/chrony.conf.orig ]; then
	cp -a /etc/chrony/chrony.conf /etc/chrony/chrony.conf.orig
fi
sed "s|__PEER_ULA__|${PEER_ULA}|g" "$HERE/chrony-prudent.conf" > /etc/chrony/chrony.conf
echo "==> wrote /etc/chrony/chrony.conf (peer $PEER_ULA)"

# 4. systemd units: the wait-for-sync oneshot + the prudent-meshd ordering drop-in.
install -m644 "$DEBIAN_DIR/systemd/prudent-timesync.service" /etc/systemd/system/prudent-timesync.service
install -d /etc/systemd/system/prudent-meshd.service.d
install -m644 "$DEBIAN_DIR/systemd/prudent-meshd.service.d/10-after-timesync.conf" \
	/etc/systemd/system/prudent-meshd.service.d/10-after-timesync.conf

systemctl daemon-reload
systemctl enable --now chrony >/dev/null 2>&1 || systemctl enable --now chronyd
systemctl enable fake-hwclock >/dev/null 2>&1 || true
systemctl enable prudent-timesync.service >/dev/null 2>&1 || true

# 5. Step the clock now + persist it.
chronyc makestep >/dev/null 2>&1 || true
sleep 2
fake-hwclock save 2>/dev/null || true

echo "==> done. sources:"
chronyc -n sources 2>/dev/null || true
echo "    tracking: $(chronyc tracking 2>/dev/null | sed -n 's/^System time *: //p')"
echo "    NEXT: this only takes full effect after both boards run it; a reboot will"
echo "          now come up clock-synced and prudent-meshd waits for it."
