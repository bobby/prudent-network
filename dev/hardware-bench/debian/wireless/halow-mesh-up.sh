#!/usr/bin/env bash
# halow-mesh-up.sh — bring up the GW16167 (Morse MM8108) as an 802.11s S1G mesh
# point via wpa_supplicant_s1g, and assign this node's overlay-peer ULA. Safe to
# run at boot (prudent-halow-mesh.service) or by hand; idempotent.
#
# US S1G channel 5 (904.5 MHz, 1 MHz BW). Open mesh — Prudent's TOFU/admission
# layer is the real security boundary.
#
# NB: do NOT create a new vif named mesh0 — systemd-udevd renames it back to
# wlx<mac> (predictable naming), which makes wpa lose it. Set type in place on
# the morse iface (whose name is MAC-derived and differs per board; detect it by
# driver = morse_usb).
set -euo pipefail

CONF=/etc/prudent-mesh/wpa_supplicant_s1g-mesh.conf
MESH_ENV=/etc/prudent-mesh/mesh.env

# The mesh config is load-bearing: without it wpa_supplicant_s1g cannot join
# the S1G mesh. Fail fast (and let systemd mark the unit failed) rather than
# limp on to ULA assignment + `exit 0` while the L2 link is silently down.
[ -r "$CONF" ] || { echo "ERROR: missing/unreadable mesh conf $CONF" >&2; exit 1; }

# --- find the morse iface (driver morse_usb); poll, since at boot it appears
#     asynchronously after the GW16167 USB device enumerates + modalias autoload.
find_morse_if() {
	for n in /sys/class/net/wl*; do
		[ -e "$n" ] || continue
		# The AIC8800 owns wlan0; the morse HaLow iface is the MAC-named
		# wlx<mac>. Skip wlan0 so a boot race where morse transiently grabs
		# wlan0 (before the AIC8800 driver settles) isn't mistaken for the
		# HaLow iface — that race brought the S1G mesh up on wlan0 and then the
		# unit failed (status 255) when the iface was renamed out from under it.
		[ "$(basename "$n")" = "wlan0" ] && continue
		d=$(basename "$(readlink -f "$n/device/driver" 2>/dev/null)" 2>/dev/null)
		case "$d" in morse*) basename "$n"; return 0 ;; esac
	done
	return 1
}
MIF=""
for _ in $(seq 1 30); do
	MIF="$(find_morse_if || true)"
	[ -n "$MIF" ] && break
	# nudge the module in case udev hasn't autoloaded it yet
	modprobe morse 2>/dev/null || true
	sleep 2
done
[ -n "$MIF" ] || { echo "ERROR: no morse iface (driver morse_usb) after 60s — GW16167 not enumerated?" >&2; exit 1; }
echo "morse iface=$MIF"

# --- (re)start wpa_supplicant_s1g on the morse iface as an S1G mesh point.
pkill -f "wpa_supplicant_s1g.*-i $MIF" 2>/dev/null || true
sleep 1
ip link set "$MIF" down 2>/dev/null || true
iw dev "$MIF" set type mp 2>/dev/null || iw dev "$MIF" set type mesh 2>/dev/null || true
mkdir -p /var/run/wpa_supplicant_s1g
wpa_supplicant_s1g -i "$MIF" -c "$CONF" -D nl80211 -B -f /tmp/wpa_s1g.log

# --- assign this node's mesh ULA (recorded by prudent-firstboot in mesh.env).
#     prudent-meshd peers over this address; the overlay (prdt0) rides it.
if [ -r "$MESH_ENV" ]; then
	# shellcheck source=/dev/null
	. "$MESH_ENV"
	if [ -n "${MESH_ULA:-}" ]; then
		ip -6 addr flush dev "$MIF" scope global 2>/dev/null || true
		ip -6 addr add "$MESH_ULA" dev "$MIF" 2>/dev/null || true
		echo "assigned $MESH_ULA on $MIF"
	fi
fi
ip link set "$MIF" up 2>/dev/null || true

# --- brief status (non-fatal).
sleep 5
echo "=== $MIF ==="; ip -br addr show "$MIF" 2>/dev/null || true
echo "=== peers ==="; iw dev "$MIF" station dump 2>/dev/null | grep -E "Station|mesh plink|signal:" || echo "  (no peers yet — needs the other node up)"
exit 0
