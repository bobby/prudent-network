#!/usr/bin/env bash
# /usr/local/sbin/prudent-firstboot.sh
#
# Debian/BSP analogue of the OpenWrt first-boot hook
# (../openwrt/files/etc/uci-defaults/99-prudent-firstboot). Runs once
# (gated by prudent-firstboot.service's .provisioned sentinel), via
# systemd oneshot, BEFORE prudent-meshd.service. Reuses the SAME
# prudent-meshd provisioning subcommands; only the OS glue (hostname,
# network) differs from the OpenWrt UCI version.
#
# Produces exactly the same on-device state as the OpenWrt hook:
#   /etc/prudent-mesh/keys/{ed25519,mldsa,x25519,mlkem}.pem  (0600, dir 0700)
#   /etc/prudent-mesh/site-root.cbor                          (stub, TOFU)
#   /etc/prudent-mesh/bootstrap.cbor                          (network_gid, ZERO peers)
# plus the per-node mesh ULA + radio PSKs templated from device.toml.
# Peers are added post-boot by ../pair-nodes.sh (TOFU). The mesh ULA is
# recorded to /etc/prudent-mesh/mesh.env and applied to mesh0 by the
# HaLow bring-up (Phase 3), since mesh0 doesn't exist until
# wpa_supplicant_s1g creates it.

set -eu

PM_DIR="/etc/prudent-mesh"
DEVICE_TOML="$PM_DIR/device.toml"
KEYS_DIR="$PM_DIR/keys"
BIN="/usr/bin/prudent-meshd"
SENTINEL="$PM_DIR/.provisioned"

[ -x "$BIN" ] || { echo "prudent-firstboot: $BIN missing" >&2; exit 1; }
if [ ! -f "$DEVICE_TOML" ]; then
    echo "prudent-firstboot: no device.toml; node unprovisioned" | systemd-cat -t prudent-firstboot
    touch "$SENTINEL"
    exit 0
fi

# Tiny TOML reader — same shape as the OpenWrt hook (no python/awk dep).
toml_get() {
    grep -E "^${1}[[:space:]]*=" "$DEVICE_TOML" | head -n1 \
        | sed -E "s/^${1}[[:space:]]*=[[:space:]]*\"?([^\"]*)\"?[[:space:]]*\$/\1/"
}

SERIAL="$(toml_get serial)"
NETWORK_GID="$(toml_get network_gid)"
MESH_ID="$(toml_get mesh_id)"
STA_SSID="$(toml_get sta_ssid)"      # configured Wi-Fi uplink (ADR-0077 Part B)
STA_PSK="$(toml_get sta_psk)"
ETH_IFACE="$(toml_get eth_iface)"; [ -n "$ETH_IFACE" ] || ETH_IFACE=end1
# Default to the shipped SSID when device.toml omits mesh_id — an empty value
# would template the S1G mesh config down to `ssid=""`, which fails the mesh
# join. (The radio config carries the `__MESH_ID__` token so a configured
# mesh_id gives each deployment a distinct L2 SSID.)
[ -n "$MESH_ID" ] || MESH_ID=prudent-halow
MESH_PSK="$(toml_get mesh_psk)"
LIAHONA_PSK="$(toml_get liahona_psk)"

[ -n "$NETWORK_GID" ] || { echo "prudent-firstboot: device.toml missing network_gid" >&2; exit 1; }

# 1. Four-PEM keyset (idempotent — never clobber an existing key).
mkdir -p "$KEYS_DIR"
[ -f "$KEYS_DIR/ed25519.pem" ] || "$BIN" genkey --out-dir "$KEYS_DIR"
chmod 0700 "$KEYS_DIR"

# 2. Stub site root (TOFU build still needs a decodable file; ADR-0068 §4).
[ -f "$PM_DIR/site-root.cbor" ] || "$BIN" gen-stub-site-root --out "$PM_DIR/site-root.cbor"

# 3. Bootstrap list: network_gid + ZERO peers (pair-nodes.sh fills it later).
[ -f "$PM_DIR/bootstrap.cbor" ] || \
    "$BIN" gen-bootstrap --out "$PM_DIR/bootstrap.cbor" --network-gid "$NETWORK_GID"

# 4. Hostname from serial.
[ -n "$SERIAL" ] && hostnamectl set-hostname "$SERIAL" 2>/dev/null || true

# 5. Per-node mesh ULA host id (the OpenWrt benchlink analogue, now on the
#    HaLow mesh0 iface). Derive ::N from the serial's trailing digits;
#    record for the HaLow bring-up to `ip -6 addr add` once mesh0 exists.
BENCH_HOSTID="$(printf '%s' "$SERIAL" | tr -cd '0-9' | sed 's/^0*//')"
[ -n "$BENCH_HOSTID" ] || BENCH_HOSTID=1
cat > "$PM_DIR/mesh.env" <<EOF
# Written by prudent-firstboot.sh — consumed by the HaLow bring-up.
MESH_IFACE=mesh0
MESH_ULA=fdab:cdef:1234:ffff::${BENCH_HOSTID}/64
MESH_ID=${MESH_ID}
EOF

# 6. Template the radio config PSKs in place (only where a placeholder exists).
# Escape the sed REPLACEMENT metacharacters (\, &, and the | delimiter) so a
# secret containing any of them substitutes literally instead of corrupting
# the expression or re-inserting the match. (Secrets are single-line PSKs.)
# NB: the validated S1G mesh config is OPEN (key_mgmt=NONE) — Prudent's TOFU
# layer is the security boundary — so it carries no __MESH_PSK__ placeholder and
# the substitution is a no-op there. Only warn about a missing PSK when the
# config actually expects one (a SAE variant with the placeholder present).
WPA_MESH="$PM_DIR/wpa_supplicant_s1g-mesh.conf"
HOSTAPD_LIAHONA="$PM_DIR/hostapd-liahona.conf"
sed_escape() { printf '%s' "$1" | sed -e 's/[\\&|]/\\&/g'; }
if [ -f "$WPA_MESH" ]; then
    if grep -q '__MESH_PSK__' "$WPA_MESH" && [ -z "$MESH_PSK" ]; then
        echo "prudent-firstboot: WARN $WPA_MESH expects a PSK but mesh_psk is empty" | systemd-cat -t prudent-firstboot
    fi
    sed -i "s|__MESH_ID__|$(sed_escape "$MESH_ID")|g; s|__MESH_PSK__|$(sed_escape "$MESH_PSK")|g" "$WPA_MESH"
fi
if [ -f "$HOSTAPD_LIAHONA" ]; then
    if grep -q '__LIAHONA_PSK__' "$HOSTAPD_LIAHONA" && [ -z "$LIAHONA_PSK" ]; then
        echo "prudent-firstboot: WARN $HOSTAPD_LIAHONA expects a PSK but liahona_psk is empty" | systemd-cat -t prudent-firstboot
    fi
    sed -i "s|__LIAHONA_PSK__|$(sed_escape "$LIAHONA_PSK")|g" "$HOSTAPD_LIAHONA"
fi

# 6b. Time sync: fill the chrony peer ULA (the OTHER bench node's static HaLow
# ULA — 2-node complement) into the image-baked chrony.conf template. This keeps
# both boards on a common clock; a >60 s inter-board skew silently rejects every
# RootAnnouncement (RK3528 has no RTC). See debian/timesync/chrony-prudent.conf.
CHRONY_CONF="/etc/chrony/chrony.conf"
if [ -f "$CHRONY_CONF" ] && grep -q '__PEER_ULA__' "$CHRONY_CONF"; then
    case "$BENCH_HOSTID" in
        1) PEER_HOSTID=2 ;;
        2) PEER_HOSTID=1 ;;
        *) PEER_HOSTID="" ;;
    esac
    if [ -n "$PEER_HOSTID" ]; then
        sed -i "s|__PEER_ULA__|fdab:cdef:1234:ffff::${PEER_HOSTID}|g" "$CHRONY_CONF"
        echo "prudent-firstboot: chrony peer = fdab:cdef:1234:ffff::${PEER_HOSTID}" | systemd-cat -t prudent-firstboot
    else
        # No 2-node complement for this host id (the static peer model is
        # 1<->2). Leaving the literal __PEER_ULA__ token in place would make
        # chrony fail to parse and never start — and with no RTC the node
        # would free-run and silently reject every RootAnnouncement. Strip
        # the fallback peer line instead; the NTP pools remain as the
        # primary source.
        sed -i '/__PEER_ULA__/d' "$CHRONY_CONF"
        echo "prudent-firstboot: WARN no 2-node chrony peer for host id ${BENCH_HOSTID}; dropped peer line, relying on NTP pools" | systemd-cat -t prudent-firstboot
    fi
    systemctl restart chrony 2>/dev/null || systemctl restart chronyd 2>/dev/null || true
fi

# 6c. Host network role manager (ADR-0077 Part B). Write netmgr.env (the STA
#     uplink SSID + iface names; everything else defaults in prudent-netmgr.sh)
#     and substitute the configured-Wi-Fi STA client config. An empty STA_SSID
#     means "no configured Wi-Fi" — prudent-netmgr then stays in Liahona-AP mode
#     whenever there's no Ethernet, which is the correct fallback.
cat > "$PM_DIR/netmgr.env" <<EOF
# Written by prudent-firstboot.sh — consumed by prudent-netmgr.sh (ADR-0077).
ETH_IFACE=${ETH_IFACE}
WLAN_IFACE=wlan0
MESH_IFACE=mesh0
TUN_IFACE=prdt0
# --- M5 federation (scoped federation adverts; see network/README.md) ------
# Uncomment on a federation CARRIER (a node with a link to a peer network):
#FED_IFACE="enx..."               # iface facing the peer network
#FED_ADDR="fd99:aabb::2/64"       # this node's address in the peer network
#FED_PREFIXES="fd99:aabb::/32"    # peer prefixes to advertise (space-separated)
#FED_PROBE_ADDR="fd99:aabb::1"    # optional liveness probe; unanswered = withdraw
#FED_NEXTHOP=""                   # optional next-hop router (default: on-link)
# On a node that is itself an INTERNET gateway, steer peer prefixes carried by
# OTHER nodes into the mesh (its uplink default would otherwise swallow them):
#FED_REMOTE_PREFIXES=""
EOF
# Emit STA_SSID shell-quoted: an SSID may contain spaces or shell metacharacters
# (e.g. "My Network"), and prudent-netmgr.sh sources this file — an unquoted
# value would be mis-split (STA_SSID=My, then `Network` run as a command) and
# the Wi-Fi uplink would never associate.
printf 'STA_SSID=%q\n' "$STA_SSID" >> "$PM_DIR/netmgr.env"
chmod 0600 "$PM_DIR/netmgr.env"
# Seed a default nftables uplink define so /etc/prudent-mesh/nftables.conf is
# loadable standalone: its `include "nft-uplink.conf"` precedes `flush ruleset`,
# so a missing file aborts the WHOLE ruleset (no NAT, no input allows). The
# default is the Ethernet iface; prudent-netmgr overwrites it with the live
# uplink on every role change.
printf 'define UPLINK = "%s"\n' "$ETH_IFACE" > "$PM_DIR/nft-uplink.conf"
STA_CONF="$PM_DIR/wpa_supplicant-sta.conf"
if [ -f "$STA_CONF" ]; then
    if [ -z "$STA_SSID" ]; then
        echo "prudent-firstboot: no sta_ssid; STA uplink disabled (Liahona-AP fallback)" | systemd-cat -t prudent-firstboot
    fi
    sed -i "s|__STA_SSID__|$(sed_escape "$STA_SSID")|g; s|__STA_PSK__|$(sed_escape "$STA_PSK")|g" "$STA_CONF"
fi

# 7. Log this node's identity (the pairing step reads it; also any time via
#    `prudent-meshd node-info`). Surface failures in the journal (no 2>/dev/null).
"$BIN" node-info --keys-dir "$KEYS_DIR" --network-gid "$NETWORK_GID" 2>&1 \
    | systemd-cat -t prudent-firstboot

touch "$SENTINEL"
echo "prudent-firstboot: provisioned ${SERIAL} (network_gid=${NETWORK_GID})" | systemd-cat -t prudent-firstboot
