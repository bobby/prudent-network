#!/usr/bin/env bash
#
# Bring up the 802.11s HaLow mesh on a Radxa Debian bench node and assign the
# node's mesh ULA. Run ON the node (root). Idempotent.
#
#   1. start wpa_supplicant_s1g with the rendered mesh conf  (creates mesh0)
#   2. wait for mesh0 to appear
#   3. assign the per-node mesh ULA recorded in mesh.env by firstboot
#
# Phase-3 L2 check after this:  iw dev mesh0 station dump   (peer present)
# Then pair Prudent over it:    pair-nodes.sh --iface mesh0 \
#                                  --restart-cmd 'systemctl restart prudent-meshd'

set -euo pipefail

CONF="${MESH_CONF:-/etc/prudent-mesh/wpa_supplicant_s1g-mesh.conf}"
ENVF="${MESH_ENV:-/etc/prudent-mesh/mesh.env}"
IFACE="${MESH_IFACE:-mesh0}"
WPA_BIN="${WPA_S1G_BIN:-wpa_supplicant_s1g}"

[ -r "$CONF" ] || { echo "missing mesh conf $CONF (run firstboot/deploy first)" >&2; exit 1; }

# 1. wpa_supplicant_s1g (mesh0 is created by the driver/supplicant).
if ! pgrep -af "$WPA_BIN.*$CONF" >/dev/null; then
    echo "==> starting $WPA_BIN on $IFACE"
    "$WPA_BIN" -B -i "$IFACE" -c "$CONF" -D nl80211
fi

# 2. wait for the iface.
for _ in $(seq 1 20); do
    ip link show "$IFACE" >/dev/null 2>&1 && break
    sleep 0.5
done
ip link show "$IFACE" >/dev/null 2>&1 || { echo "$IFACE did not appear" >&2; exit 1; }
ip link set "$IFACE" up

# 3. assign the mesh ULA (MESH_ULA=fd<gid>::N/64, written by firstboot).
if [ -r "$ENVF" ]; then
    # shellcheck source=/dev/null
    . "$ENVF"
    if [ -n "${MESH_ULA:-}" ]; then
        ip -6 addr replace "$MESH_ULA" dev "$IFACE"
        echo "==> $IFACE up, mesh ULA $MESH_ULA"
    fi
else
    echo "WARN: $ENVF absent — mesh ULA not assigned (firstboot writes it)" >&2
fi

echo "==> L2 check: iw dev $IFACE station dump"
