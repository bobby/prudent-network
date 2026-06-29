#!/usr/bin/env bash
#
# Pair two booted prudent-meshd nodes for TOFU peering over a chosen
# link, from the build host over SSH. This is the post-boot half of the
# two-node bring-up: first-boot generated each node's keyset + an
# empty-peer bootstrap list; this script exchanges thumbprints and
# rewrites each node's bootstrap.cbor to point at the other, then
# restarts the daemons.
#
# Why a separate step (not baked at flash time): each node's
# pubkey_thumbprint is derived from a keyset generated ON-DEVICE at first
# boot, so neither node knows the other's thumbprint until both have
# booted. mDNS auto-discovery is not wired into the daemon `run` path
# (ADR-0073), so we pair explicitly.
#
# Usage:
#   pair-nodes.sh --gid cafebabe11 --iface eth0 \
#       --node root@192.168.1.50 --node root@192.168.1.51
#
#   --iface eth0   : Stage 2 (peer over Ethernet)
#   --iface mesh0  : Stage 5 (peer over the 802.11s HaLow mesh)
#
#   --restart-cmd  : how to restart the daemon on each node. Default is the
#                    OpenWrt procd path; pass the systemd form on Debian:
#                      --restart-cmd 'systemctl restart prudent-meshd'
#
# The peer reach ADDRESS is each node's global/ULA IPv6 on <iface> (where
# its QUIC endpoint, bound to [::]:16384, is reachable). The mesh OVERLAY
# address (prdt0) is the thing being established and is NOT used here.

set -euo pipefail

GID=""
IFACE="eth0"
PORT="16384"
KEYS_DIR="/etc/prudent-mesh/keys"
PM_DIR="/etc/prudent-mesh"
RESTART_CMD="/etc/init.d/prudent-meshd restart"
NODES=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --gid)         GID="$2"; shift 2 ;;
        --iface)       IFACE="$2"; shift 2 ;;
        --port)        PORT="$2"; shift 2 ;;
        --restart-cmd) RESTART_CMD="$2"; shift 2 ;;
        --node)        NODES+=("$2"); shift 2 ;;
        *) echo "pair-nodes.sh: unknown arg $1" >&2; exit 1 ;;
    esac
done

if [[ -z "$GID" || "${#NODES[@]}" -ne 2 ]]; then
    echo "usage: pair-nodes.sh --gid <hex10> [--iface eth0|mesh0] [--port 16384] [--restart-cmd <cmd>] --node <ssh-a> --node <ssh-b>" >&2
    exit 1
fi

A="${NODES[0]}"
B="${NODES[1]}"

# Read a node's thumbprint (via the daemon's own node-info subcommand)
# and its reachable IPv6 on $IFACE.
read_thumb() {
    ssh "$1" "prudent-meshd node-info --keys-dir '$KEYS_DIR' --network-gid '$GID'" \
        | sed -n 's/^thumbprint=//p'
}
read_addr() {
    # A STABLE global-scope IPv6 on the interface (ULA from ip6assign or a
    # GUA). We must avoid SLAAC privacy/temporary addresses (which rotate
    # and aren't a durable QUIC endpoint) and deprecated ones, and the pick
    # must be deterministic regardless of the kernel's listing order — so
    # skip `temporary`/`deprecated` inet6 lines and `sort` the survivors
    # before taking the first. Falls back to nothing if the link isn't up.
    ssh "$1" "ip -6 addr show dev '$IFACE' scope global 2>/dev/null \
        | awk '/inet6/ && \$0 !~ /(temporary|deprecated)/ {print \$2}' \
        | cut -d/ -f1 | sort | head -n1"
}

# A node's prdt0 overlay address (the cot-gateway peer target — distinct from the
# QUIC peering $IFACE addr above). Stable across daemon restarts (derived from the
# keyset), so safe to read before the restart below. hardware/DESIGN.md M2.
read_overlay_addr() {
    ssh "$1" "ip -6 addr show dev prdt0 scope global 2>/dev/null \
        | awk '/inet6/ {print \$2}' | cut -d/ -f1 | sort | head -n1"
}

echo "==> reading identities (gid=$GID, iface=$IFACE)"
A_THUMB="$(read_thumb "$A")"; A_ADDR="$(read_addr "$A")"
B_THUMB="$(read_thumb "$B")"; B_ADDR="$(read_addr "$B")"
A_OVL="$(read_overlay_addr "$A" || true)"
B_OVL="$(read_overlay_addr "$B" || true)"

echo "    A=$A  thumb=${A_THUMB:0:16}…  $IFACE=$A_ADDR"
echo "    B=$B  thumb=${B_THUMB:0:16}…  $IFACE=$B_ADDR"

for v in A_THUMB A_ADDR B_THUMB B_ADDR; do
    if [[ -z "${!v}" ]]; then
        echo "ERROR: $v is empty — is the daemon up and is $IFACE configured with a global IPv6 on both nodes?" >&2
        exit 1
    fi
done

# Write each node's bootstrap list pointing at the OTHER, then restart.
echo "==> writing bootstrap lists + restarting daemons"
ssh "$A" "prudent-meshd gen-bootstrap --out '$PM_DIR/bootstrap.cbor' --network-gid '$GID' --peer '${B_THUMB}@[${B_ADDR}]:${PORT}' && ${RESTART_CMD}"
ssh "$B" "prudent-meshd gen-bootstrap --out '$PM_DIR/bootstrap.cbor' --network-gid '$GID' --peer '${A_THUMB}@[${A_ADDR}]:${PORT}' && ${RESTART_CMD}"

# ATAK CoT gateway: point each node's gateway at the OTHER's prdt0 overlay address
# (best-effort; skipped if the gateway isn't installed or prdt0 wasn't readable).
if [[ -n "$A_OVL" && -n "$B_OVL" ]]; then
    echo "==> wiring cot-gateway peers (A.prdt0=$A_OVL  B.prdt0=$B_OVL)"
    cot_set() {  # $1=ssh target  $2=peer overlay addr
        ssh "$1" "f=/etc/prudent-mesh/cot-gateway.env; [ -f \$f ] || exit 0; \
            sed -i -E 's|^COT_PEERS=.*|COT_PEERS=\"$2\"|' \$f; \
            systemctl restart prudent-cot-gateway 2>/dev/null || true"
    }
    cot_set "$A" "$B_OVL"
    cot_set "$B" "$A_OVL"
fi

echo "==> paired. Verify peering on either node:"
echo "    ssh $A 'prudent-meshd stats --socket /var/run/prudent-meshd.sock get production_peer_connected_total'"
echo "    then ping6 the peer's prdt0 overlay address (see 'ip -6 addr show prdt0')."
