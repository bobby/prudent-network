#!/usr/bin/env bash
#
# Pair N booted prudent-meshd nodes for TOFU peering over a chosen
# link, from the build host over SSH. This is the post-boot half of the
# bring-up: first-boot generated each node's keyset + an empty-peer
# bootstrap list; this script exchanges thumbprints and rewrites each
# node's bootstrap.cbor per the chosen topology, then restarts the
# daemons.
#
# Why a separate step (not baked at flash time): each node's
# pubkey_thumbprint is derived from a keyset generated ON-DEVICE at first
# boot, so no node knows another's thumbprint until all have booted.
# (mDNS self-assembly is the `mdns = true` daemon config path; this
# script is the explicit-topology tool — the only way to FORCE a chain
# on a bench where every radio hears every other.)
#
# Usage:
#   pair-nodes.sh --gid cafebabe11 --iface mesh0 --topology chain \
#       --restart-cmd 'systemctl restart prudent-meshd' \
#       --node radxa@192.168.1.50 --node radxa@192.168.1.51 --node radxa@192.168.1.52
#
#   --iface eth0|mesh0 : which link carries the QUIC peering (Ethernet stage
#                        vs the 802.11s HaLow mesh).
#   --topology full    : every node peers with every other (default; the
#                        2-node behaviour unchanged).
#   --topology chain   : node[i] peers only with node[i-1] and node[i+1],
#                        in ARGUMENT ORDER. This is the hardware/DESIGN.md
#                        M1 exit-gate shape: with A—B—C, A and C hold no
#                        direct QUIC link, so an overlay ping6 A↔C MUST
#                        relay through B (watch B's forwarding_forward_total).
#
#   --restart-cmd  : how to restart the daemon on each node. Default is the
#                    OpenWrt procd path; pass the systemd form on Debian:
#                      --restart-cmd 'systemctl restart prudent-meshd'
#
# The peer reach ADDRESS is each node's global/ULA IPv6 on <iface> (where
# its QUIC endpoint, bound to [::]:16384, is reachable). The mesh OVERLAY
# address (prdt0) is the thing being established and is NOT used for
# peering — but it IS used to wire the ATAK cot-gateway (M2): each node's
# COT_PEERS is set to every OTHER node's prdt0 address (app-level full
# fan-out regardless of topology; multi-hop unicast rides the tree).

set -euo pipefail

GID=""
IFACE="eth0"
PORT="16384"
TOPOLOGY="full"
KEYS_DIR="/etc/prudent-mesh/keys"
PM_DIR="/etc/prudent-mesh"
RESTART_CMD="/etc/init.d/prudent-meshd restart"
NODES=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --gid)         GID="$2"; shift 2 ;;
        --iface)       IFACE="$2"; shift 2 ;;
        --port)        PORT="$2"; shift 2 ;;
        --topology)    TOPOLOGY="$2"; shift 2 ;;
        --restart-cmd) RESTART_CMD="$2"; shift 2 ;;
        --node)        NODES+=("$2"); shift 2 ;;
        *) echo "pair-nodes.sh: unknown arg $1" >&2; exit 1 ;;
    esac
done

N="${#NODES[@]}"
if [[ -z "$GID" || "$N" -lt 2 ]]; then
    echo "usage: pair-nodes.sh --gid <hex10> [--iface eth0|mesh0] [--port 16384] [--topology full|chain] [--restart-cmd <cmd>] --node <ssh-a> --node <ssh-b> [--node <ssh-c> ...]" >&2
    exit 1
fi
case "$TOPOLOGY" in full|chain) ;; *) echo "pair-nodes.sh: --topology must be full|chain, got '$TOPOLOGY'" >&2; exit 1 ;; esac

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

echo "==> reading identities (gid=$GID, iface=$IFACE, topology=$TOPOLOGY, nodes=$N)"
THUMBS=(); ADDRS=(); OVLS=()
for i in $(seq 0 $((N - 1))); do
    node="${NODES[$i]}"
    THUMBS+=("$(read_thumb "$node")")
    ADDRS+=("$(read_addr "$node")")
    OVLS+=("$(read_overlay_addr "$node" || true)")
    echo "    [$i] $node  thumb=${THUMBS[$i]:0:16}…  $IFACE=${ADDRS[$i]}  prdt0=${OVLS[$i]:-<none>}"
    if [[ -z "${THUMBS[$i]}" || -z "${ADDRS[$i]}" ]]; then
        echo "ERROR: node $node has an empty thumbprint or $IFACE address — is the daemon up and is $IFACE configured with a global IPv6?" >&2
        exit 1
    fi
done

# The neighbour set for node i, per topology. Echoes space-separated indices.
neighbours_of() {
    local i="$1" j
    case "$TOPOLOGY" in
        full)
            for j in $(seq 0 $((N - 1))); do [[ "$j" != "$i" ]] && echo "$j"; done
            ;;
        chain)
            [[ "$i" -gt 0 ]] && echo "$((i - 1))"
            [[ "$i" -lt $((N - 1)) ]] && echo "$((i + 1))"
            ;;
    esac
}

# Write each node's bootstrap list pointing at its topology neighbours,
# then restart.
echo "==> writing bootstrap lists + restarting daemons"
for i in $(seq 0 $((N - 1))); do
    node="${NODES[$i]}"
    peer_args=""
    peer_summary=""
    for j in $(neighbours_of "$i"); do
        peer_args="$peer_args --peer '${THUMBS[$j]}@[${ADDRS[$j]}]:${PORT}'"
        peer_summary="$peer_summary $j"
    done
    echo "    [$i] $node ← peers:$peer_summary"
    ssh "$node" "prudent-meshd gen-bootstrap --out '$PM_DIR/bootstrap.cbor' --network-gid '$GID'$peer_args && ${RESTART_CMD}"
done

# ATAK CoT gateway (M2): each node's COT_PEERS = every OTHER node's prdt0
# overlay address — full app-level fan-out even on a chain topology (the
# overlay unicast relays multi-hop through the tree). Best-effort; skipped
# for nodes where the gateway isn't installed or prdt0 wasn't readable.
missing_ovl=0
for i in $(seq 0 $((N - 1))); do [[ -z "${OVLS[$i]}" ]] && missing_ovl=1; done
if [[ "$missing_ovl" -eq 0 ]]; then
    echo "==> wiring cot-gateway peers (COT_PEERS = all other nodes' prdt0)"
    for i in $(seq 0 $((N - 1))); do
        node="${NODES[$i]}"
        others=""
        for j in $(seq 0 $((N - 1))); do
            [[ "$j" != "$i" ]] && others="${others}${others:+ }${OVLS[$j]}"
        done
        ssh "$node" "f=/etc/prudent-mesh/cot-gateway.env; [ -f \$f ] || exit 0; \
            sed -i -E 's|^COT_PEERS=.*|COT_PEERS=\"$others\"|' \$f; \
            systemctl restart prudent-cot-gateway 2>/dev/null || true"
    done
else
    echo "==> skipping cot-gateway wiring (a node had no readable prdt0 address)"
fi

echo "==> paired ($TOPOLOGY). Verify peering on any node:"
echo "    ssh ${NODES[0]} 'prudent-meshd stats --socket /var/run/prudent-meshd.sock get production_peer_connected_total'"
echo "    then ping6 another node's prdt0 overlay address (see 'ip -6 addr show prdt0')."
if [[ "$TOPOLOGY" == "chain" && "$N" -ge 3 ]]; then
    echo "    M1 multi-hop check: from node[0], ping6 node[$((N - 1))]'s prdt0 — it must"
    echo "    relay through the middle node(s); watch forwarding_forward_total climb there:"
    echo "    ssh ${NODES[1]} 'prudent-meshd stats --socket /var/run/prudent-meshd.sock get forwarding_forward_total'"
fi
