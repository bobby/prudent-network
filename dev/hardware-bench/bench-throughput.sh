#!/usr/bin/env bash
#
# Measure the prudent-mesh encapsulation tax: iperf3 + ping6 over the
# OVERLAY (prdt0, the full IPv6/UDP/QUIC/encapsulated-IPv6 path) vs. the
# bare UNDERLAY link (the physical eth0/mesh0 IPv6 the QUIC endpoint rides
# on). The delta between the two columns is what QUIC + hybrid-TLS +
# per-hop AEAD + the userspace TUN datapath cost us.
#
# This is the measurement companion to pair-nodes.sh: pair first, confirm
# `production_peer_connected_total >= 1` + overlay ping6, THEN run this to
# quantify goodput/latency. Orchestrated from the build host over SSH,
# same model as pair-nodes.sh (client on A, server on B — both endpoints
# must be mesh members for the overlay leg, so neither can be the Mac).
#
# What it does, for each of {underlay, overlay}:
#   - TCP goodput          iperf3 -c <addr>            (receiver Mbits/sec)
#   - UDP goodput + loss   iperf3 -c <addr> -u -b RATE (Mbits/sec, loss%, jitter)
#   - RTT                  ping6 -c N                  (avg ms)
# then prints a side-by-side table + the computed overlay/underlay ratio.
#
# Why the same -l (payload) on both legs: the overlay MTU is pinned to
# 1280 (tun/kernel.rs MESH_TUN_MTU); the inner IPv6+UDP+payload must fit,
# so the UDP datagram payload is capped at 1280 - 40 (IPv6) - 8 (UDP) =
# 1232. We use 1232 on BOTH legs so the comparison isolates the encap
# cost rather than conflating it with a datagram-size difference.
#
# Usage:
#   bench-throughput.sh --gid cafebabe11 --iface mesh0 \
#       --node root@fdab:cdef:1234:ffff::1 \
#       --node root@fdab:cdef:1234:ffff::2
#
#   --iface eth0   : measure encap tax over the Ethernet underlay (Stage 2)
#   --iface mesh0  : measure encap tax over the 802.11s HaLow underlay (Stage 5)
#   --secs N       : per-test duration (default 10)
#   --udp-rate R    : UDP offered rate, iperf3 -b form (default 20M; size for
#                    the link — HaLow good-window is ~tens of Mbps, eth ~GbE)
#   --port P       : iperf3 port (default 5201)
#   --install      : apt-get install iperf3 on both nodes if missing
#
# Pass = the overlay column is within a sane fraction of underlay (the
# byte overhead alone is ~78 B/packet ≈ WireGuard, so at 1232-byte
# payloads expect TCP goodput ratio >~0.9 on a CPU-unconstrained link;
# a much lower ratio points at the userspace datapath / GSO-off path,
# see decisions/ADR-0079).

set -euo pipefail

GID=""
IFACE="mesh0"
PORT="5201"
SECS="10"
UDP_RATE="20M"
UDP_LEN="1232"
DO_INSTALL=0
NODES=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --gid)      GID="$2"; shift 2 ;;
        --iface)    IFACE="$2"; shift 2 ;;
        --port)     PORT="$2"; shift 2 ;;
        --secs)     SECS="$2"; shift 2 ;;
        --udp-rate) UDP_RATE="$2"; shift 2 ;;
        --node)     NODES+=("$2"); shift 2 ;;
        --install)  DO_INSTALL=1; shift ;;
        *) echo "bench-throughput.sh: unknown arg $1" >&2; exit 1 ;;
    esac
done

if [[ -z "$GID" || "${#NODES[@]}" -ne 2 ]]; then
    echo "usage: bench-throughput.sh --gid <hex10> [--iface eth0|mesh0] [--secs 10] [--udp-rate 20M] [--port 5201] [--install] --node <ssh-a> --node <ssh-b>" >&2
    exit 1
fi

A="${NODES[0]}"
B="${NODES[1]}"
KEYS_DIR="/etc/prudent-mesh/keys"
STATS_SOCK="/var/run/prudent-meshd.sock"

# Shared measurement core (read_underlay_addr / ensure_tool / run_leg /
# norm_mbits / udp_loss_jitter / start_server / ratio) — identical code
# for the prudent and batman scripts so the A/B is apples-to-apples.
# shellcheck source=bench-lib.sh
source "$(dirname "$0")/bench-lib.sh"

# --- address discovery (same selectors as pair-nodes.sh) ------------------

# B's prdt0 overlay address (the mesh L3 address — what we measure the
# encapsulated path against).
read_overlay_addr() {
    ssh "$1" "ip -6 addr show dev prdt0 scope global 2>/dev/null \
        | awk '/inet6/ {print \$2}' | cut -d/ -f1 | sort | head -n1"
}

echo "==> discovering addresses (gid=$GID, underlay iface=$IFACE)"
B_UL="$(read_underlay_addr "$B")"
B_OVL="$(read_overlay_addr "$B")"
echo "    B underlay ($IFACE) = ${B_UL:-<none>}"
echo "    B overlay  (prdt0)  = ${B_OVL:-<none>}"

if [[ -z "$B_UL" || -z "$B_OVL" ]]; then
    echo "ERROR: need both a scope-global IPv6 on $IFACE AND a prdt0 overlay addr on B." >&2
    echo "       Run pair-nodes.sh first and confirm overlay ping6 works." >&2
    exit 1
fi

# --- preflight: peering up + iperf3 present -------------------------------

PEERED="$(ssh "$A" "prudent-meshd stats --socket '$STATS_SOCK' get production_peer_connected_total 2>/dev/null" || echo 0)"
if [[ "${PEERED:-0}" -lt 1 ]]; then
    echo "ERROR: A reports production_peer_connected_total=$PEERED (<1). Pair the nodes first." >&2
    exit 1
fi
echo "    peering: production_peer_connected_total=$PEERED on A — OK"

ensure_tool "$A" iperf3
ensure_tool "$B" iperf3

# Kept (not auto-deleted) so the full iperf3 transcripts survive for
# attaching to a bench writeup / HALOW-MESH-HANDOFF.md.
WORK="$(mktemp -d -t prudent-bench-XXXX)"

mapfile -t UL  < <(run_leg underlay "$B_UL")
mapfile -t OVL < <(run_leg overlay  "$B_OVL")

UL_TCP="${UL[0]}";  UL_UDP="${UL[1]}";  UL_LJ="${UL[2]}";  UL_RTT="${UL[3]}"
OVL_TCP="${OVL[0]}"; OVL_UDP="${OVL[1]}"; OVL_LJ="${OVL[2]}"; OVL_RTT="${OVL[3]}"

echo
echo "================ prudent-mesh encapsulation tax ================"
printf "underlay iface : %s   payload(UDP -l): %s B   dur: %ss   udp-offered: %s\n" \
    "$IFACE" "$UDP_LEN" "$SECS" "$UDP_RATE"
printf "underlay addr  : %s\n" "$B_UL"
printf "overlay  addr  : %s (prdt0)\n" "$B_OVL"
echo "----------------------------------------------------------------"
printf "%-22s %14s %14s %10s\n" "metric" "underlay" "overlay" "ratio"
printf "%-22s %14s %14s %10s\n" "TCP goodput (Mbit/s)" "$UL_TCP" "$OVL_TCP" "$(ratio "$OVL_TCP" "$UL_TCP")"
printf "%-22s %14s %14s %10s\n" "UDP goodput (Mbit/s)" "$UL_UDP" "$OVL_UDP" "$(ratio "$OVL_UDP" "$UL_UDP")"
printf "%-22s %14s %14s\n"      "UDP loss%% / jitter ms" "$UL_LJ" "$OVL_LJ"
printf "%-22s %14s %14s %10s\n" "RTT avg (ms)" "$UL_RTT" "$OVL_RTT" "$(ratio "$OVL_RTT" "$UL_RTT")"
echo "================================================================"
echo "raw iperf3 logs: $WORK/{underlay,overlay}.{tcp,udp}  (copied below if FAIL)"
for f in underlay.tcp underlay.udp overlay.tcp overlay.udp; do
    if grep -qiE 'error|cannot|refused|fail' "$WORK/$f" 2>/dev/null; then
        echo "----- $f -----"; cat "$WORK/$f"
    fi
done
