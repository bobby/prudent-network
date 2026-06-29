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

# --- address discovery (same selectors as pair-nodes.sh) ------------------

# B's stable scope-global IPv6 on the underlay iface (the QUIC endpoint's
# reachable address — what we measure the bare link against).
read_addr() {
    ssh "$1" "ip -6 addr show dev '$IFACE' scope global 2>/dev/null \
        | awk '/inet6/ && \$0 !~ /(temporary|deprecated)/ {print \$2}' \
        | cut -d/ -f1 | sort | head -n1"
}
# B's prdt0 overlay address (the mesh L3 address — what we measure the
# encapsulated path against).
read_overlay_addr() {
    ssh "$1" "ip -6 addr show dev prdt0 scope global 2>/dev/null \
        | awk '/inet6/ {print \$2}' | cut -d/ -f1 | sort | head -n1"
}

echo "==> discovering addresses (gid=$GID, underlay iface=$IFACE)"
B_UL="$(read_addr "$B")"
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

ensure_iperf3() {
    if ssh "$1" "command -v iperf3 >/dev/null 2>&1"; then return 0; fi
    if [[ "$DO_INSTALL" -eq 1 ]]; then
        echo "==> installing iperf3 on $1"
        ssh "$1" "apt-get update -qq && apt-get install -y -qq iperf3" >/dev/null
    else
        echo "ERROR: iperf3 missing on $1. Install it (Debian/Armbian): 'apt-get install -y iperf3', or re-run with --install." >&2
        exit 1
    fi
}
ensure_iperf3 "$A"
ensure_iperf3 "$B"

# --- parsing helpers (no jq/python dependency on the target) --------------

# Normalize the iperf3 summary throughput on a captured-output file to
# Mbits/sec. $1=file, $2=keyword line to match (sender|receiver).
norm_mbits() {
    awk -v kw="$2" '
        $0 ~ kw {
            for (i = 1; i <= NF; i++) {
                if ($i ~ /bits\/sec$/) {
                    v = $(i-1); u = $i;
                    if (u ~ /^G/)      v *= 1000;
                    else if (u ~ /^K/) v /= 1000;
                    else if (u ~ /^b/) v /= 1000000;   # plain bits/sec
                    printf "%.1f", v; exit;
                }
            }
        }' "$1"
}
# UDP receiver line jitter(ms) + loss% from a captured-output file.
udp_loss_jitter() {
    awk '
        /receiver/ {
            jit = ""; loss = "";
            for (i = 1; i <= NF; i++) {
                if ($i == "ms")               jit  = $(i-1);
                if ($i ~ /^\([0-9.]+%\)$/)   { g = $i; gsub(/[()%]/, "", g); loss = g }
            }
            print (jit == "" ? "?" : jit), (loss == "" ? "?" : loss); exit;
        }' "$1"
}

# Start a one-shot iperf3 server bound to $2 on node $1, detached so the
# ssh channel returns. `-1` makes it exit after a single client, so it
# self-cleans between legs.
start_server() {
    ssh "$1" "pkill -f 'iperf3 -s' 2>/dev/null; \
        ( iperf3 -s -1 -B '$2' -p '$PORT' >/tmp/iperf3-srv.log 2>&1 & ) ; sleep 0.3"
}

# Kept (not auto-deleted) so the full iperf3 transcripts survive for
# attaching to a bench writeup / HALOW-MESH-HANDOFF.md.
WORK="$(mktemp -d -t prudent-bench-XXXX)"

# Run one full leg (TCP + UDP + RTT) against target addr $2, labelled $1.
# Emits four lines to stdout: "tcp_mbits", "udp_mbits", "udp_lossjit", "rtt_ms".
run_leg() {
    local label="$1" addr="$2"
    echo "==> [$label] target=[$addr]" >&2

    # TCP
    start_server "$B" "$addr"
    ssh "$A" "iperf3 -c '$addr' -p '$PORT' -t '$SECS' -P 1" \
        > "$WORK/$label.tcp" 2>&1 || true
    local tcp; tcp="$(norm_mbits "$WORK/$label.tcp" receiver)"

    # UDP (offered rate $UDP_RATE, payload sized to the overlay MTU)
    start_server "$B" "$addr"
    ssh "$A" "iperf3 -c '$addr' -p '$PORT' -u -b '$UDP_RATE' -l '$UDP_LEN' -t '$SECS'" \
        > "$WORK/$label.udp" 2>&1 || true
    local udp; udp="$(norm_mbits "$WORK/$label.udp" receiver)"
    local lj;  lj="$(udp_loss_jitter "$WORK/$label.udp")"

    # RTT
    local rtt
    rtt="$(ssh "$A" "ping6 -c 20 -q '$addr' 2>/dev/null" \
        | awk -F'[/ ]' '/min\/avg\/max/ {for(i=1;i<=NF;i++) if($i ~ /^[0-9.]+$/){print $(i+1); exit}}')"
    [[ -z "$tcp" ]] && tcp="FAIL"
    [[ -z "$udp" ]] && udp="FAIL"
    [[ -z "$rtt" ]] && rtt="?"

    echo "$tcp"; echo "$udp"; echo "$lj"; echo "$rtt"
}

mapfile -t UL  < <(run_leg underlay "$B_UL")
mapfile -t OVL < <(run_leg overlay  "$B_OVL")

UL_TCP="${UL[0]}";  UL_UDP="${UL[1]}";  UL_LJ="${UL[2]}";  UL_RTT="${UL[3]}"
OVL_TCP="${OVL[0]}"; OVL_UDP="${OVL[1]}"; OVL_LJ="${OVL[2]}"; OVL_RTT="${OVL[3]}"

ratio() {  # $1=overlay $2=underlay -> overlay/underlay, or "-"
    awk -v o="$1" -v u="$2" 'BEGIN{
        if (o ~ /^[0-9.]+$/ && u ~ /^[0-9.]+$/ && u+0 > 0) printf "%.2f×", o/u; else printf "-";
    }'
}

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
