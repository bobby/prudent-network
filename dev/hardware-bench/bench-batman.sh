#!/usr/bin/env bash
#
# batman-adv vs. bare-underlay throughput/latency A/B — the head-to-head
# companion to bench-throughput.sh, so a bench session can capture REAL
# numbers for the prudent-mesh ⇄ batman-adv comparison on the SAME radio.
#
# How the comparison works (read this before trusting the numbers):
#
#   * The UNDERLAY column is the common denominator. Both this script and
#     bench-throughput.sh measure it with byte-identical code (bench-lib.sh)
#     against the same scope-global IPv6 on the same physical iface. So:
#         bench-throughput.sh  → underlay  vs  prudent overlay  ⇒ ratio_P
#         bench-batman.sh      → underlay  vs  batman bat0      ⇒ ratio_B
#     Compare ratio_P to ratio_B — each protocol's datapath tax over the
#     identical link. (Don't compare the raw Mbit/s across two runs unless
#     the radio conditions were the same; compare the ratios.)
#
#   * This is a SINGLE-HOP DATAPATH A/B (2 nodes, one hop). It measures
#     per-packet datapath cost + constant control overhead, NOT the
#     interesting multi-hop routing-protocol differences (batman OGM
#     broadcast O(N) vs prudent tree-routing + PinSketch/Negentropy
#     anti-entropy, path selection under churn). Those need a 3+ node
#     topology and are out of scope here — noted in the writeup as future
#     work (see the comparison analysis in the code-review thread / ADR-0079).
#
#   * batman-adv is L2, the prudent overlay is L3. Both ride the same
#     physical underlay here, so the per-hop datapath is the honest thing
#     being compared. On 802.11s HaLow (--iface mesh0) batman rides ON TOP
#     of the 802.11s L2 (mesh-on-mesh); for a "batman owns routing" test the
#     radio would need IBSS/ad-hoc mode instead of 802.11s — heavier, not
#     done here. At one hop 802.11s path selection is trivial so this stays
#     a fair datapath measurement.
#
#   * prudent-meshd is STOPPED on both nodes for the batman leg (unless
#     --no-stop-prudent) so the two mesh stacks don't share the radio during
#     measurement; it is restarted on teardown. The underlay IPv6 on the
#     physical iface is owned by the network config, not the daemon, so it
#     persists and the underlay leg still works.
#
# What it does, for each of {underlay, batman}:
#   - TCP goodput          iperf3 -c <addr>            (receiver Mbits/sec)
#   - UDP goodput + loss   iperf3 -c <addr> -u -b RATE (Mbits/sec, loss%, jitter)
#   - RTT                  ping6 -c N                  (avg ms)
# then prints a side-by-side table + the batman/underlay ratio.
#
# Usage:
#   bench-batman.sh --iface mesh0 \
#       --node root@<ip-1> --node root@<ip-2> --install
#
#   --iface eth0|mesh0    physical hard iface batman rides (default mesh0)
#   --bat-prefix <ULA>    IPv6 /64 for the bat0 addresses (default fd00:ba7:ba7::);
#                         A gets ::1, B gets ::2
#   --secs N              per-test duration (default 10)
#   --udp-rate R          iperf3 -b offered rate (default 20M — size for the link)
#   --port P              iperf3 port (default 5201)
#   --bat-mtu N           force bat0 MTU (default: batman auto)
#   --install             apt-get install iperf3 + batctl on both if missing
#   --no-stop-prudent     leave prudent-meshd running during the batman leg
#   --keep                do NOT tear batman down on exit (leave bat0 up)
#   --force               proceed even if --iface looks like the SSH-carrying
#                         iface (DANGER: enslaving your management link to
#                         batman can drop the SSH session mid-run)
#
# The UDP payload is pinned to 1232 B (same as the prudent overlay leg) so
# every measurement across both scripts uses the identical datagram size.
# Requires: batctl + the batman-adv kernel module on both nodes.

set -euo pipefail

IFACE="mesh0"
BAT_PREFIX="fd00:ba7:ba7::"
PORT="5201"
SECS="10"
UDP_RATE="20M"
UDP_LEN="1232"
BAT_MTU=""
DO_INSTALL=0
STOP_PRUDENT=1
KEEP=0
FORCE=0
NODES=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --iface)           IFACE="$2"; shift 2 ;;
        --bat-prefix)      BAT_PREFIX="$2"; shift 2 ;;
        --port)            PORT="$2"; shift 2 ;;
        --secs)            SECS="$2"; shift 2 ;;
        --udp-rate)        UDP_RATE="$2"; shift 2 ;;
        --bat-mtu)         BAT_MTU="$2"; shift 2 ;;
        --node)            NODES+=("$2"); shift 2 ;;
        --install)         DO_INSTALL=1; shift ;;
        --no-stop-prudent) STOP_PRUDENT=0; shift ;;
        --keep)            KEEP=1; shift ;;
        --force)           FORCE=1; shift ;;
        *) echo "bench-batman.sh: unknown arg $1" >&2; exit 1 ;;
    esac
done

if [[ "${#NODES[@]}" -ne 2 ]]; then
    echo "usage: bench-batman.sh [--iface eth0|mesh0] [--bat-prefix fd00:ba7:ba7::] [--secs 10] [--udp-rate 20M] [--port 5201] [--bat-mtu N] [--install] [--no-stop-prudent] [--keep] [--force] --node <ssh-a> --node <ssh-b>" >&2
    exit 1
fi

A="${NODES[0]}"
B="${NODES[1]}"
A_BAT="${BAT_PREFIX}1"
B_BAT="${BAT_PREFIX}2"

# Shared measurement core — identical to the prudent script (bench-lib.sh).
# shellcheck source=bench-lib.sh
source "$(dirname "$0")/bench-lib.sh"

# --- preflight: tooling + SSH-safety --------------------------------------

ensure_tool "$A" iperf3
ensure_tool "$B" iperf3
ensure_tool "$A" batctl
ensure_tool "$B" batctl

# Refuse to enslave the interface the SSH session itself rides on — that
# would very likely drop the control channel mid-run. $SSH_CONNECTION on the
# remote gives "clientip clientport serverip serverport"; the oif of the
# route back to the client is the management iface.
ssh_iface() {
    ssh "$1" 'cc=$(echo "$SSH_CONNECTION" | awk "{print \$1}"); \
        ip route get "$cc" 2>/dev/null | awk "{for(i=1;i<=NF;i++) if(\$i==\"dev\"){print \$(i+1); exit}}"'
}
for n in "$A" "$B"; do
    sif="$(ssh_iface "$n" || true)"
    if [[ "$sif" == "$IFACE" ]]; then
        echo "ERROR: on $n the SSH session rides '$sif', which is the --iface you asked batman to enslave." >&2
        echo "       Enslaving it to bat0 would likely drop this SSH session. Use a separate management" >&2
        echo "       iface for --iface, or re-run with --force if you know the SSH path is elsewhere." >&2
        [[ "$FORCE" -eq 1 ]] || exit 1
        echo "       --force set; proceeding anyway." >&2
    fi
done

# --- batman setup / teardown ----------------------------------------------

# batctl changed its subcommand grammar (modern: `batctl meshif bat0
# interface add IF`; legacy: `batctl if add IF`). Try modern, fall back.
setup_node() {  # $1=ssh target  $2=bat0 addr
    local n="$1" addr="$2"
    echo "==> [$n] batman-adv up on $IFACE → bat0 ($addr/64)"
    ssh "$n" "set -e
        modprobe batman-adv
        ip link set up dev '$IFACE'
        { batctl meshif bat0 interface add '$IFACE' 2>/dev/null \
            || batctl if add '$IFACE'; }
        ip link set up dev bat0
        ip -6 addr flush dev bat0 2>/dev/null || true
        ip -6 addr add '$addr/64' dev bat0
        $( [[ -n "$BAT_MTU" ]] && echo "ip link set dev bat0 mtu '$BAT_MTU'" )
    "
}

teardown_node() {  # $1=ssh target — best-effort, never fails the run
    local n="$1"
    ssh "$n" "
        ip -6 addr flush dev bat0 2>/dev/null || true
        { batctl meshif bat0 interface del '$IFACE' 2>/dev/null \
            || batctl if del '$IFACE' 2>/dev/null || true; }
    " || true
}

STOPPED=0
stop_prudent() {
    [[ "$STOP_PRUDENT" -eq 1 ]] || return 0
    echo "==> stopping prudent-meshd on both nodes for the batman leg"
    for n in "$A" "$B"; do
        ssh "$n" "systemctl stop prudent-meshd 2>/dev/null || pkill -f prudent-meshd 2>/dev/null || true" || true
    done
    STOPPED=1
}
start_prudent() {
    [[ "$STOPPED" -eq 1 ]] || return 0
    echo "==> restarting prudent-meshd on both nodes"
    for n in "$A" "$B"; do
        ssh "$n" "systemctl start prudent-meshd 2>/dev/null || true" || true
    done
    echo "    (if prudent-meshd is not systemd-managed on these nodes, restart it by hand)"
}

cleanup() {
    if [[ "$KEEP" -eq 1 ]]; then
        echo "==> --keep: leaving bat0 up on both nodes (tear down manually: 'batctl if del $IFACE')"
    else
        echo "==> tearing batman down"
        teardown_node "$A"
        teardown_node "$B"
    fi
    start_prudent
}
trap cleanup EXIT

stop_prudent
setup_node "$A" "$A_BAT"
setup_node "$B" "$B_BAT"

# --- wait for the batman path to come up (OGM exchange) --------------------

echo "==> waiting for bat0 reachability A→B ([$B_BAT])"
READY=0
for _ in $(seq 1 20); do
    if ssh "$A" "ping6 -c1 -W1 '$B_BAT' >/dev/null 2>&1"; then READY=1; break; fi
    sleep 1
done
if [[ "$READY" -ne 1 ]]; then
    echo "ERROR: bat0 [$B_BAT] not reachable from A after 20s. batman originators on A:" >&2
    ssh "$A" "batctl meshif bat0 originators 2>/dev/null || batctl o 2>/dev/null || true" >&2
    exit 1
fi
echo "    reachable. batman originators on A:"
ssh "$A" "batctl meshif bat0 originators 2>/dev/null || batctl o 2>/dev/null || true" | sed 's/^/    /'

# --- measure --------------------------------------------------------------

# Kept (not auto-deleted) so the full iperf3 transcripts survive for the writeup.
WORK="$(mktemp -d -t batman-bench-XXXX)"

B_UL="$(read_underlay_addr "$B")"
if [[ -z "$B_UL" ]]; then
    echo "ERROR: no scope-global IPv6 on $IFACE on B — cannot measure the underlay baseline." >&2
    exit 1
fi
echo "    B underlay ($IFACE) = $B_UL"
echo "    B batman   (bat0)   = $B_BAT"

mapfile -t UL  < <(run_leg underlay "$B_UL")
mapfile -t BAT < <(run_leg batman   "$B_BAT")

UL_TCP="${UL[0]}";  UL_UDP="${UL[1]}";  UL_LJ="${UL[2]}";  UL_RTT="${UL[3]}"
BAT_TCP="${BAT[0]}"; BAT_UDP="${BAT[1]}"; BAT_LJ="${BAT[2]}"; BAT_RTT="${BAT[3]}"

BATCTL_VER="$(ssh "$A" "batctl -v 2>/dev/null | head -n1" || echo "batctl ?")"

echo
echo "================ batman-adv vs. underlay ================"
printf "underlay iface : %s   payload(UDP -l): %s B   dur: %ss   udp-offered: %s\n" \
    "$IFACE" "$UDP_LEN" "$SECS" "$UDP_RATE"
printf "underlay addr  : %s\n" "$B_UL"
printf "batman  addr   : %s (bat0)\n" "$B_BAT"
printf "batctl         : %s\n" "$BATCTL_VER"
echo "--------------------------------------------------------"
printf "%-22s %14s %14s %10s\n" "metric" "underlay" "batman" "ratio"
printf "%-22s %14s %14s %10s\n" "TCP goodput (Mbit/s)" "$UL_TCP" "$BAT_TCP" "$(ratio "$BAT_TCP" "$UL_TCP")"
printf "%-22s %14s %14s %10s\n" "UDP goodput (Mbit/s)" "$UL_UDP" "$BAT_UDP" "$(ratio "$BAT_UDP" "$UL_UDP")"
printf "%-22s %14s %14s\n"      "UDP loss%% / jitter ms" "$UL_LJ" "$BAT_LJ"
printf "%-22s %14s %14s %10s\n" "RTT avg (ms)" "$UL_RTT" "$BAT_RTT" "$(ratio "$BAT_RTT" "$UL_RTT")"
echo "========================================================"
echo "raw iperf3 logs: $WORK/{underlay,batman}.{tcp,udp}"
echo
echo "Head-to-head: run bench-throughput.sh on the same link, then compare"
echo "each protocol's overlay/underlay ratio (batman ratio above vs the"
echo "prudent overlay ratio) — same underlay baseline, byte-identical measure."
for f in underlay.tcp underlay.udp batman.tcp batman.udp; do
    if grep -qiE 'error|cannot|refused|fail' "$WORK/$f" 2>/dev/null; then
        echo "----- $f -----"; cat "$WORK/$f"
    fi
done
