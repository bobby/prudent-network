# shellcheck shell=bash
#
# Shared measurement core for the throughput bench scripts. Sourced by
# both `bench-throughput.sh` (prudent overlay-vs-underlay encap tax) and
# `bench-batman.sh` (batman-adv-vs-underlay), so BOTH protocols are
# measured by byte-identical code against the same underlay baseline —
# the whole point of a fair A/B (the underlay column is the common
# denominator; compare each protocol's overlay/underlay ratio).
#
# Contract — the sourcing script MUST set these globals before calling in:
#   IFACE       underlay hard interface (eth0 | mesh0)
#   A           ssh target for node A (iperf3 CLIENT + ping origin)
#   B           ssh target for node B (iperf3 SERVER + measurement target)
#   PORT        iperf3 port
#   SECS        per-test duration (seconds)
#   UDP_RATE    iperf3 -b offered rate (e.g. 20M)
#   UDP_LEN     iperf3 -l UDP payload bytes (pin 1232 on every leg so the
#               comparison isolates protocol cost from datagram size —
#               the prudent overlay MTU is 1280, so 1280-40-8 = 1232)
#   DO_INSTALL  1 to apt-get install a missing tool, else 0
#   WORK        writable dir for captured iperf3 transcripts (mktemp -d)

# B's stable scope-global IPv6 on the underlay iface — the bare-link
# address both scripts measure the underlay leg against (common baseline).
read_underlay_addr() {
    ssh "$1" "ip -6 addr show dev '$IFACE' scope global 2>/dev/null \
        | awk '/inet6/ && \$0 !~ /(temporary|deprecated)/ {print \$2}' \
        | cut -d/ -f1 | sort | head -n1"
}

# apt-get a required tool on $1 iff --install was passed; else hard-fail
# with an actionable message. $2 = command name, $3 = apt package (default $2).
ensure_tool() {
    local host="$1" cmd="$2" pkg="${3:-$2}"
    if ssh "$host" "command -v '$cmd' >/dev/null 2>&1"; then return 0; fi
    if [[ "${DO_INSTALL:-0}" -eq 1 ]]; then
        echo "==> installing $pkg on $host"
        ssh "$host" "apt-get update -qq && apt-get install -y -qq '$pkg'" >/dev/null
    else
        echo "ERROR: '$cmd' missing on $host. Install it ('apt-get install -y $pkg') or re-run with --install." >&2
        exit 1
    fi
}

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

# Run one full leg (TCP + UDP + RTT) against target addr $2, labelled $1.
# Emits four lines to stdout: "tcp_mbits", "udp_mbits", "udp_lossjit", "rtt_ms".
# Client is always A, server always B (both scripts use that role split).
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

# overlay/underlay (or batman/underlay) ratio, or "-" if not numeric. Higher
# is better for goodput, lower is better for RTT — the caller labels which.
ratio() {  # $1=overlay $2=underlay
    awk -v o="$1" -v u="$2" 'BEGIN{
        if (o ~ /^[0-9.]+$/ && u ~ /^[0-9.]+$/ && u+0 > 0) printf "%.2f×", o/u; else printf "-";
    }'
}
