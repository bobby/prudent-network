#!/usr/bin/env bash
# bench-batman-l2.sh — two-node prudent-l2 (ADR-0084) over batman-adv bring-up.
#
# Brings the prudent-l2 payload-encryption data plane up on two boards over an
# existing batman-adv underlay, then verifies a GROUP (multicast) frame is
# sealed on the sender and opened on the receiver — the ATAK-CoT driver. This
# is the on-hardware datapath run deferred as Gate V6; nothing here runs on the
# dev box (it needs CAP_NET_ADMIN + a real bat0 on the boards).
#
# What it does, per node:
#   1. bring batman-adv up on the underlay iface → bat0, and DISABLE the
#      Distributed ARP Table (§6) so batman does not intercept/answer ARP/NDP
#      for our encrypted endpoints;
#   2. create a Linux bridge and add bat0 to it;
#   3. start prudent-l2d, which opens its two TAPs (bridge + substrate) with
#      the node's identity MAC;
#   4. add the substrate TAP to the bridge (so sealed frames ride bat0), and
#      put a client overlay IPv6 on the plaintext bridge TAP;
#   5. drive a multicast ping over the bridge TAP on node A and assert
#      frames_sealed>0 on A and frames_opened>0 on B (via the stats UDS).
#
# peers.toml is assembled from each node's `prudent-l2d export-pubkeys` output;
# node A is the distributor. Unicast (client-behind-node) needs the batman-adv
# TT resolver (Gate V4) and is out of scope here.
#
# Usage:
#   ./bench-batman-l2.sh \
#       --node radxa@<A-ip> --node radxa@<B-ip> \
#       [--iface mesh0] [--group-id <32-hex>] [--keys-dir /etc/prudent-mesh/keys] \
#       [--bin prudent-l2d] [--deploy ../../target/aarch64-unknown-linux-musl/release/prudent-l2d] \
#       [--bridge-tap prdt-br] [--substrate-tap prdt-sub] [--prefix fd00:12::] \
#       [--keep] [--force]
#
# Requires on each node: batctl + the batman-adv kernel module, iproute2,
# a TAP-capable kernel, and nc (netcat, UNIX-socket support) for the stat read.

set -euo pipefail

IFACE="mesh0"                       # batman underlay iface
BRIDGE_TAP="prdt-br"                # client-facing plaintext TAP (l2 bridge_iface)
SUBSTRATE_TAP="prdt-sub"            # sealed-frames TAP, bridged into bat0
L2_BR="br-prdtl2"                   # Linux bridge joining bat0 + the substrate TAP
KEYS_DIR="/etc/prudent-mesh/keys"   # the shared L15 identity (meshd generate-keys)
CONF_DIR="/etc/prudent-l2"
STATS_SOCK="/run/prudent-l2d.sock"
BIN="prudent-l2d"                   # on-node binary (PATH or absolute)
DEPLOY_BIN=""                       # local musl binary to scp to /usr/bin (optional)
PREFIX="fd00:12::"                  # client overlay prefix on the bridge TAP
GID="0123456789abcdef0123456789abcdef"  # 16-byte group id (32 hex); override per group
KEEP=0
FORCE=0
NODES=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --node)          NODES+=("$2"); shift 2 ;;
        --iface)         IFACE="$2"; shift 2 ;;
        --group-id)      GID="$2"; shift 2 ;;
        --keys-dir)      KEYS_DIR="$2"; shift 2 ;;
        --bin)           BIN="$2"; shift 2 ;;
        --deploy)        DEPLOY_BIN="$2"; shift 2 ;;
        --bridge-tap)    BRIDGE_TAP="$2"; shift 2 ;;
        --substrate-tap) SUBSTRATE_TAP="$2"; shift 2 ;;
        --prefix)        PREFIX="$2"; shift 2 ;;
        --keep)          KEEP=1; shift ;;
        --force)         FORCE=1; shift ;;
        *) echo "bench-batman-l2.sh: unknown arg $1" >&2; exit 1 ;;
    esac
done

if [[ "${#NODES[@]}" -ne 2 ]]; then
    echo "usage: bench-batman-l2.sh [--iface mesh0] [--group-id <32hex>] [--keys-dir DIR]" >&2
    echo "       [--bin prudent-l2d] [--deploy PATH] [--bridge-tap prdt-br]" >&2
    echo "       [--substrate-tap prdt-sub] [--prefix fd00:12::] [--keep] [--force]" >&2
    echo "       --node <ssh-a> --node <ssh-b>" >&2
    exit 1
fi

A="${NODES[0]}"
B="${NODES[1]}"
A_ADDR="${PREFIX}a"
B_ADDR="${PREFIX}b"

if [[ ! "$GID" =~ ^[0-9a-f]{32}$ ]]; then
    echo "ERROR: --group-id must be 32 lowercase hex chars (16 bytes), got '$GID'" >&2
    exit 1
fi

# --- preflight: tooling + SSH-safety --------------------------------------

# Refuse to enslave the interface the SSH session itself rides on (enslaving
# it to batman/the bridge would likely drop the control channel mid-run).
ssh_iface() {
    ssh "$1" 'cc=$(echo "$SSH_CONNECTION" | awk "{print \$1}"); \
        ip route get "$cc" 2>/dev/null | awk "{for(i=1;i<=NF;i++) if(\$i==\"dev\"){print \$(i+1); exit}}"'
}
for n in "$A" "$B"; do
    sif="$(ssh_iface "$n" || true)"
    if [[ "$sif" == "$IFACE" ]]; then
        echo "ERROR: on $n the SSH session rides '$sif', which is the --iface you asked batman" >&2
        echo "       to enslave — that would likely drop this SSH session. Use a separate" >&2
        echo "       management iface, or re-run with --force if the SSH path is elsewhere." >&2
        [[ "$FORCE" -eq 1 ]] || exit 1
        echo "       --force set; proceeding anyway." >&2
    fi
done

# --- optional binary deploy ------------------------------------------------

if [[ -n "$DEPLOY_BIN" ]]; then
    [[ -f "$DEPLOY_BIN" ]] || { echo "ERROR: --deploy binary not found: $DEPLOY_BIN" >&2; exit 1; }
    for n in "$A" "$B"; do
        echo "==> [$n] deploying $(basename "$DEPLOY_BIN") → /usr/bin/prudent-l2d"
        scp -O -q "$DEPLOY_BIN" "$n:/tmp/prudent-l2d.new"
        ssh "$n" "sudo install -m 0755 /tmp/prudent-l2d.new /usr/bin/prudent-l2d && rm -f /tmp/prudent-l2d.new"
    done
    BIN="/usr/bin/prudent-l2d"
fi

# --- assemble peers.toml (node A = distributor) ---------------------------

echo "==> assembling peers.toml from each node's exported pubkeys"
PEERS="$(mktemp)"
trap 'rm -f "$PEERS"' EXIT
ssh "$A" "$BIN export-pubkeys --keys-dir '$KEYS_DIR' --name nodeA --distributor" >>"$PEERS"
ssh "$B" "$BIN export-pubkeys --keys-dir '$KEYS_DIR' --name nodeB"               >>"$PEERS"
grep -qc '^\[\[peer\]\]' "$PEERS" || { echo "ERROR: export-pubkeys produced no peers" >&2; exit 1; }

for n in "$A" "$B"; do
    ssh "$n" "sudo mkdir -p '$CONF_DIR'"
    scp -O -q "$PEERS" "$n:/tmp/peers.toml"
    ssh "$n" "sudo install -m 0644 /tmp/peers.toml '$CONF_DIR/peers.toml' && rm -f /tmp/peers.toml"
done

# --- write + validate config per node -------------------------------------

write_config() {  # $1=ssh target  $2=distributor(bool)
    local n="$1" dist="$2"
    # Client-side heredoc expansion is intended: every field is a LOCAL var
    # (there are no server-side vars in the body), so `EOF` is deliberately
    # unquoted. `tee` on the far end writes the already-rendered config.
    # shellcheck disable=SC2087
    ssh "$n" "sudo tee '$CONF_DIR/config.toml' >/dev/null" <<EOF
keys_dir        = "$KEYS_DIR"
group_id_hex    = "$GID"
distributor     = $dist
substrate       = "batman_adv"
bridge_iface    = "$BRIDGE_TAP"
substrate_iface = "$SUBSTRATE_TAP"
peers_file      = "$CONF_DIR/peers.toml"
stats_socket    = "$STATS_SOCK"
EOF
    echo "==> [$n] check-config"
    ssh "$n" "$BIN check-config '$CONF_DIR/config.toml'"
}
write_config "$A" true
write_config "$B" false

# --- batman + bridge scaffolding -------------------------------------------

# batctl changed its grammar (modern: `batctl meshif bat0 …`; legacy: `batctl …`).
scaffold_node() {  # $1=ssh target
    local n="$1"
    echo "==> [$n] batman-adv up on $IFACE → bat0 (DAT disabled), bridge $L2_BR"
    ssh "$n" "sudo bash -euo pipefail -c '
        modprobe batman-adv
        ip link set up dev $IFACE
        { batctl meshif bat0 interface add $IFACE 2>/dev/null || batctl if add $IFACE; }
        ip link set up dev bat0
        # DAT off: batman must not answer ARP/NDP for our encrypted endpoints.
        { batctl meshif bat0 distributed_arp_table disable 2>/dev/null \
            || batctl dat 0 2>/dev/null || true; }
        # Bridge that will carry sealed frames between the substrate TAP and bat0.
        ip link add name $L2_BR type bridge 2>/dev/null || true
        ip link set bat0 master $L2_BR
        ip link set up dev $L2_BR
    '"
}
scaffold_node "$A"
scaffold_node "$B"

# --- run the daemon (it creates the two TAPs), then finish the bridge ------

L2_PIDS=()
start_daemon() {  # $1=ssh target  $2=client overlay addr
    local n="$1" addr="$2"
    echo "==> [$n] starting prudent-l2d"
    # Background it; capture the PID for teardown. Logs → /tmp/prudent-l2d.log.
    local pid
    pid="$(ssh "$n" "sudo sh -c 'nohup $BIN run $CONF_DIR/config.toml >/tmp/prudent-l2d.log 2>&1 & echo \$!'")"
    L2_PIDS+=("$n:$pid")
    # Wait for the substrate TAP to appear (the daemon opened it), then bridge
    # it into bat0 and address the client-facing bridge TAP.
    ssh "$n" "sudo bash -euo pipefail -c '
        for i in \$(seq 1 30); do ip link show $SUBSTRATE_TAP >/dev/null 2>&1 && break; sleep 0.5; done
        ip link show $SUBSTRATE_TAP >/dev/null 2>&1 || { echo \"substrate TAP $SUBSTRATE_TAP never appeared\" >&2; exit 1; }
        ip link set $SUBSTRATE_TAP master $L2_BR
        ip link set up dev $SUBSTRATE_TAP
        ip link set up dev $BRIDGE_TAP
        ip -6 addr flush dev $BRIDGE_TAP 2>/dev/null || true
        ip -6 addr add $addr/64 dev $BRIDGE_TAP
    '"
}

# --- teardown --------------------------------------------------------------

teardown() {
    if [[ "$KEEP" -eq 1 ]]; then
        echo "==> --keep: leaving bat0 + $L2_BR + prudent-l2d up on both nodes"
        return
    fi
    echo "==> tearing down"
    for entry in "${L2_PIDS[@]:-}"; do
        [[ -z "$entry" ]] && continue
        local n="${entry%%:*}" pid="${entry##*:}"
        ssh "$n" "sudo kill $pid 2>/dev/null || sudo pkill -f prudent-l2d 2>/dev/null || true" || true
    done
    for n in "$A" "$B"; do
        ssh "$n" "sudo bash -c '
            ip link set $SUBSTRATE_TAP nomaster 2>/dev/null || true
            ip link set bat0 nomaster 2>/dev/null || true
            ip link del $L2_BR 2>/dev/null || true
            { batctl meshif bat0 interface del $IFACE 2>/dev/null || batctl if del $IFACE 2>/dev/null || true; }
        '" || true
    done
}
trap teardown EXIT

start_daemon "$A" "$A_ADDR"
start_daemon "$B" "$B_ADDR"

# --- verify: a group (multicast) frame is sealed on A + opened on B --------

# Dump the stats UDS (the server takes any request line, returns the
# Prometheus counter text, then closes). Try netcat-openbsd, fall back to
# socat — one of the two is on the boards; both are bounded by `timeout`.
l2_read() {  # $1=ssh target
    ssh "$1" "printf 'scrape\n' | { timeout 2 nc -U '$STATS_SOCK' 2>/dev/null \
        || timeout 2 socat - UNIX-CONNECT:'$STATS_SOCK' 2>/dev/null; }"
}
l2_stat() {  # $1=ssh target  $2=counter name (with the _total suffix)
    l2_read "$1" | awk -v k="production_l2_$2" '$1 == k {print $2}'
}

echo "==> driving a multicast ping over $BRIDGE_TAP on $A (group datapath)"
# All-nodes multicast is a group-keyed frame: sealed on A, decrypted on B.
ssh "$A" "ping6 -c 5 -i 0.5 -I $BRIDGE_TAP ff02::1 >/dev/null 2>&1 || true"

sleep 2
SEALED_A="$(l2_stat "$A" frames_sealed_total || echo 0)"
OPENED_B="$(l2_stat "$B" frames_opened_total || echo 0)"
echo "    frames_sealed(A)=$SEALED_A  frames_opened(B)=$OPENED_B"

if [[ "${SEALED_A:-0}" -gt 0 && "${OPENED_B:-0}" -gt 0 ]]; then
    echo "PASS: group frames sealed on $A and opened on $B (L2 encryption over bat0 works)"
else
    echo "FAIL: expected frames_sealed(A)>0 and frames_opened(B)>0" >&2
    echo "      Inspect /tmp/prudent-l2d.log on both nodes + the stats UDS ($STATS_SOCK)." >&2
    echo "      Common causes: batman not converged (batctl o), DAT still on, the OS bridge" >&2
    echo "      not carrying the substrate TAP, or the boot/epoch control frames not yet" >&2
    echo "      exchanged (check ctrl_* + boot_nonce_learned + epoch_installed counters)." >&2
    exit 1
fi
