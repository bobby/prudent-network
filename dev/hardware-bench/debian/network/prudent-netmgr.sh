#!/usr/bin/env bash
# /usr/local/sbin/prudent-netmgr.sh — Prudent Mesh host network role manager.
#
# Implements the single-AIC8800-radio role state machine for the two operator
# use-cases (ADR-0077 host layer / Part B):
#
#   Ethernet connected → join HaLow mesh + get a DHCP lease on end* + advertise
#       the Liahona AP (phones) + share the uplink to the mesh via NAT/NAT64.
#   No Ethernet        → join HaLow mesh + join the configured Wi-Fi AP (STA);
#       if reachable, share THAT uplink; if not, advertise Liahona instead.
#
# One radio (wlan0) → one role at a time:
#   role = AP   ⟺  Ethernet up   OR  (no Ethernet AND configured Wi-Fi down)
#   role = STA  ⟺  no Ethernet   AND configured Wi-Fi reachable
#
# Uplink (the internet egress) = end* (carrier+lease) | wlan0-STA (assoc+lease)
# | none. Whenever an uplink exists this node is a GATEWAY: it flips
# `gateway = true` in the daemon config (the daemon then advertises is_gateway
# per ADR-0077), enables forwarding + NAT + NAT64, and stops installing the
# mesh default route. A non-gateway node installs `::/0 dev prdt0` so its
# internet-bound traffic flows to whichever peer IS a gateway. The daemon never
# touches host routing or probes interfaces (L26) — this script owns all of it.
#
# Driven by prudent-netmgr.service: a long-running loop that re-evaluates on
# `ip monitor` link/addr events (debounced) and on a periodic safety tick.
#
# Config: /etc/prudent-mesh/netmgr.env (templated at first boot from
# device.toml). All knobs have safe defaults so an unprovisioned board still
# behaves (AP-only, no uplink).
#
# NB: deliberately NOT `set -e`. This is a resilient long-running loop — a
# transient `ip`/`nft`/`systemctl` failure (or a `[ -f X ] && ...` that returns
# false because a state file doesn't exist yet) must NOT kill the manager. We
# keep `-u` (catch unset vars; every knob is defaulted before the env source)
# and `-o pipefail`.
set -uo pipefail

PM_DIR="/etc/prudent-mesh"
NETMGR_ENV="$PM_DIR/netmgr.env"
DAEMON_CONF="$PM_DIR/config.toml"
STATE_DIR="/run/prudent-netmgr"
ROLE_FILE="$STATE_DIR/role"          # last applied wlan0 role: ap | sta
GW_FILE="$STATE_DIR/gateway"         # last applied gateway flag: true | false
UPLINK_FILE="$STATE_DIR/uplink"      # last applied uplink iface (or "none")
ETH_CARRIER_FILE="$STATE_DIR/eth_carrier"  # last Ethernet carrier: 1 | 0
FED_FILE="$STATE_DIR/federated"      # last applied federated_prefixes list (or "none")

# --- defaults (overridable via netmgr.env) ---------------------------------
ETH_IFACE="end1"                     # RK3528 GMAC (Radxa BSP)
WLAN_IFACE="wlan0"                   # on-board AIC8800
MESH_IFACE="mesh0"                   # HaLow S1G mesh (managed by halow-mesh-up)
TUN_IFACE="prdt0"                    # Prudent overlay TUN (managed by the daemon)
LIAHONA_ADDR="10.74.99.1/24"         # AP gateway address for phones (IPv4)
LIAHONA6_ADDR="fd74:9900::1/64"      # AP gateway address for phones (IPv6 ULA)
LIAHONA6_PREFIX="fd74:9900::/64"     # the Liahona IPv6 prefix (for NAT66 + RA)
NAT64_PREFIX="64:ff9b::/96"          # well-known NAT64 prefix (RFC 6052)
STA_SSID=""                          # configured Wi-Fi to join when no Ethernet
TICK_SECS=20                         # safety re-eval cadence
# --- federation (M5, scoped federation adverts) ----------------------------
# A *federated backhaul* is a link to a PEER network (another Prudent Site's
# ULA — federation is ULA-only in v1, ADR-0082) — NOT the internet. When live,
# this node
# advertises the peer network's prefixes via the daemon's `federated_prefixes`
# (SIGHUP hot-reload, mirror of the `gateway` flag) so the mesh routes exactly
# that federated traffic toward it — without claiming the internet `is_gateway`
# role (which would blackhole ::/0 on a federation-only node).
FED_IFACE=""                         # iface facing the peer network ("" = federation off)
FED_ADDR=""                          # optional addr/CIDR to hold on FED_IFACE (e.g. fd99:aabb::2/64)
FED_PREFIXES=""                      # space-separated peer prefixes, e.g. "fd99:aabb::/32"
FED_NEXTHOP=""                       # optional next-hop router on FED_IFACE (default: on-link)
FED_PROBE_ADDR=""                    # optional peer-network addr to ping6 before advertising
FED_REMOTE_PREFIXES=""               # prefixes OTHER nodes carry — steered into the mesh
                                     # (needed on a node that is itself an internet gateway,
                                     # whose uplink default would otherwise swallow them)
# Per-deployment overrides:
# shellcheck source=/dev/null
[ -r "$NETMGR_ENV" ] && . "$NETMGR_ENV"

log() { echo "prudent-netmgr: $*" | systemd-cat -t prudent-netmgr 2>/dev/null || echo "prudent-netmgr: $*" >&2; }
mkdir -p "$STATE_DIR"

# --- link helpers ----------------------------------------------------------

# An interface has a live carrier (cable plugged + link partner) when its
# kernel carrier flag reads 1. Absent file → iface missing → no carrier.
has_carrier() {
    local f="/sys/class/net/$1/carrier"
    [ -r "$f" ] && [ "$(cat "$f" 2>/dev/null)" = "1" ]
}

# An interface has a usable IPv4 lease when it carries a non-link-local
# global address. CRUCIAL: exclude the 169.254/16 IPv4LL (APIPA) fallback —
# dhcpcd assigns it as `scope global noprefixroute` when DHCP fails, so a bare
# `scope global` check false-matches it and would declare an uplink (and flip
# the node to gateway) on a board that has carrier but NO DHCP lease / no
# internet. (H1 bench: board B sat on 169.254 yet claimed gateway=true.)
has_ipv4() {
    ip -4 -o addr show dev "$1" scope global 2>/dev/null \
        | grep -oE 'inet [0-9.]+' | grep -vE '^inet 169\.254\.' | grep -q inet
}

# An interface has a usable IPv6 uplink when it carries a global-UNICAST
# (2000::/3) address — an internet-routable v6. This excludes fe80 link-local
# (scope link, already filtered) AND fd00::/8 ULAs (the mesh fd<gid>::/48 and
# the Liahona fd74:9900::/64, which are local-only, never an uplink). Lets an
# IPv6-ONLY uplink mark the node a gateway even when DHCPv4 fails (e.g. the
# router serves IPv6 via SLAAC but won't hand out a v4 lease).
has_ipv6() {
    ip -6 -o addr show dev "$1" scope global 2>/dev/null \
        | grep -oiE 'inet6 [0-9a-f:]+' | grep -qiE '^inet6 [23][0-9a-f]*:'
}

# --- DHCP client (dhcpcd is baked; fall back to busybox udhcpc shape) -------
start_dhcp() { command -v dhcpcd >/dev/null 2>&1 && dhcpcd -n "$1" >/dev/null 2>&1 || true; }
stop_dhcp()  { command -v dhcpcd >/dev/null 2>&1 && dhcpcd -k "$1" >/dev/null 2>&1 || true; }

# --- wlan0 role transitions ------------------------------------------------

# ADR-0077 pure-IPv6 Liahona: give phones a routable IPv6 path across the mesh
# with NO NAT64/DNS64. The mesh routes member addresses (the L15 hybrid-key
# IIDs), not the phone's subnet — so we masquerade the Liahona prefix onto THIS
# node's own prdt0 (mesh) address (NAT66). Replies then route back to us as a
# normal mesh peer, and we un-NAT to the phone. On a gateway the phone egresses
# via the uplink instead (the gateway nftables `ip6 nat` uplink-masquerade fires
# by oifname), so this prdt0-scoped rule is inert there — both rules coexist and
# self-select by output interface. Kept in a dedicated table so the gateway
# disable_nat (which deletes `ip6 nat`) never touches it.
setup_liahona_v6() {
    sysctl -wq net.ipv6.conf.all.forwarding=1 2>/dev/null || true
    ip -6 addr add "$LIAHONA6_ADDR" dev "$WLAN_IFACE" 2>/dev/null || true
    nft add table ip6 prudent_liahona 2>/dev/null || true
    nft 'add chain ip6 prudent_liahona postrouting { type nat hook postrouting priority srcnat ; }' 2>/dev/null || true
    # Idempotent: flush our chain before re-adding the single rule.
    nft flush chain ip6 prudent_liahona postrouting 2>/dev/null || true
    nft add rule ip6 prudent_liahona postrouting ip6 saddr "$LIAHONA6_PREFIX" oifname "$TUN_IFACE" masquerade 2>/dev/null \
        || log "WARN could not install Liahona NAT66 rule (phones won't reach the mesh over IPv6)"
}

teardown_liahona_v6() {
    nft delete table ip6 prudent_liahona 2>/dev/null || true
    ip -6 addr flush dev "$WLAN_IFACE" 2>/dev/null || true
}

# Clamp TCP MSS for traffic crossing the 1280-MTU overlay (prdt0). ICMP works
# without this, but TCP (HTTPS) blackholes when a large segment exceeds the mesh
# MTU and PMTUD is dropped along the path. 1220 = 1280 - 40 (IPv6 hdr) - 20 (TCP
# hdr). Applied to forwarded SYN/SYN-ACK in BOTH directions (iif/oif prdt0) so
# both endpoints negotiate a fitting MSS. Idempotent; kept in its own table so
# nothing else flushes it. Every node that relays mesh TCP needs this — called
# unconditionally from evaluate().
ensure_mss_clamp() {
    nft add table ip6 prudent_mss 2>/dev/null || true
    nft 'add chain ip6 prudent_mss forward { type filter hook forward priority mangle ; policy accept ; }' 2>/dev/null || true
    nft flush chain ip6 prudent_mss forward 2>/dev/null || true
    nft add rule ip6 prudent_mss forward oifname "$TUN_IFACE" tcp flags syn tcp option maxseg size set 1220 2>/dev/null \
        || log "WARN could not install MSS clamp (TCP over the mesh may stall on large segments)"
    nft add rule ip6 prudent_mss forward iifname "$TUN_IFACE" tcp flags syn tcp option maxseg size set 1220 2>/dev/null || true
}

stop_ap() {
    systemctl stop prudent-liahona-ap.service 2>/dev/null || true
    systemctl stop prudent-liahona-dhcp.service 2>/dev/null || true
    teardown_liahona_v6
    ip addr flush dev "$WLAN_IFACE" 2>/dev/null || true
}

start_ap() {
    stop_sta
    log "wlan0 → Liahona AP"
    ip addr flush dev "$WLAN_IFACE" 2>/dev/null || true
    ip addr add "$LIAHONA_ADDR" dev "$WLAN_IFACE" 2>/dev/null || true
    ip link set "$WLAN_IFACE" up 2>/dev/null || true
    setup_liahona_v6
    systemctl restart prudent-liahona-ap.service 2>/dev/null || true
    systemctl restart prudent-liahona-dhcp.service 2>/dev/null || true
}

stop_sta() {
    systemctl stop prudent-wifi-sta.service 2>/dev/null || true
    stop_dhcp "$WLAN_IFACE"
}

# Returns 0 if wlan0 came up as a STA with a lease on $STA_SSID.
start_sta() {
    [ -n "$STA_SSID" ] || return 1
    stop_ap
    log "wlan0 → STA (joining '$STA_SSID')"
    systemctl restart prudent-wifi-sta.service 2>/dev/null || return 1
    # Bounded wait for association + a usable lease (IPv4 or global IPv6).
    start_dhcp "$WLAN_IFACE"
    local i
    for i in $(seq 1 15); do
        if has_ipv4 "$WLAN_IFACE" || has_ipv6 "$WLAN_IFACE"; then return 0; fi
        sleep 1
    done
    return 1
}

# --- gateway / NAT / NAT64 / routing ---------------------------------------

# Set `gateway = <bool>` in the daemon config (creating the line if absent)
# and SIGHUP the daemon ONLY when the value actually changes. ADR-0077 adopted
# the hot-reload refinement: `systemctl reload` (→ SIGHUP) makes the running
# daemon re-read config.toml and swap its gateway role in place — no restart, no
# QUIC teardown, no mesh re-convergence. We fall back to a full restart if
# reload is somehow unsupported, so the flag still takes effect either way.
apply_gateway_flag() {
    local want="$1" cur=""
    [ -f "$GW_FILE" ] && cur="$(cat "$GW_FILE")"
    # Already in the desired state → nothing to do. The early return also avoids
    # rewriting config.toml (a fresh inode the daemon may be watching) on every
    # safety tick.
    [ "$cur" = "$want" ] && return 0
    if grep -qE '^[[:space:]]*gateway[[:space:]]*=' "$DAEMON_CONF" 2>/dev/null; then
        sed -i -E "s/^[[:space:]]*gateway[[:space:]]*=.*/gateway = ${want}/" "$DAEMON_CONF"
    else
        printf '\n# ADR-0077: set by prudent-netmgr when an uplink is present.\ngateway = %s\n' "$want" >> "$DAEMON_CONF"
    fi
    log "gateway flag → $want; reloading prudent-meshd (SIGHUP, no restart)"
    # Persist the new flag to the state file ONLY if the (re)load succeeded. A
    # swallowed failure that still recorded `want` would make cur==want on the
    # next tick and never retry — config.toml would say gateway=true while the
    # daemon never re-read it and never advertised is_gateway (L11). Try the
    # hot reload first; if it fails, fall back to a restart.
    if systemctl reload prudent-meshd.service 2>/dev/null; then
        echo "$want" > "$GW_FILE"
    elif systemctl restart prudent-meshd.service 2>/dev/null; then
        log "WARN prudent-meshd reload unsupported; fell back to restart for gateway=$want"
        echo "$want" > "$GW_FILE"
    else
        log "WARN prudent-meshd reload+restart both failed (gateway=$want not yet active; retrying next tick)"
    fi
}

# --- federation (M5) ---------------------------------------------------------

# Set `federated_prefixes = [...]` in the daemon config and SIGHUP — the M5
# mirror of apply_gateway_flag. `$1` is the space-separated prefix list ("" =
# no federated reach → `[]`). Same L11 posture: the state file records the new
# value ONLY after a successful reload/restart, so a failed reload retries on
# the next tick instead of silently diverging (config says one thing, the
# running daemon another).
apply_federated_prefixes() {
    local want="$1" cur="none"
    [ -f "$FED_FILE" ] && cur="$(cat "$FED_FILE")"
    [ "$cur" = "$want" ] && return 0

    local has_line=0
    grep -qE '^[[:space:]]*federated_prefixes[[:space:]]*=' "$DAEMON_CONF" 2>/dev/null && has_line=1
    # No existing line and nothing to advertise: the config default is
    # already [] — record the state without rewriting config.toml.
    if [ -z "$want" ] && [ "$has_line" -eq 0 ]; then
        echo "$want" > "$FED_FILE"
        return 0
    fi

    # Build the TOML array from the space-separated list.
    local toml="[]" p sep=""
    if [ -n "$want" ]; then
        toml="["
        for p in $want; do toml="${toml}${sep}\"${p}\""; sep=", "; done
        toml="${toml}]"
    fi

    # Rewrite in a TEMP copy and VALIDATE it before swapping it in, for
    # two reasons:
    #   1. `systemctl reload` (ExecReload = `kill -HUP`) exits 0 the
    #      instant the signal is delivered — even when the daemon then
    #      REJECTS the new config — so keying $FED_FILE off the reload
    #      exit code would silently record a rejected prefix (e.g. a
    #      non-canonical `fd99:aabb::1/32`) as "applied" and never retry.
    #      `check-config` runs the exact same parse the SIGHUP handler
    #      will, so its success is a real accept signal.
    #   2. The removal is multi-line aware: a hand-written multi-line TOML
    #      array is dropped whole. A line-oriented `sed s/.../` rewrote
    #      only the key's first line, leaving the continuation lines as
    #      invalid TOML (breaking both the SIGHUP reload and any later
    #      restart). The awk below strips the whole key (single- OR
    #      multi-line array) plus our own marker comment, then appends the
    #      canonical single-line form.
    local tmp
    if ! tmp="$(mktemp "${DAEMON_CONF}.XXXXXX" 2>/dev/null)"; then
        log "WARN federated_prefixes: mktemp failed; skipping (retry next tick)"
        return 1
    fi
    awk '
        skip { if ($0 ~ /\]/) skip=0; next }
        /^[[:space:]]*federated_prefixes[[:space:]]*=/ {
            if ($0 ~ /\]/) next   # single-line array: drop just this line
            skip=1; next          # multi-line: drop through the closing ]
        }
        /^# M5: set by prudent-netmgr/ { next }
        { print }
    ' "$DAEMON_CONF" > "$tmp"
    printf '# M5: set by prudent-netmgr when a federated backhaul is present.\nfederated_prefixes = %s\n' "$toml" >> "$tmp"

    if ! /usr/bin/prudent-meshd check-config "$tmp" >/dev/null 2>&1; then
        log "WARN federated_prefixes=${toml} rejected by check-config; NOT applying (config unchanged, retry next tick)"
        rm -f "$tmp"
        return 1
    fi
    chmod --reference="$DAEMON_CONF" "$tmp" 2>/dev/null || true
    mv "$tmp" "$DAEMON_CONF"

    log "federated_prefixes → ${toml}; reloading prudent-meshd (SIGHUP, no restart)"
    if systemctl reload prudent-meshd.service 2>/dev/null; then
        echo "$want" > "$FED_FILE"
    elif systemctl restart prudent-meshd.service 2>/dev/null; then
        log "WARN prudent-meshd reload unsupported; fell back to restart for federated_prefixes=${toml}"
        echo "$want" > "$FED_FILE"
    else
        log "WARN prudent-meshd reload+restart both failed (federated_prefixes not yet active; retrying next tick)"
    fi
}

# Install the CARRIER-side plumbing: forwarding + the kernel routes toward the
# peer network out FED_IFACE (the daemon's FederationEgress hands a matched
# packet to the kernel; these routes are what carry it across the boundary).
# Idempotent (`route replace`), so safe to re-run every tick while the link is
# up. NB: the peer network needs a RETURN route to this mesh's fd<gid>::/48 via
# this node's FED_IFACE address — that half lives on the peer-side router.
enable_federation() {
    sysctl -wq net.ipv6.conf.all.forwarding=1 2>/dev/null || true
    ip link set "$FED_IFACE" up 2>/dev/null || true
    [ -n "$FED_ADDR" ] && ip -6 addr replace "$FED_ADDR" dev "$FED_IFACE" 2>/dev/null
    local p
    for p in $FED_PREFIXES; do
        if [ -n "$FED_NEXTHOP" ]; then
            ip -6 route replace "$p" via "$FED_NEXTHOP" dev "$FED_IFACE" 2>/dev/null \
                || log "WARN could not install federated route $p via $FED_NEXTHOP"
        else
            ip -6 route replace "$p" dev "$FED_IFACE" 2>/dev/null \
                || log "WARN could not install federated route $p dev $FED_IFACE"
        fi
    done
}

disable_federation() {
    local p
    for p in $FED_PREFIXES; do
        ip -6 route del "$p" 2>/dev/null || true
    done
}

# CLIENT-side steering for prefixes OTHER nodes carry. A non-gateway node's
# `::/0 dev prdt0` already covers them; a node that IS an internet gateway
# keeps its uplink default, which would swallow federated-prefix traffic (a
# peer-network ULA is not internet-routable — it would leak toward the uplink
# and die). Explicit /32-etc routes into the overlay are more specific than
# both defaults, so they are safe to install unconditionally on every role.
ensure_federated_remote_routes() {
    local p
    for p in $FED_REMOTE_PREFIXES; do
        ip -6 route replace "$p" dev "$TUN_IFACE" 2>/dev/null \
            || log "WARN could not steer remote federated prefix $p into $TUN_IFACE"
    done
}

# The federated backhaul is usable when the iface has carrier and (when a probe
# address is configured) a peer-network host actually answers. The probe runs
# AFTER enable_federation installed the routes, so it exercises the real
# forwarding path, and it keeps the advert honest: carrier-up with a dead peer
# router withdraws the claim on the next tick.
fed_link_up() {
    [ -n "$FED_IFACE" ] && [ -n "$FED_PREFIXES" ] || return 1
    has_carrier "$FED_IFACE"
}

fed_probe_ok() {
    [ -n "$FED_PROBE_ADDR" ] || return 0
    ping -6 -c 1 -W 2 "$FED_PROBE_ADDR" >/dev/null 2>&1
}

enable_nat() {
    local uplink="$1"
    sysctl -wq net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 2>/dev/null || true
    # nftables ruleset is uplink-parameterised via an include var file.
    printf 'define UPLINK = "%s"\n' "$uplink" > "$PM_DIR/nft-uplink.conf"
    nft -f "$PM_DIR/nftables.conf" 2>/dev/null || log "WARN nft load failed"
    # NAT64 translation (IPv6-only mesh → IPv4 internet) is gateway-only — only
    # the box with the uplink runs tayga. Surface a failed start: nat64-up.sh
    # runs `set -euo pipefail` as ExecStartPre, so a missing tayga or
    # /dev/net/tun fails the unit silently; without this log the box would
    # advertise is_gateway while dropping all 64:ff9b::/96 egress with nothing
    # in the journal to explain it (L11). DNS64 (unbound) is NOT started here —
    # it runs per-node, boot-enabled (the NAT64 *ingress* board synthesises even
    # when it is itself a non-gateway client; see prudent-dns64.service).
    systemctl restart prudent-nat64.service 2>/dev/null || log "WARN prudent-nat64 restart failed (NAT64 egress down)"
}

disable_nat() {
    # Stop tayga (gateway-only). Leave prudent-dns64 running — it is per-node
    # (boot-enabled), independent of whether THIS box currently has an uplink;
    # a non-gateway still needs to synthesise for any phone attached to it.
    systemctl stop prudent-nat64.service 2>/dev/null || true
    # Delete ONLY the tables this script owns (see nftables.conf) — never
    # `nft flush ruleset`, which would wipe any co-resident host rules (the
    # meshd daemon's, operator-added input/SSH allows) that have nothing to do
    # with NAT64 and would not return until an uplink reappears.
    nft delete table inet filter 2>/dev/null || true
    nft delete table ip nat 2>/dev/null || true
    nft delete table ip6 nat 2>/dev/null || true
}

# Non-gateway nodes route internet-bound traffic into the mesh; the daemon
# forwards it to whichever peer advertises is_gateway. Gateways keep their
# own uplink default and must NOT install this (it would blackhole egress).
install_mesh_default_route() {
    ip -6 route replace default dev "$TUN_IFACE" metric 1024 2>/dev/null || true
}
remove_mesh_default_route() {
    ip -6 route del default dev "$TUN_IFACE" metric 1024 2>/dev/null || true
}

# --- the evaluation ---------------------------------------------------------

evaluate() {
    local role uplink="none"

    local cur_role=""; [ -f "$ROLE_FILE" ] && cur_role="$(cat "$ROLE_FILE")"

    # Detect an Ethernet carrier DROP (was up last tick, gone now). Removing the
    # cable is a topology change that warrants a fresh STA probe even though we
    # were in AP role — otherwise the AP-stickiness guard (which exists to stop
    # per-tick AP churn against an unreachable Wi-Fi) would also block the
    # legitimate AP→STA switch when Ethernet is unplugged, stranding the node on
    # the Liahona AP with no uplink. (H1 bench: had to clear /run to force STA.)
    local eth_now=0; has_carrier "$ETH_IFACE" && eth_now=1
    local eth_was=1; [ -f "$ETH_CARRIER_FILE" ] && eth_was="$(cat "$ETH_CARRIER_FILE")"
    local eth_dropped=0; [ "$eth_was" = "1" ] && [ "$eth_now" = "0" ] && eth_dropped=1
    echo "$eth_now" > "$ETH_CARRIER_FILE"

    # TCP-over-mesh MSS clamp — always ensured (every node relays mesh TCP).
    ensure_mss_clamp

    if has_carrier "$ETH_IFACE"; then
        # Ethernet present → AP role, Ethernet uplink. A usable uplink is a real
        # IPv4 lease OR a global IPv6 (the pure-IPv6 case: the router serves v6
        # via SLAAC but no v4 lease — the mesh + phone path are IPv6-only, so v6
        # alone is enough to be a gateway).
        ip link set "$ETH_IFACE" up 2>/dev/null || true
        has_ipv4 "$ETH_IFACE" || start_dhcp "$ETH_IFACE"
        role="ap"
        { has_ipv4 "$ETH_IFACE" || has_ipv6 "$ETH_IFACE"; } && uplink="$ETH_IFACE"
    elif [ "$cur_role" = "sta" ] && { has_ipv4 "$WLAN_IFACE" || has_ipv6 "$WLAN_IFACE"; }; then
        # Already a STA with a live lease → keep it (don't churn wpa_supplicant
        # every tick); only the uplink/gateway side re-applies idempotently.
        role="sta"
        uplink="$WLAN_IFACE"
    elif { [ "$cur_role" != "ap" ] || [ "$eth_dropped" = "1" ]; } && start_sta; then
        # No Ethernet, and either not already settled as the Liahona AP OR the
        # Ethernet cable was just unplugged (topology change → re-probe). The
        # AP-stickiness guard (`cur_role != ap`) exists so a configured-but-
        # unreachable SSID doesn't tear the AP down every tick (start_sta fails,
        # role stays "ap" == cur_role, change-guarded start_ap never re-fires,
        # AP stranded down). But `eth_dropped` overrides it once, so removing
        # Ethernet correctly triggers the AP→STA switch.
        role="sta"
        uplink="$WLAN_IFACE"
    else
        # No Ethernet, no Wi-Fi → fall back to Liahona AP, no uplink.
        role="ap"
        uplink="none"
    fi

    # Apply the wlan0 role only on change (avoid hostapd churn). `cur_role` was
    # read at the top of evaluate().
    if [ "$role" != "$cur_role" ]; then
        case "$role" in
            ap)  start_ap ;;
            sta) : ;;  # start_sta already brought it up
        esac
        echo "$role" > "$ROLE_FILE"
    fi

    # Apply uplink / gateway / NAT / routing.
    local cur_uplink=""; [ -f "$UPLINK_FILE" ] && cur_uplink="$(cat "$UPLINK_FILE")"
    if [ "$uplink" != "none" ]; then
        apply_gateway_flag true
        # (Re)load NAT/NAT64 only when the uplink actually changes. Restarting
        # tayga + unbound every safety tick would drop all live NAT64
        # translation sessions and the DNS64 cache (and bounce the masquerade)
        # roughly every TICK_SECS; the services self-heal via systemd Restart=.
        [ "$uplink" != "$cur_uplink" ] && enable_nat "$uplink"
        remove_mesh_default_route
    else
        apply_gateway_flag false
        [ "$uplink" != "$cur_uplink" ] && disable_nat
        install_mesh_default_route
    fi
    if [ "$uplink" != "$cur_uplink" ]; then
        echo "$uplink" > "$UPLINK_FILE"
        log "role=$role uplink=$uplink"
    fi

    # --- federation (M5) — orthogonal to the internet-gateway role above.
    # A live federated backhaul advertises the peer network's prefixes
    # (scoped adverts) whether or not this node also has an internet uplink;
    # losing the backhaul withdraws the claim the same way.
    ensure_federated_remote_routes
    if fed_link_up; then
        enable_federation
        if fed_probe_ok; then
            apply_federated_prefixes "$FED_PREFIXES"
        else
            log "federated backhaul $FED_IFACE up but probe $FED_PROBE_ADDR unanswered; withdrawing advert"
            apply_federated_prefixes ""
        fi
    else
        apply_federated_prefixes ""
        [ -n "$FED_IFACE" ] && disable_federation
    fi
}

# --- main loop -------------------------------------------------------------
# Re-evaluate on every link/addr/route change (debounced to one eval per burst)
# and on a periodic safety tick. `ip monitor` blocks until an event; the
# `timeout` bounds the wait so the periodic tick still fires when idle.
log "starting (eth=$ETH_IFACE wlan=$WLAN_IFACE sta_ssid='${STA_SSID:-<none>}')"
evaluate
while true; do
    timeout "$TICK_SECS" ip monitor link address route >/dev/null 2>&1 || true
    # Coalesce a burst of events before re-evaluating.
    sleep 1
    evaluate
done
