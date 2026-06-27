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

# --- defaults (overridable via netmgr.env) ---------------------------------
ETH_IFACE="end1"                     # RK3528 GMAC (Radxa BSP)
WLAN_IFACE="wlan0"                   # on-board AIC8800
MESH_IFACE="mesh0"                   # HaLow S1G mesh (managed by halow-mesh-up)
TUN_IFACE="prdt0"                    # Prudent overlay TUN (managed by the daemon)
LIAHONA_ADDR="10.74.99.1/24"         # AP gateway address for phones
NAT64_PREFIX="64:ff9b::/96"          # well-known NAT64 prefix (RFC 6052)
STA_SSID=""                          # configured Wi-Fi to join when no Ethernet
TICK_SECS=20                         # safety re-eval cadence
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
# global address.
has_ipv4() {
    ip -4 -o addr show dev "$1" scope global 2>/dev/null | grep -q .
}

# --- DHCP client (dhcpcd is baked; fall back to busybox udhcpc shape) -------
start_dhcp() { command -v dhcpcd >/dev/null 2>&1 && dhcpcd -n "$1" >/dev/null 2>&1 || true; }
stop_dhcp()  { command -v dhcpcd >/dev/null 2>&1 && dhcpcd -k "$1" >/dev/null 2>&1 || true; }

# --- wlan0 role transitions ------------------------------------------------

stop_ap() {
    systemctl stop prudent-liahona-ap.service 2>/dev/null || true
    systemctl stop prudent-liahona-dhcp.service 2>/dev/null || true
    ip addr flush dev "$WLAN_IFACE" 2>/dev/null || true
}

start_ap() {
    stop_sta
    log "wlan0 → Liahona AP"
    ip addr flush dev "$WLAN_IFACE" 2>/dev/null || true
    ip addr add "$LIAHONA_ADDR" dev "$WLAN_IFACE" 2>/dev/null || true
    ip link set "$WLAN_IFACE" up 2>/dev/null || true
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
    # Bounded wait for association + DHCP lease.
    start_dhcp "$WLAN_IFACE"
    local i
    for i in $(seq 1 15); do
        if has_ipv4 "$WLAN_IFACE"; then return 0; fi
        sleep 1
    done
    return 1
}

# --- gateway / NAT / NAT64 / routing ---------------------------------------

# Set `gateway = <bool>` in the daemon config (creating the line if absent)
# and restart the daemon ONLY when the value actually changes — a blunt but
# correct reload (a SIGHUP hot-reload is a possible refinement, see ADR-0077).
apply_gateway_flag() {
    local want="$1" cur=""
    [ -f "$GW_FILE" ] && cur="$(cat "$GW_FILE")"
    if grep -qE '^[[:space:]]*gateway[[:space:]]*=' "$DAEMON_CONF" 2>/dev/null; then
        sed -i -E "s/^[[:space:]]*gateway[[:space:]]*=.*/gateway = ${want}/" "$DAEMON_CONF"
    else
        printf '\n# ADR-0077: set by prudent-netmgr when an uplink is present.\ngateway = %s\n' "$want" >> "$DAEMON_CONF"
    fi
    if [ "$cur" != "$want" ]; then
        echo "$want" > "$GW_FILE"
        log "gateway flag → $want; restarting prudent-meshd"
        systemctl restart prudent-meshd.service 2>/dev/null || true
    fi
}

enable_nat() {
    local uplink="$1"
    sysctl -wq net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 2>/dev/null || true
    # nftables ruleset is uplink-parameterised via an include var file.
    printf 'define UPLINK = "%s"\n' "$uplink" > "$PM_DIR/nft-uplink.conf"
    nft -f "$PM_DIR/nftables.conf" 2>/dev/null || log "WARN nft load failed"
    # NAT64 (IPv6-only mesh → IPv4 internet) + DNS64.
    systemctl restart prudent-nat64.service 2>/dev/null || true
    systemctl restart prudent-dns64.service 2>/dev/null || true
}

disable_nat() {
    systemctl stop prudent-nat64.service 2>/dev/null || true
    systemctl stop prudent-dns64.service 2>/dev/null || true
    nft flush ruleset 2>/dev/null || true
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

    if has_carrier "$ETH_IFACE"; then
        # Ethernet present → AP role, Ethernet uplink.
        ip link set "$ETH_IFACE" up 2>/dev/null || true
        has_ipv4 "$ETH_IFACE" || start_dhcp "$ETH_IFACE"
        role="ap"
        has_ipv4 "$ETH_IFACE" && uplink="$ETH_IFACE"
    elif [ "$cur_role" = "sta" ] && has_ipv4 "$WLAN_IFACE"; then
        # Already a STA with a live lease → keep it (don't churn wpa_supplicant
        # every tick); only the uplink/gateway side re-applies idempotently.
        role="sta"
        uplink="$WLAN_IFACE"
    elif start_sta; then
        # No Ethernet but the configured Wi-Fi joined → STA uplink.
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
        enable_nat "$uplink"
        remove_mesh_default_route
    else
        apply_gateway_flag false
        disable_nat
        install_mesh_default_route
    fi
    if [ "$uplink" != "$cur_uplink" ]; then
        echo "$uplink" > "$UPLINK_FILE"
        log "role=$role uplink=$uplink"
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
