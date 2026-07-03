#!/usr/bin/env bash
# /usr/local/sbin/prudent-nat64-up.sh — bring up the tayga NAT64 translator.
#
# Creates the `nat64` TUN, assigns tayga's IPv4, and routes both the NAT64
# prefix (64:ff9b::/96) and tayga's dynamic IPv4 pool at the translator. The
# gateway's nftables masquerade then sends the translated IPv4 out the uplink.
# Idempotent: re-running after a role flip is safe.
#
# Invoked as ExecStartPre by prudent-nat64.service; the matching teardown is
# nat64-down.sh (ExecStopPost).
set -euo pipefail

CONF="/etc/prudent-mesh/tayga.conf"
DEV="nat64"
NAT64_PREFIX="64:ff9b::/96"
POOL="192.168.255.0/24"

install -d -m0755 /var/spool/tayga

# Create the persistent TUN if it doesn't already exist.
ip link show "$DEV" >/dev/null 2>&1 || tayga --config "$CONF" --mktun

ip link set "$DEV" up
# Route the NAT64 prefix + the dynamic IPv4 pool into the translator.
ip route replace "$POOL" dev "$DEV" 2>/dev/null || true
ip -6 route replace "$NAT64_PREFIX" dev "$DEV" 2>/dev/null || true

# Forwarding must be on for the translated packets to leave the box.
sysctl -wq net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 2>/dev/null || true
