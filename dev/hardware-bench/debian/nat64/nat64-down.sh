#!/usr/bin/env bash
# /usr/local/sbin/prudent-nat64-down.sh — tear down the tayga NAT64 TUN.
# Invoked as ExecStopPost by prudent-nat64.service when this node stops being a
# gateway. Best-effort: never fail the unit stop on a missing iface/route.
set -u

DEV="nat64"
ip -6 route del "64:ff9b::/96" dev "$DEV" 2>/dev/null || true
ip route del "192.168.255.0/24" dev "$DEV" 2>/dev/null || true
ip link set "$DEV" down 2>/dev/null || true
# Leave the persistent TUN in place (cheap; re-up is idempotent). A full
# `tayga --rmtun` would churn the device on every uplink flap.
exit 0
