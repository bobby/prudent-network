#!/usr/bin/env bash
#
# Deploy prudent-meshd + provisioning onto a booted Radxa Debian (BSP)
# ROCK 2A node over SSH. The Debian/BSP analogue of the OpenWrt
# flash-device.sh seed step — but we provision a *running* node over SSH
# instead of seeding a rootfs image, so there's no Docker loopback.
#
# Pushes: the static aarch64-musl binary, config.toml (reused verbatim
# from ../openwrt/files/etc/prudent-mesh/), the per-device device.toml
# (from ../provisioning/gen-device-manifest.sh), the systemd units, the
# first-boot provisioning script, the FULL host networking layer
# (prudent-netmgr + nftables + NAT64/DNS64 + Liahona/STA configs — ADR-0077
# Part B + the M5 federation arm), the ATAK cot-gateway (M2), and — when
# present — the HaLow radio configs. Then enables the units. First boot of
# prudent-firstboot generates keys/site-root/bootstrap; pair-nodes.sh pairs
# post-boot (and wires COT_PEERS).
#
# Idempotent re-deploy: run it again after a git pull to refresh the
# binary + every script/config it owns. Operator-owned state is preserved:
# netmgr.env / cot-gateway.env are installed only when absent.
#
# Usage:
#   ./deploy.sh --target radxa@192.168.1.50 \
#       --serial PM-HW-0001 --network-gid 9c509b4592 --mesh-psk-file ./mesh.psk
#
# Access model: Radxa Debian logs in as `radxa` (sudo). Pass --sudo to
# prefix privileged commands with sudo (default on). For an air-gapped
# lab, set up an SSH key + NOPASSWD sudo first so this runs unattended
# (see README "Security posture").

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BENCH_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$BENCH_DIR/../.." && pwd)"

TARGET=""; SERIAL=""; NETWORK_GID=""; MESH_PSK_FILE=""; LIAHONA_PSK_FILE=""
SUDO="sudo"; BIN_DEFAULT="$REPO_ROOT/target/aarch64-unknown-linux-musl/release/prudent-meshd"; BIN="$BIN_DEFAULT"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --target)           TARGET="$2"; shift 2 ;;
        --serial)           SERIAL="$2"; shift 2 ;;
        --network-gid)      NETWORK_GID="$2"; shift 2 ;;
        --mesh-psk-file)    MESH_PSK_FILE="$2"; shift 2 ;;
        --liahona-psk-file) LIAHONA_PSK_FILE="$2"; shift 2 ;;
        --binary)           BIN="$2"; shift 2 ;;
        --no-sudo)          SUDO=""; shift ;;
        *) echo "deploy.sh: unknown arg $1" >&2; exit 1 ;;
    esac
done
[[ -n "$TARGET" && -n "$SERIAL" && -n "$NETWORK_GID" ]] || {
    echo "deploy.sh: --target, --serial, --network-gid required" >&2; exit 1; }
[[ -f "$BIN" ]] || { echo "deploy.sh: binary not found: $BIN" >&2
    echo "  cross-compile first (the bin has required-features=[\"daemon\"]):" >&2
    echo "  cargo zigbuild -p prudent-mesh --features daemon --bin prudent-meshd --release --target aarch64-unknown-linux-musl" >&2
    exit 1; }

SSH=(ssh -o BatchMode=yes -o ConnectTimeout=10 "$TARGET")
SCP=(scp -O -o BatchMode=yes)

# 1. Per-device manifest (reuses the OpenWrt generator; OS-agnostic).
DEV_DIR="$BENCH_DIR/target/devices/$SERIAL"; mkdir -p "$DEV_DIR"
MANIFEST_ARGS=(--serial "$SERIAL" --network-gid "$NETWORK_GID" --device-dir "$DEV_DIR")
[[ -n "$MESH_PSK_FILE" ]]    && MANIFEST_ARGS+=(--mesh-psk-file "$MESH_PSK_FILE")
[[ -n "$LIAHONA_PSK_FILE" ]] && MANIFEST_ARGS+=(--liahona-psk-file "$LIAHONA_PSK_FILE")
"$BENCH_DIR/provisioning/gen-device-manifest.sh" "${MANIFEST_ARGS[@]}"

echo "==> staging files to $TARGET:/tmp/prudent-deploy"
# Explicit dirs (not brace expansion) — `ssh host '...'` runs under the
# target's login shell, which may be POSIX sh (dash/ash) where {a,b,c} is
# not expanded and would create one literal directory.
"${SSH[@]}" 'rm -rf /tmp/prudent-deploy && mkdir -p /tmp/prudent-deploy/bin /tmp/prudent-deploy/etc /tmp/prudent-deploy/sbin /tmp/prudent-deploy/sysd'
"${SCP[@]}" "$BIN"                                                    "$TARGET:/tmp/prudent-deploy/bin/prudent-meshd"
"${SCP[@]}" "$BENCH_DIR/openwrt/files/etc/prudent-mesh/config.toml"   "$TARGET:/tmp/prudent-deploy/etc/config.toml"
"${SCP[@]}" "$DEV_DIR/device.toml"                                    "$TARGET:/tmp/prudent-deploy/etc/device.toml"
"${SCP[@]}" "$SCRIPT_DIR/prudent-firstboot.sh"                        "$TARGET:/tmp/prudent-deploy/sbin/prudent-firstboot.sh"
"${SCP[@]}" "$SCRIPT_DIR"/systemd/*.service                          "$TARGET:/tmp/prudent-deploy/sysd/"
# On-node HaLow mesh bring-up (Phase 3) — operator runs it on the node.
[[ -f "$SCRIPT_DIR/wireless/halow-mesh-up.sh" ]] && \
    "${SCP[@]}" "$SCRIPT_DIR/wireless/halow-mesh-up.sh"               "$TARGET:/tmp/prudent-deploy/sbin/halow-mesh-up.sh"
# Radio configs are optional at this stage (added in Phase 1/3/4).
for cfg in "$SCRIPT_DIR"/wireless/wpa_supplicant_s1g-mesh.conf "$SCRIPT_DIR"/wireless/hostapd-liahona.conf; do
    [[ -f "$cfg" ]] && "${SCP[@]}" "$cfg" "$TARGET:/tmp/prudent-deploy/etc/"
done
# Host networking layer (ADR-0077 Part B + M5 federation): the netmgr role
# state machine + the nftables ruleset + NAT64/DNS64 + Liahona DHCP + STA
# supplicant config. These pair with the systemd units pushed above.
"${SCP[@]}" "$SCRIPT_DIR/network/prudent-netmgr.sh"                   "$TARGET:/tmp/prudent-deploy/sbin/prudent-netmgr.sh"
"${SCP[@]}" "$SCRIPT_DIR/firewall/nftables.conf"                      "$TARGET:/tmp/prudent-deploy/etc/nftables.conf"
"${SCP[@]}" "$SCRIPT_DIR/nat64/nat64-up.sh"                           "$TARGET:/tmp/prudent-deploy/sbin/prudent-nat64-up.sh"
"${SCP[@]}" "$SCRIPT_DIR/nat64/nat64-down.sh"                         "$TARGET:/tmp/prudent-deploy/sbin/prudent-nat64-down.sh"
"${SCP[@]}" "$SCRIPT_DIR/nat64/tayga.conf"                            "$TARGET:/tmp/prudent-deploy/etc/tayga.conf"
"${SCP[@]}" "$SCRIPT_DIR/nat64/unbound-dns64.conf"                    "$TARGET:/tmp/prudent-deploy/etc/unbound-dns64.conf"
"${SCP[@]}" "$SCRIPT_DIR/wireless/dnsmasq-liahona.conf"               "$TARGET:/tmp/prudent-deploy/etc/dnsmasq-liahona.conf"
"${SCP[@]}" "$SCRIPT_DIR/wireless/wpa_supplicant-sta.conf"            "$TARGET:/tmp/prudent-deploy/etc/wpa_supplicant-sta.conf"
# ATAK cot-gateway (M2): the Python bridge + its env template.
"${SCP[@]}" "$SCRIPT_DIR/cot-gateway/cot_gateway.py"                  "$TARGET:/tmp/prudent-deploy/sbin/prudent-cot-gateway"
"${SCP[@]}" "$SCRIPT_DIR/cot-gateway/cot-gateway.env"                 "$TARGET:/tmp/prudent-deploy/etc/cot-gateway.env"

echo "==> installing on $TARGET"
"${SSH[@]}" "$SUDO sh -eu -c '
    install -m0755 /tmp/prudent-deploy/bin/prudent-meshd /usr/bin/prudent-meshd
    install -d -m0755 /etc/prudent-mesh
    install -m0644 /tmp/prudent-deploy/etc/config.toml          /etc/prudent-mesh/config.toml
    install -m0600 /tmp/prudent-deploy/etc/device.toml          /etc/prudent-mesh/device.toml
    install -m0755 /tmp/prudent-deploy/sbin/prudent-firstboot.sh /usr/local/sbin/prudent-firstboot.sh
    [ -f /tmp/prudent-deploy/sbin/halow-mesh-up.sh ] && install -m0755 /tmp/prudent-deploy/sbin/halow-mesh-up.sh /usr/local/sbin/halow-mesh-up.sh || true
    [ -f /tmp/prudent-deploy/etc/wpa_supplicant_s1g-mesh.conf ] && install -m0600 /tmp/prudent-deploy/etc/wpa_supplicant_s1g-mesh.conf /etc/prudent-mesh/ || true
    [ -f /tmp/prudent-deploy/etc/hostapd-liahona.conf ]        && install -m0600 /tmp/prudent-deploy/etc/hostapd-liahona.conf        /etc/prudent-mesh/ || true
    # Host networking layer (ADR-0077 Part B + M5 federation).
    install -m0755 /tmp/prudent-deploy/sbin/prudent-netmgr.sh     /usr/local/sbin/prudent-netmgr.sh
    install -m0755 /tmp/prudent-deploy/sbin/prudent-nat64-up.sh   /usr/local/sbin/prudent-nat64-up.sh
    install -m0755 /tmp/prudent-deploy/sbin/prudent-nat64-down.sh /usr/local/sbin/prudent-nat64-down.sh
    install -m0644 /tmp/prudent-deploy/etc/nftables.conf          /etc/prudent-mesh/nftables.conf
    install -m0644 /tmp/prudent-deploy/etc/tayga.conf             /etc/prudent-mesh/tayga.conf
    install -m0644 /tmp/prudent-deploy/etc/unbound-dns64.conf     /etc/prudent-mesh/unbound-dns64.conf
    install -m0644 /tmp/prudent-deploy/etc/dnsmasq-liahona.conf   /etc/prudent-mesh/dnsmasq-liahona.conf
    [ -f /etc/prudent-mesh/wpa_supplicant-sta.conf ] || install -m0600 /tmp/prudent-deploy/etc/wpa_supplicant-sta.conf /etc/prudent-mesh/wpa_supplicant-sta.conf
    # ATAK cot-gateway (M2). The env file is operator state (COT_PEERS is
    # written by pair-nodes.sh) — install only when absent.
    install -m0755 /tmp/prudent-deploy/sbin/prudent-cot-gateway   /usr/local/sbin/prudent-cot-gateway
    [ -f /etc/prudent-mesh/cot-gateway.env ] || install -m0644 /tmp/prudent-deploy/etc/cot-gateway.env /etc/prudent-mesh/cot-gateway.env
    install -m0644 /tmp/prudent-deploy/sysd/*.service /etc/systemd/system/
    systemctl daemon-reload
    # Boot-enabled: firstboot + daemon + the netmgr loop + per-node DNS64 +
    # the cot-gateway (idles until COT_PEERS is set). The AP/STA/NAT64 units
    # are netmgr-managed — no boot symlinks (see network/README.md).
    systemctl enable prudent-firstboot.service prudent-meshd.service prudent-netmgr.service prudent-dns64.service prudent-cot-gateway.service
    rm -rf /tmp/prudent-deploy
'"

echo "==> deployed to $SERIAL ($TARGET). Reboot (or: $SUDO systemctl start prudent-firstboot prudent-meshd)"
echo "    then verify: ${SSH[*]} 'prudent-meshd node-info --keys-dir /etc/prudent-mesh/keys --network-gid $NETWORK_GID'"
