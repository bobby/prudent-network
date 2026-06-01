#!/usr/bin/env bash
#
# Generate a per-device manifest (device.toml) for one Prudent Mesh
# bench node. Consumed on-device at first boot by
# /etc/uci-defaults/99-prudent-firstboot. Pure: side effects in
# --device-dir only; idempotent (re-running with the same --serial
# overwrites).
#
# Usage:
#   gen-device-manifest.sh --serial PM-HW-0001 --network-gid cafebabe11 \
#       --mesh-psk-file ./mesh.psk --device-dir target/devices/PM-HW-0001
#
# Secret hygiene: prefer `--mesh-psk-file` / `--liahona-psk-file` (the PSK
# is read from a file, never placed in argv where it leaks via `ps` /
# /proc/<pid>/cmdline and shell history). The `--mesh-psk` / `--liahona-psk`
# argv forms are kept for convenience on single-user lab hosts only.
#
# network_gid MUST be the same 10-hex-char value on every node of the
# same mesh — it is the L15 IPv6-derivation salt and the QUIC peering
# network identifier (MESH_ROUTING §5.2). Both nodes share it.

set -euo pipefail

SERIAL=""
NETWORK_GID=""
MESH_ID=""
MESH_PSK=""
LIAHONA_PSK=""
DEVICE_DIR=""

# Read a secret from a file (whole file, trailing newline stripped). Used
# by the *-psk-file flags so the secret never enters argv.
read_secret_file() {
    [[ -f "$1" ]] || { echo "gen-device-manifest.sh: psk file not found: $1" >&2; exit 1; }
    # Strip a single trailing newline; preserve everything else verbatim.
    printf '%s' "$(cat "$1")"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --serial)           SERIAL="$2"; shift 2 ;;
        --network-gid)      NETWORK_GID="$2"; shift 2 ;;
        --mesh-id)          MESH_ID="$2"; shift 2 ;;
        --mesh-psk)         MESH_PSK="$2"; shift 2 ;;
        --mesh-psk-file)    MESH_PSK="$(read_secret_file "$2")"; shift 2 ;;
        --liahona-psk)      LIAHONA_PSK="$2"; shift 2 ;;
        --liahona-psk-file) LIAHONA_PSK="$(read_secret_file "$2")"; shift 2 ;;
        --device-dir)       DEVICE_DIR="$2"; shift 2 ;;
        *) echo "gen-device-manifest.sh: unknown arg $1" >&2; exit 1 ;;
    esac
done

if [[ -z "$SERIAL" || -z "$NETWORK_GID" || -z "$DEVICE_DIR" ]]; then
    echo "gen-device-manifest.sh: --serial, --network-gid, --device-dir all required" >&2
    exit 1
fi
if [[ ! "$NETWORK_GID" =~ ^[0-9a-fA-F]{10}$ ]]; then
    echo "gen-device-manifest.sh: --network-gid must be exactly 10 hex chars (5 bytes), got '$NETWORK_GID'" >&2
    exit 1
fi

# mesh_id defaults to a network-scoped namespace.
[[ -n "$MESH_ID" ]] || MESH_ID="prudent-bench-${NETWORK_GID}"
# Liahona AP PSK defaults to the mesh PSK so operators manage one secret.
[[ -n "$LIAHONA_PSK" ]] || LIAHONA_PSK="$MESH_PSK"

mkdir -p "$DEVICE_DIR"
DEVICE_TOML="$DEVICE_DIR/device.toml"
cat > "$DEVICE_TOML" <<EOF
# Per-device manifest, written by gen-device-manifest.sh.
# Read at first boot by /etc/uci-defaults/99-prudent-firstboot.
serial = "$SERIAL"
network_gid = "$NETWORK_GID"
mesh_id = "$MESH_ID"
mesh_psk = "$MESH_PSK"
liahona_psk = "$LIAHONA_PSK"
EOF
chmod 0600 "$DEVICE_TOML"

echo "==> generated manifest for $SERIAL (network_gid=$NETWORK_GID) in $DEVICE_DIR"
