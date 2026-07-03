#!/usr/bin/env bash
# seed-pair.sh — produce TWO pre-paired, ready-to-flash ROCK 2A images so the
# bench boots straight into a working mesh with ZERO post-boot steps.
#
# What "pre-paired" means: each node's hybrid keyset is generated here (on the
# build host, in a native arm64 container running the aarch64 daemon), and each
# image is baked with its own keys PLUS a bootstrap.cbor that already points at
# the OTHER node's thumbprint @ its static HaLow ULA. Two flashed cards come up,
# bring up the HaLow mesh + clock sync themselves, and prudent-meshd peers with
# no pair-nodes.sh run. (Subject to the antenna — see HALOW-MESH-HANDOFF.md.)
#
# Identity is baked per-image, so each output is node-specific (that's the point).
#
# Usage:
#   ./seed-pair.sh --network-gid 9c509b4592 \
#       --wifi-ssid BrownMobile --wifi-psk-file ./wifi.psk \
#       [--serial-a PM-HW-0001] [--serial-b PM-HW-0002] \
#       [--mesh-id prudent-halow] [--out-dir ./target/paired]
#
# Then flash:
#   ./flash-image.sh --device /dev/diskN --image <out-dir>/PM-HW-0001.img --verify
#   ./flash-image.sh --device /dev/diskN --image <out-dir>/PM-HW-0002.img --verify
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

NETWORK_GID=""; SERIAL_A="PM-HW-0001"; SERIAL_B="PM-HW-0002"; MESH_ID="prudent-halow"
WIFI_SSID=""; WIFI_PSK_FILE=""; SSH_PUBKEY=""; MESH_PSK_FILE=""; LIAHONA_PSK_FILE=""
IMAGE=""
OUT_DIR="$SCRIPT_DIR/target/paired"
BIN="$REPO_ROOT/target/aarch64-unknown-linux-musl/release/prudent-meshd"
PORT=16384
ULA_PREFIX="fdab:cdef:1234:ffff"

while [[ $# -gt 0 ]]; do
	case "$1" in
		--network-gid) NETWORK_GID="$2"; shift 2 ;;
		--serial-a) SERIAL_A="$2"; shift 2 ;;
		--serial-b) SERIAL_B="$2"; shift 2 ;;
		--mesh-id) MESH_ID="$2"; shift 2 ;;
		--wifi-ssid) WIFI_SSID="$2"; shift 2 ;;
		--wifi-psk-file) WIFI_PSK_FILE="$2"; shift 2 ;;
		--ssh-pubkey) SSH_PUBKEY="$2"; shift 2 ;;
		--mesh-psk-file) MESH_PSK_FILE="$2"; shift 2 ;;
		--liahona-psk-file) LIAHONA_PSK_FILE="$2"; shift 2 ;;
		--out-dir) OUT_DIR="$2"; shift 2 ;;
		--image) IMAGE="$2"; shift 2 ;;
		--binary) BIN="$2"; shift 2 ;;
		*) echo "seed-pair.sh: unknown arg $1" >&2; exit 1 ;;
	esac
done
[[ -n "$NETWORK_GID" ]] || { echo "seed-pair.sh: --network-gid required" >&2; exit 1; }
[[ -f "$BIN" ]] || { echo "seed-pair.sh: daemon binary not found: $BIN" >&2
	echo "  cargo zigbuild -p prudent-mesh --features daemon --bin prudent-meshd --release --target aarch64-unknown-linux-musl" >&2; exit 1; }
command -v docker >/dev/null 2>&1 || { echo "seed-pair.sh: docker (OrbStack) required" >&2; exit 1; }

# host id from the serial's trailing digits (matches prudent-firstboot.sh).
hostid() { local h; h="$(printf '%s' "$1" | tr -cd '0-9' | sed 's/^0*//')"; echo "${h:-1}"; }
HA="$(hostid "$SERIAL_A")"; HB="$(hostid "$SERIAL_B")"
ULA_A="${ULA_PREFIX}::${HA}"; ULA_B="${ULA_PREFIX}::${HB}"
echo "==> $SERIAL_A -> $ULA_A    $SERIAL_B -> $ULA_B    (gid $NETWORK_GID)"

WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/keys-a" "$WORK/keys-b" "$OUT_DIR"

# Run the aarch64 daemon in a native arm64 container (OrbStack runs arm64 Linux
# natively, so the static aarch64-musl binary executes directly).
daemon() {
	docker run --rm --platform linux/arm64 \
		-v "$BIN":/usr/bin/prudent-meshd:ro \
		-v "$WORK":/work \
		ubuntu:24.04 /usr/bin/prudent-meshd "$@"
}

echo "==> generating both keysets (native arm64 container)"
daemon genkey --out-dir /work/keys-a >/dev/null
daemon genkey --out-dir /work/keys-b >/dev/null

THUMB_A="$(daemon node-info --keys-dir /work/keys-a --network-gid "$NETWORK_GID" | sed -n 's/^thumbprint=//p')"
THUMB_B="$(daemon node-info --keys-dir /work/keys-b --network-gid "$NETWORK_GID" | sed -n 's/^thumbprint=//p')"
[[ -n "$THUMB_A" && -n "$THUMB_B" ]] || { echo "seed-pair.sh: failed to read thumbprints" >&2; exit 1; }
echo "    A thumb=${THUMB_A:0:16}…   B thumb=${THUMB_B:0:16}…"

echo "==> cross-building bootstraps (each points at the OTHER node)"
daemon gen-bootstrap --out /work/bootstrap-a.cbor --network-gid "$NETWORK_GID" \
	--peer "${THUMB_B}@[${ULA_B}]:${PORT}" >/dev/null
daemon gen-bootstrap --out /work/bootstrap-b.cbor --network-gid "$NETWORK_GID" \
	--peer "${THUMB_A}@[${ULA_A}]:${PORT}" >/dev/null

# Shared seed args (WiFi substrate + SSH carry through to both images).
# --image passthrough: needed when running from a git worktree whose armbian
# submodule is uninitialized (the base image lives in the main checkout).
common=(--network-gid "$NETWORK_GID" --mesh-id "$MESH_ID")
[[ -n "$IMAGE" ]]         && common+=(--image "$IMAGE")
[[ -n "$WIFI_SSID" ]]     && common+=(--wifi-ssid "$WIFI_SSID")
[[ -n "$WIFI_PSK_FILE" ]] && common+=(--wifi-psk-file "$WIFI_PSK_FILE")
[[ -n "$SSH_PUBKEY" ]]    && common+=(--ssh-pubkey "$SSH_PUBKEY")
[[ -n "$MESH_PSK_FILE" ]] && common+=(--mesh-psk-file "$MESH_PSK_FILE")
[[ -n "$LIAHONA_PSK_FILE" ]] && common+=(--liahona-psk-file "$LIAHONA_PSK_FILE")

echo "==> seeding $SERIAL_A"
"$SCRIPT_DIR/seed-armbian-image.sh" --serial "$SERIAL_A" \
	--keys-dir "$WORK/keys-a" --bootstrap "$WORK/bootstrap-a.cbor" \
	--output "$OUT_DIR/${SERIAL_A}.img" "${common[@]}"
echo "==> seeding $SERIAL_B"
"$SCRIPT_DIR/seed-armbian-image.sh" --serial "$SERIAL_B" \
	--keys-dir "$WORK/keys-b" --bootstrap "$WORK/bootstrap-b.cbor" \
	--output "$OUT_DIR/${SERIAL_B}.img" "${common[@]}"

echo "==> done. Pre-paired images:"
echo "    $OUT_DIR/${SERIAL_A}.img   (peer = ${THUMB_B:0:12}… @ ${ULA_B})"
echo "    $OUT_DIR/${SERIAL_B}.img   (peer = ${THUMB_A:0:12}… @ ${ULA_A})"
echo "    flash both, power on, and the mesh peers with no post-boot steps."
