#!/usr/bin/env bash
#
# Flash a Prudent Mesh bench image to a microSD (dev/Phase-0 path) or
# eMMC (rkdeveloptool). Adapted from glassfire/mesh/image/flash-device.sh.
#
# Generates the per-device manifest (device.toml), seeds it into a copy
# of the base image via a privileged-Docker loopback mount, then writes
# the seeded image to the target.
#
# Usage (microSD, the bench path):
#   ./flash-device.sh --media=microsd --device=/dev/diskN \
#       --serial=PM-HW-0001 --network-gid=cafebabe11 --mesh-psk-file=./mesh.psk
#
#   The SECOND node MUST use the SAME --network-gid:
#   ./flash-device.sh --media=microsd --device=/dev/diskN \
#       --serial=PM-HW-0002 --network-gid=cafebabe11 --mesh-psk-file=./mesh.psk
#
# Secret hygiene: prefer --mesh-psk-file / --liahona-psk-file (the PSK is
# read from a file and forwarded as a file path, never placed in argv where
# it leaks via `ps` / /proc/<pid>/cmdline / shell history). The --mesh-psk /
# --liahona-psk argv forms are kept for single-user lab hosts only.
#
# After both boot, pair them: ./pair-nodes.sh --gid cafebabe11 --iface eth0 \
#       --node root@<ip-1> --node root@<ip-2>

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"
# shellcheck source=/dev/null
source "$SCRIPT_DIR/pins.env"

MEDIA="microsd"; DEVICE=""; SERIAL=""; NETWORK_GID=""; MESH_PSK=""
MESH_PSK_FILE=""; LIAHONA_PSK=""; LIAHONA_PSK_FILE=""; MESH_ID=""; IMAGE=""; ASSUME_YES=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --media=*)            MEDIA="${1#*=}"; shift ;;
        --device=*)           DEVICE="${1#*=}"; shift ;;
        --serial=*)           SERIAL="${1#*=}"; shift ;;
        --network-gid=*)      NETWORK_GID="${1#*=}"; shift ;;
        --mesh-psk=*)         MESH_PSK="${1#*=}"; shift ;;
        --mesh-psk-file=*)    MESH_PSK_FILE="${1#*=}"; shift ;;
        --liahona-psk=*)      LIAHONA_PSK="${1#*=}"; shift ;;
        --liahona-psk-file=*) LIAHONA_PSK_FILE="${1#*=}"; shift ;;
        --mesh-id=*)          MESH_ID="${1#*=}"; shift ;;
        --image=*)            IMAGE="${1#*=}"; shift ;;
        --yes|-y)             ASSUME_YES=1; shift ;;
        *) echo "unknown arg: $1" >&2; exit 1 ;;
    esac
done

[[ -n "$SERIAL" && -n "$NETWORK_GID" && ( -n "$MESH_PSK" || -n "$MESH_PSK_FILE" ) ]] || {
    echo "required: --serial, --network-gid (10 hex), and --mesh-psk OR --mesh-psk-file" >&2; exit 1; }
[[ -n "$IMAGE" ]] || IMAGE="$SCRIPT_DIR/target/image-prudent-${IMAGE_REV}.img"
[[ -f "$IMAGE" ]] || { echo "image not found: $IMAGE (run build-image.sh)" >&2; exit 1; }

DEVICE_DIR="$SCRIPT_DIR/target/devices/$SERIAL"
mkdir -p "$DEVICE_DIR"

# 1) Per-device manifest. Forward the PSK *file path* (not its contents)
#    when given, so the secret never lands in this or the child's argv.
MESH_PSK_ARGS=()
if [[ -n "$MESH_PSK_FILE" ]]; then MESH_PSK_ARGS=(--mesh-psk-file "$MESH_PSK_FILE")
else MESH_PSK_ARGS=(--mesh-psk "$MESH_PSK"); fi
LIAHONA_PSK_ARGS=()
if [[ -n "$LIAHONA_PSK_FILE" ]]; then LIAHONA_PSK_ARGS=(--liahona-psk-file "$LIAHONA_PSK_FILE")
elif [[ -n "$LIAHONA_PSK" ]]; then LIAHONA_PSK_ARGS=(--liahona-psk "$LIAHONA_PSK"); fi

# `${arr[@]+"${arr[@]}"}` guards empty-array expansion under `set -u`
# (macOS ships bash 3.2, where a bare `"${arr[@]}"` on an empty array is an
# unbound-variable error).
"$SCRIPT_DIR/provisioning/gen-device-manifest.sh" \
    --serial "$SERIAL" --network-gid "$NETWORK_GID" \
    ${MESH_PSK_ARGS[@]+"${MESH_PSK_ARGS[@]}"} \
    ${MESH_ID:+--mesh-id "$MESH_ID"} \
    ${LIAHONA_PSK_ARGS[@]+"${LIAHONA_PSK_ARGS[@]}"} \
    --device-dir "$DEVICE_DIR"

# 2) Seed the manifest into a copy of the image.
SEEDED="$DEVICE_DIR/image-prudent-${IMAGE_REV}-seeded.img"
"$SCRIPT_DIR/provisioning/seed-firstboot.sh" \
    --base-image "$IMAGE" --device-dir "$DEVICE_DIR" --output "$SEEDED"

# 3) Flash.
OS_KIND="$(uname -s)"
case "$MEDIA" in
    microsd)
        [[ -n "$DEVICE" ]] || { echo "--device=/dev/diskN required for microsd" >&2; exit 1; }
        if [[ "$ASSUME_YES" -ne 1 ]]; then
            echo "!!! $DEVICE will be ERASED. Type 'yes' to continue:"
            read -r resp; [[ "$resp" == "yes" ]] || { echo "aborted"; exit 1; }
        fi
        WRITE_DEV="$DEVICE"
        if [[ "$OS_KIND" == "Darwin" ]]; then
            diskutil unmountDisk "$DEVICE" || true
            [[ "$DEVICE" =~ ^/dev/disk[0-9]+$ ]] && WRITE_DEV="${DEVICE/disk/rdisk}"
            dd if="$SEEDED" of="$WRITE_DEV" bs=4m
            diskutil eject "$DEVICE" || true
        else
            for p in "${DEVICE}"?*; do [[ -b "$p" ]] && umount "$p" 2>/dev/null || true; done
            dd if="$SEEDED" of="$WRITE_DEV" bs=4M conv=fsync status=progress
            sync
        fi
        echo "==> microSD ready. Insert into ROCK 2A ($SERIAL) and power on."
        ;;
    emmc)
        require_rk() { command -v rkdeveloptool >/dev/null || { echo "need rkdeveloptool" >&2; exit 1; }; }
        require_rk
        echo "==> device must be in MASKROM mode (hold MASKROM, plug USB-C)."
        [[ "$ASSUME_YES" -eq 1 ]] || { echo "Type 'yes':"; read -r r; [[ "$r" == yes ]] || exit 1; }
        rkdeveloptool db "$SCRIPT_DIR/openwrt/files/lib/firmware/rk3528_loader.bin"
        rkdeveloptool wl 0 "$SEEDED"
        rkdeveloptool rd
        ;;
    *) echo "invalid --media=$MEDIA (microsd|emmc)" >&2; exit 1 ;;
esac
echo "==> flashed $SERIAL (network_gid=$NETWORK_GID)."
