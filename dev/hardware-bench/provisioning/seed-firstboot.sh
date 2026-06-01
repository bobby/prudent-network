#!/usr/bin/env bash
#
# Seed a base image with a per-device manifest: copy the base image to
# --output, loopback-mount its rootfs inside a privileged Docker
# container (uniform on macOS + Linux), drop /etc/prudent-mesh/device.toml
# from --device-dir, unmount. The on-device 99-prudent-firstboot picks
# it up at first boot.
#
# Adapted from glassfire/mesh/image/provisioning/seed-firstboot.sh
# (device dir → /etc/prudent-mesh/ instead of /etc/glassfire/).

set -euo pipefail

# Pin the seeding container by multi-arch index digest (not a floating
# `alpine:3.19` tag) so the one container that actually runs in this
# pipeline is reproducible. Override via $SEED_ALPINE_IMAGE if needed.
# Refresh with:
#   docker buildx imagetools inspect alpine:3.19 --format '{{.Manifest.Digest}}'
SEED_ALPINE_IMAGE="${SEED_ALPINE_IMAGE:-alpine:3.19@sha256:6baf43584bcb78f2e5847d1de515f23499913ac9f12bdf834811a3145eb11ca1}"

BASE_IMAGE=""; DEVICE_DIR=""; OUTPUT=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --base-image) BASE_IMAGE="$2"; shift 2 ;;
        --device-dir) DEVICE_DIR="$2"; shift 2 ;;
        --output)     OUTPUT="$2";     shift 2 ;;
        *) echo "unknown arg $1" >&2; exit 1 ;;
    esac
done
[[ -n "$BASE_IMAGE" && -n "$DEVICE_DIR" && -n "$OUTPUT" ]] || {
    echo "--base-image, --device-dir, --output all required" >&2; exit 1; }
[[ -f "$DEVICE_DIR/device.toml" ]] || {
    echo "missing $DEVICE_DIR/device.toml (run gen-device-manifest.sh)" >&2; exit 1; }
command -v docker >/dev/null || { echo "docker required (loopback mount in a Linux container)" >&2; exit 1; }

cp "$BASE_IMAGE" "$OUTPUT"
OUT_ABS="$(cd "$(dirname "$OUTPUT")" && pwd)/$(basename "$OUTPUT")"
DEV_ABS="$(cd "$DEVICE_DIR" && pwd)"

echo "==> seeding $(basename "$OUTPUT") via privileged Docker loopback mount"
docker run --rm --privileged \
    -v "$(dirname "$OUT_ABS"):/work:rw" \
    -v "$DEV_ABS:/manifest:ro" \
    "$SEED_ALPINE_IMAGE" sh -eu -c "
        apk add --no-cache util-linux e2fsprogs parted squashfs-tools >/dev/null 2>&1
        IMG=/work/$(basename "$OUT_ABS")
        TABLE=\$(parted -m -s \"\$IMG\" unit B print 2>/dev/null)
        ROOT=\$(echo \"\$TABLE\" | awk -F: '/:ext4:/ {gsub(\"B\",\"\",\$4); print \$4, \$2, \$3}' | sort -rn | head -n1)
        if [ -n \"\$ROOT\" ]; then
            OFF=\$(echo \"\$ROOT\" | awk '{gsub(\"B\",\"\",\$2); print \$2}')
            SZ=\$( echo \"\$ROOT\" | awk '{print \$1}')
            mkdir -p /mnt/r
            mount -t ext4 -o loop,offset=\"\$OFF\",sizelimit=\"\$SZ\" \"\$IMG\" /mnt/r
            mkdir -p /mnt/r/etc/prudent-mesh
            cp /manifest/device.toml /mnt/r/etc/prudent-mesh/device.toml
            chmod 0600 /mnt/r/etc/prudent-mesh/device.toml
            chown -R 0:0 /mnt/r/etc/prudent-mesh
            sync; umount /mnt/r
        else
            echo 'no ext4 rootfs slice found; squashfs images need the unsquash path (see glassfire seed-firstboot.sh)' >&2
            exit 1
        fi
    "
echo "==> seeded $OUTPUT (/etc/prudent-mesh/device.toml injected)"
