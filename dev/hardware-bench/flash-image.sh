#!/usr/bin/env bash
#
# flash-image.sh — write the Armbian mesh image to a microSD for the ROCK 2A
# bench. Unlike the OpenWrt flash-device.sh, this does NOT seed provisioning
# into the image: the Armbian nodes are provisioned over SSH after first boot
# (debian/deploy.sh + prudent-firstboot.service), so flashing is a plain,
# verified `dd` of the same base image to each card. Per-node identity
# (serial, network_gid, PSKs) is applied post-boot.
#
# Usage:
#   ./flash-image.sh --device /dev/diskN                 # newest built image
#   ./flash-image.sh --device /dev/diskN --image path.img
#   ./flash-image.sh --device /dev/diskN --verify        # read-back SHA check
#   ./flash-image.sh --device /dev/diskN --yes           # skip the prompt
#
# Flash one card per node (same image). After boot, give each node its identity:
#   debian/deploy.sh --target root@<ip> --serial PM-HW-0001 \
#       --network-gid <gid> --mesh-psk-file ./mesh.psk
#
# SAFETY: refuses to write to an internal/system disk. `dd` to the wrong device
# destroys data — the target must be an external, ejectable whole disk, and the
# script prints what it is and waits for an explicit "yes" (unless --yes).

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

DEVICE=""; IMAGE=""; ASSUME_YES=0; VERIFY=0
while [[ $# -gt 0 ]]; do
	case "$1" in
		--device) DEVICE="$2"; shift 2 ;;
		--device=*) DEVICE="${1#*=}"; shift ;;
		--image) IMAGE="$2"; shift 2 ;;
		--image=*) IMAGE="${1#*=}"; shift ;;
		--verify) VERIFY=1; shift ;;
		--yes | -y) ASSUME_YES=1; shift ;;
		*) echo "flash-image.sh: unknown arg $1" >&2; exit 1 ;;
	esac
done

# Default to the newest built Armbian image.
if [[ -z "$IMAGE" ]]; then
	IMAGE="$(ls -t "$SCRIPT_DIR"/armbian/output/images/*.img 2>/dev/null | head -1 || true)"
fi
[[ -n "$IMAGE" && -f "$IMAGE" ]] || {
	echo "flash-image.sh: image not found (run ./armbian-build.sh first, or pass --image)" >&2; exit 1; }
[[ -n "$DEVICE" ]] || { echo "flash-image.sh: --device /dev/diskN required" >&2; exit 1; }

IMG_BYTES=$(wc -c < "$IMAGE" | tr -d ' ')
OS_KIND="$(uname -s)"
echo "==> image:  $IMAGE  ($(( IMG_BYTES / 1024 / 1024 )) MB)"

# Staleness guard (July-2 bench post-mortem: a 2-day-old main-checkout copy of
# a paired image was flashed instead of the freshly-seeded worktree one — old
# SSH key, pre-M5 netmgr, an hour of misdiagnosis). Print the image's mtime and
# warn loudly when it is old; the operator confirms below either way.
if [[ "$OS_KIND" == "Darwin" ]]; then
	img_mtime_epoch=$(stat -f %m "$IMAGE"); img_mtime_str=$(stat -f "%Sm" "$IMAGE")
else
	img_mtime_epoch=$(stat -c %Y "$IMAGE"); img_mtime_str=$(stat -c %y "$IMAGE")
fi
img_age_h=$(( ($(date +%s) - img_mtime_epoch) / 3600 ))
echo "    seeded/built: $img_mtime_str  (${img_age_h}h ago)"
if [[ "$img_age_h" -ge 24 ]]; then
	echo "    !!! WARNING: this image is ${img_age_h}h old. If you just reseeded, you are" >&2
	echo "    !!! probably flashing a STALE copy (check worktree vs main-checkout paths)." >&2
fi

# --- Resolve + safety-check the target device -------------------------------
WRITE_DEV="$DEVICE"
if [[ "$OS_KIND" == "Darwin" ]]; then
	[[ "$DEVICE" =~ ^/dev/r?disk[0-9]+$ ]] || {
		echo "flash-image.sh: expected a whole disk like /dev/disk4 (see: diskutil list)" >&2; exit 1; }
	info="$(diskutil info "$DEVICE" 2>/dev/null || true)"
	[[ -n "$info" ]] || { echo "flash-image.sh: diskutil cannot see $DEVICE" >&2; exit 1; }
	# `|` delimiter so the "Device / Media Name" key's slash is literal.
	field() { sed -n "s|^[[:space:]]*$1:[[:space:]]*||p" <<< "$info" | head -1; }
	removable="$(field 'Removable Media')"   # SD reader = "Removable"; internal SSD = "Fixed"
	whole="$(field 'Whole')"
	virtual="$(field 'Virtual')"
	location="$(field 'Device Location')"    # built-in SD readers report "Internal" — not a danger signal by itself
	dname="$(field 'Device / Media Name')"
	dsize="$(field 'Disk Size')"
	# The load-bearing guard: only removable media. The internal system SSD is
	# "Fixed", so this refuses it even though it's also "Internal" location.
	if [[ "$removable" != "Removable" ]]; then
		echo "REFUSING: $DEVICE 'Removable Media'='${removable:-?}' (not Removable) — looks like a fixed/system disk." >&2; exit 1
	fi
	[[ "$whole" == "Yes" ]]  || { echo "REFUSING: $DEVICE is not a whole disk (looks like a partition)." >&2; exit 1; }
	[[ "$virtual" == "No" ]] || { echo "REFUSING: $DEVICE is virtual/synthesized." >&2; exit 1; }
	echo "==> target: $DEVICE  [$dname]"
	echo "    Removable=$removable  Location=$location  Whole=$whole  Size: $dsize"
	# Raw device (rdiskN) is markedly faster for a full-disk dd on macOS.
	[[ "$DEVICE" =~ ^/dev/disk[0-9]+$ ]] && WRITE_DEV="${DEVICE/disk/rdisk}"
else
	[[ -b "$DEVICE" ]] || { echo "flash-image.sh: $DEVICE is not a block device" >&2; exit 1; }
	# Refuse a device that hosts a mounted root/boot filesystem.
	base="$(basename "$DEVICE")"
	if lsblk -nro NAME,MOUNTPOINT "/dev/$base" 2>/dev/null | awk '$2=="/"||$2=="/boot"{found=1} END{exit !found}'; then
		echo "REFUSING: $DEVICE carries a mounted / or /boot — that's the system disk." >&2; exit 1
	fi
	rm="$(lsblk -dnro RM "$DEVICE" 2>/dev/null || echo '?')"
	size="$(lsblk -dnro SIZE "$DEVICE" 2>/dev/null || echo '?')"
	model="$(lsblk -dnro MODEL "$DEVICE" 2>/dev/null || echo '?')"
	[[ "$rm" == "1" ]] || echo "    WARN: $DEVICE is not flagged removable (RM=$rm) — double-check it's the SD." >&2
	echo "==> target: $DEVICE  [removable=$rm]  $size  $model"
fi

# --- Confirm ----------------------------------------------------------------
if [[ "$ASSUME_YES" -ne 1 ]]; then
	echo "!!! ALL DATA on $DEVICE will be ERASED. Type 'yes' to continue:"
	read -r resp; [[ "$resp" == "yes" ]] || { echo "aborted"; exit 1; }
fi

# --- Write ------------------------------------------------------------------
if [[ "$OS_KIND" == "Darwin" ]]; then
	diskutil unmountDisk "$DEVICE" || true
	echo "==> writing (bs=4m)…"
	sudo dd if="$IMAGE" of="$WRITE_DEV" bs=4m
	sync
else
	for p in "${DEVICE}"?*; do [[ -b "$p" ]] && sudo umount "$p" 2>/dev/null || true; done
	echo "==> writing (bs=4M)…"
	sudo dd if="$IMAGE" of="$WRITE_DEV" bs=4M conv=fsync status=progress
	sync
fi

# --- Verify (optional): SHA of the first IMG_BYTES read back ----------------
if [[ "$VERIFY" -eq 1 ]]; then
	echo "==> verifying read-back SHA over $(( IMG_BYTES / 1024 / 1024 )) MB…"
	want="$(shasum -a 256 "$IMAGE" | awk '{print $1}')"
	if [[ "$OS_KIND" == "Darwin" ]]; then
		got="$(sudo dd if="$WRITE_DEV" bs=4m count=$(( (IMG_BYTES + 4194303) / 4194304 )) 2>/dev/null \
			| head -c "$IMG_BYTES" | shasum -a 256 | awk '{print $1}')"
	else
		got="$(sudo head -c "$IMG_BYTES" "$DEVICE" | sha256sum | awk '{print $1}')"
	fi
	if [[ "$want" == "$got" ]]; then echo "    OK — read-back matches ($want)"
	else echo "    MISMATCH! want=$want got=$got — reflash." >&2; exit 1; fi
fi

if [[ "$OS_KIND" == "Darwin" ]]; then diskutil eject "$DEVICE" || true; fi
echo "==> done. Insert the card into a ROCK 2A, power on, then provision over SSH:"
echo "    debian/deploy.sh --target root@<ip> --serial PM-HW-000N --network-gid <gid> --mesh-psk-file ./mesh.psk --no-sudo"
