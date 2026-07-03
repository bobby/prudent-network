#!/usr/bin/env bash
#
# seed-armbian-image.sh — bake prudent-meshd provisioning into a per-node copy
# of the Armbian mesh image, so a ROCK 2A boots FULLY PROVISIONED with no
# network and no SSH. Use this when the boards can't reach Ethernet yet and you
# only have the serial/debug-probe console (which is too slow for the binary).
#
# What it bakes into the rootfs (loop-mounted in a privileged Linux container,
# since macOS can't mount ext4):
#   /usr/bin/prudent-meshd                         (the aarch64 daemon)
#   /etc/prudent-mesh/config.toml                  (daemon config)
#   /etc/prudent-mesh/device.toml                  (per-node identity, if --serial)
#   /usr/local/sbin/{prudent-firstboot,halow-mesh-up}.sh
#   /etc/prudent-mesh/{wpa_supplicant_s1g-mesh,hostapd-liahona}.conf  (if present)
#   /etc/systemd/system/{prudent-firstboot,prudent-meshd}.service  (+ enabled)
# and makes the image boot headless: removes Armbian's first-login wizard trigger
# and sets a known root password for serial login.
#
# On first boot prudent-firstboot.service generates keys/site-root/bootstrap and
# prudent-meshd.service starts on prdt0 — all offline. Verify over the probe;
# pair the two nodes later once they share a link (Ethernet or HaLow).
#
# Usage (per node — same network-gid for both, distinct serials):
#   ./seed-armbian-image.sh --serial PM-HW-0001 --network-gid 9c509b4592 \
#       --mesh-psk-file ./mesh.psk --output /tmp/PM-HW-0001.img
#   ./seed-armbian-image.sh --serial PM-HW-0002 --network-gid 9c509b4592 \
#       --mesh-psk-file ./mesh.psk --output /tmp/PM-HW-0002.img
# Then flash each:  ./flash-image.sh --device /dev/diskN --image /tmp/PM-HW-000X.img --verify
#
# Secret hygiene: pass PSKs by file (--mesh-psk-file) so they never hit argv.

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

IMAGE=""; OUTPUT=""; SERIAL=""; NETWORK_GID=""
MESH_PSK_FILE=""; LIAHONA_PSK_FILE=""; MESH_ID=""
BIN="$REPO_ROOT/target/aarch64-unknown-linux-musl/release/prudent-meshd"
ROOT_PW="rock2a"   # lab-only serial-login password (isolated bench; see README)
WIFI_SSID=""; WIFI_PSK_FILE=""; SSH_PUBKEY=""; PASSWORD_ONLY=0
# Optional pre-pairing: bake a pre-generated keyset + a bootstrap.cbor that
# already points at the peer, so two flashed cards boot ALREADY paired (no
# post-boot pair-nodes.sh). Driven by seed-pair.sh. firstboot is idempotent, so
# it keeps these instead of generating its own.
KEYS_DIR=""; BOOTSTRAP=""

while [[ $# -gt 0 ]]; do
	case "$1" in
		--image) IMAGE="$2"; shift 2 ;;
		--output) OUTPUT="$2"; shift 2 ;;
		--serial) SERIAL="$2"; shift 2 ;;
		--network-gid) NETWORK_GID="$2"; shift 2 ;;
		--mesh-psk-file) MESH_PSK_FILE="$2"; shift 2 ;;
		--liahona-psk-file) LIAHONA_PSK_FILE="$2"; shift 2 ;;
		--mesh-id) MESH_ID="$2"; shift 2 ;;
		--binary) BIN="$2"; shift 2 ;;
		--root-pw) ROOT_PW="$2"; shift 2 ;;
		--keys-dir) KEYS_DIR="$2"; shift 2 ;;
		--bootstrap) BOOTSTRAP="$2"; shift 2 ;;
		# WiFi substrate: auto-join a hotspot on the AIC8800 (wlan0) for cable-free
		# SSH access + board internet. The prudent-meshd peering test still runs over
		# HaLow (mesh0), brought up separately; wlan0 is just the management link.
		--wifi-ssid) WIFI_SSID="$2"; shift 2 ;;
		--wifi-psk-file) WIFI_PSK_FILE="$2"; shift 2 ;;
		--ssh-pubkey) SSH_PUBKEY="$2"; shift 2 ;;
		# Explicit opt-out for serial-console-only workflows: seed with NO
		# authorized_keys and rely on root/$ROOT_PW over serial. Without this
		# flag, a missing SSH pubkey is a HARD ERROR (the July-2 bench lost a
		# session to a silently-wrong key; silent password fallback is a trap).
		--password-only) PASSWORD_ONLY=1; shift ;;
		*) echo "seed-armbian-image.sh: unknown arg $1" >&2; exit 1 ;;
	esac
done

# Default to the newest built Armbian image.
[[ -n "$IMAGE" ]] || IMAGE="$(ls -t "$SCRIPT_DIR"/armbian/output/images/*.img 2>/dev/null | head -1 || true)"
[[ -n "$IMAGE" && -f "$IMAGE" ]] || { echo "seed: image not found (build it or pass --image)" >&2; exit 1; }
[[ -f "$BIN" ]] || { echo "seed: daemon binary not found: $BIN" >&2
	echo "  cargo zigbuild -p prudent-mesh --features daemon --bin prudent-meshd --release --target aarch64-unknown-linux-musl" >&2; exit 1; }
command -v docker > /dev/null 2>&1 || { echo "seed: docker (OrbStack) required for the ext4 loop-mount" >&2; exit 1; }
[[ -n "$OUTPUT" ]] || OUTPUT="$SCRIPT_DIR/target/seeded/${SERIAL:-node}.img"

# --- Stage the files to bake (host side) ------------------------------------
STAGE="$(mktemp -d)"; trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/wireless" "$STAGE/systemd" "$STAGE/sbin"
cp "$BIN"                                              "$STAGE/prudent-meshd"
cp "$SCRIPT_DIR/openwrt/files/etc/prudent-mesh/config.toml" "$STAGE/config.toml"
cp "$SCRIPT_DIR/debian/prudent-firstboot.sh"          "$STAGE/prudent-firstboot.sh"
cp "$SCRIPT_DIR/debian/wireless/halow-mesh-up.sh"     "$STAGE/halow-mesh-up.sh"
cp "$SCRIPT_DIR"/debian/systemd/*.service             "$STAGE/systemd/"
compgen -G "$SCRIPT_DIR/debian/systemd/*.timer" >/dev/null && cp "$SCRIPT_DIR"/debian/systemd/*.timer "$STAGE/systemd/"
# prudent-meshd ordering drop-in (After=prudent-timesync, etc.)
if compgen -G "$SCRIPT_DIR/debian/systemd/prudent-meshd.service.d/*.conf" >/dev/null; then
	mkdir -p "$STAGE/systemd/prudent-meshd.service.d"
	cp "$SCRIPT_DIR"/debian/systemd/prudent-meshd.service.d/*.conf "$STAGE/systemd/prudent-meshd.service.d/"
fi
# Radio + NAT64 configs → /etc/prudent-mesh (installed from $STAGE/wireless).
for c in "$SCRIPT_DIR"/debian/wireless/wpa_supplicant_s1g-mesh.conf \
	"$SCRIPT_DIR"/debian/wireless/hostapd-liahona.conf \
	"$SCRIPT_DIR"/debian/wireless/dnsmasq-liahona.conf \
	"$SCRIPT_DIR"/debian/wireless/wpa_supplicant-sta.conf \
	"$SCRIPT_DIR"/debian/firewall/nftables.conf \
	"$SCRIPT_DIR"/debian/nat64/tayga.conf \
	"$SCRIPT_DIR"/debian/nat64/unbound-dns64.conf; do
	[[ -f "$c" ]] && cp "$c" "$STAGE/wireless/"
done
# ADR-0077 Part B host-network scripts → /usr/local/sbin.
for s in "$SCRIPT_DIR"/debian/network/prudent-netmgr.sh \
	"$SCRIPT_DIR"/debian/nat64/nat64-up.sh \
	"$SCRIPT_DIR"/debian/nat64/nat64-down.sh; do
	[[ -f "$s" ]] && cp "$s" "$STAGE/sbin/"
done
# ATAK CoT gateway (hardware/DESIGN.md M2) → /usr/local/sbin + /etc/prudent-mesh.
[[ -f "$SCRIPT_DIR/debian/cot-gateway/cot_gateway.py" ]]  && cp "$SCRIPT_DIR/debian/cot-gateway/cot_gateway.py"  "$STAGE/sbin/cot_gateway.py"
[[ -f "$SCRIPT_DIR/debian/cot-gateway/cot-gateway.env" ]] && cp "$SCRIPT_DIR/debian/cot-gateway/cot-gateway.env" "$STAGE/wireless/cot-gateway.env"

# Pre-pairing: stage the keyset + the cross-peer bootstrap if given.
if [[ -n "$KEYS_DIR" ]]; then
	[[ -f "$KEYS_DIR/ed25519.pem" ]] || { echo "seed: --keys-dir has no ed25519.pem: $KEYS_DIR" >&2; exit 1; }
	mkdir -p "$STAGE/keys"; cp "$KEYS_DIR"/*.pem "$STAGE/keys/"
fi
if [[ -n "$BOOTSTRAP" ]]; then
	[[ -f "$BOOTSTRAP" ]] || { echo "seed: --bootstrap file not found: $BOOTSTRAP" >&2; exit 1; }
	cp "$BOOTSTRAP" "$STAGE/bootstrap.cbor"
fi

# Optional WiFi-substrate layer (--wifi-ssid): join a hotspot on wlan0 (AIC8800)
# for cable-free SSH + board internet. A self-contained oneshot service drives
# it (modprobe → wait wlan0 → wpa_supplicant → dhcpcd), independent of Armbian's
# networkd config. The prudent-meshd test still peers over HaLow (mesh0).
if [[ -n "$WIFI_SSID" ]]; then
	[[ -n "$WIFI_PSK_FILE" && -f "$WIFI_PSK_FILE" ]] || { echo "seed: --wifi-ssid requires --wifi-psk-file" >&2; exit 1; }
	WIFI_PSK="$(cat "$WIFI_PSK_FILE")"
	mkdir -p "$STAGE/wifi"
	# Plaintext PSK in a root-only file (lab hotspot). wpa_supplicant accepts a
	# quoted ASCII passphrase.
	cat > "$STAGE/wifi/wpa_supplicant-wlan0.conf" << EOF
ctrl_interface=/run/wpa_supplicant
update_config=1
country=US
network={
    ssid="${WIFI_SSID}"
    psk="${WIFI_PSK}"
    key_mgmt=WPA-PSK
    scan_ssid=1
}
EOF
	printf 'aic8800_fdrv_usb\n' > "$STAGE/wifi/aic8800.conf"
	cat > "$STAGE/wifi/prudent-wifi.service" << 'EOF'
[Unit]
Description=Prudent bench WiFi substrate (AIC8800 wlan0 -> management hotspot)
Documentation=https://prudent.rs
After=systemd-modules-load.service network-pre.target
Wants=network.target
Before=prudent-meshd.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre=-/usr/sbin/modprobe aic8800_fdrv_usb
ExecStartPre=/bin/sh -c 'for i in $(seq 1 30); do /usr/sbin/ip link show wlan0 >/dev/null 2>&1 && exit 0; sleep 1; done; echo "wlan0 never appeared (AIC8800 not up)" >&2; exit 1'
ExecStart=/usr/sbin/wpa_supplicant -B -i wlan0 -c /etc/wpa_supplicant/wpa_supplicant-wlan0.conf
ExecStartPost=/usr/sbin/dhcpcd -b wlan0
[Install]
WantedBy=multi-user.target
EOF
fi

# SSH access — ALWAYS staged (decoupled from --wifi-ssid). Reaching a board over
# SSH (e.g. over the Liahona AP, or a hotspot) needs the key + sshd policy
# regardless of whether the management-WiFi substrate is configured. (H1 bench:
# without --wifi-ssid the boards had NO authorized_keys and we had to fall back
# to password auth over serial.) Prefer the Mac's pubkey (passwordless).
#
# July-2 bench post-mortem: an earlier seed's `head -1` silently picked an
# id_ed25519.pub that had since been removed from the Mac, and the resulting
# key-auth failure was misdiagnosed as "seeding broken". So: (a) missing key is
# now a HARD ERROR unless --password-only; (b) the chosen key's path +
# fingerprint are printed loudly and stamped into /etc/prudent-mesh/seed-info;
# (c) multiple candidates emit a warning naming the one picked.
mkdir -p "$STAGE/ssh"
SSH_KEY_FPR="(none — password only)"
if [[ "$PASSWORD_ONLY" -eq 1 ]]; then
	echo "seed: --password-only → NO authorized_keys baked; serial/password login (root/${ROOT_PW})"
else
	if [[ -z "$SSH_PUBKEY" ]]; then
		mapfile -t _pubkeys < <(ls "$HOME"/.ssh/id_*.pub 2>/dev/null | grep -v -- '-cert' || true)
		if [[ ${#_pubkeys[@]} -gt 1 ]]; then
			echo "seed: WARN multiple pubkeys in ~/.ssh (${_pubkeys[*]##*/}) — picking ${_pubkeys[0]##*/}; pass --ssh-pubkey to choose" >&2
		fi
		[[ ${#_pubkeys[@]} -ge 1 ]] && SSH_PUBKEY="${_pubkeys[0]}"
	fi
	if [[ -n "$SSH_PUBKEY" && -f "$SSH_PUBKEY" ]]; then
		cp "$SSH_PUBKEY" "$STAGE/ssh/authorized_keys"
		SSH_KEY_FPR="$(ssh-keygen -lf "$SSH_PUBKEY" 2>/dev/null || echo "(fingerprint unavailable)")"
		echo "seed: SSH key auth via $SSH_PUBKEY"
		echo "seed:   fingerprint: $SSH_KEY_FPR"
	else
		echo "seed: ERROR no SSH pubkey found (looked at \$HOME/.ssh/id_*.pub)." >&2
		echo "      Pass --ssh-pubkey <file>, or --password-only to deliberately seed a" >&2
		echo "      serial-console-only image (root/${ROOT_PW})." >&2
		exit 1
	fi
fi
# Belt-and-suspenders sshd policy (default already PermitRootLogin yes).
printf 'PermitRootLogin yes\nPasswordAuthentication yes\n' > "$STAGE/ssh/99-prudent.conf"

# Provenance stamp → /etc/prudent-mesh/seed-info. `cat` it on a board (or in a
# loop-mounted image) to see exactly WHICH seed produced the rootfs — the
# July-2 bench flashed a stale main-checkout image and burned an hour proving
# it; this makes that a one-command diagnosis.
{
	echo "seeded_at_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
	echo "seeded_from=$SCRIPT_DIR"
	echo "git_commit=$(git -C "$REPO_ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)$(git -C "$REPO_ROOT" diff --quiet 2>/dev/null || echo '-dirty')"
	echo "serial=${SERIAL:-common}"
	echo "daemon_sha256=$(shasum -a 256 "$BIN" | awk '{print $1}')"
	echo "ssh_key=$SSH_KEY_FPR"
	[[ -f "$STAGE/sbin/prudent-netmgr.sh" ]] && echo "netmgr_sha256=$(shasum -a 256 "$STAGE/sbin/prudent-netmgr.sh" | awk '{print $1}')"
} > "$STAGE/seed-info"

# Per-node manifest (optional: omit --serial to seed a common image and drop
# device.toml over the serial console later).
if [[ -n "$SERIAL" && -n "$NETWORK_GID" ]]; then
	DEV_DIR="$SCRIPT_DIR/target/devices/$SERIAL"; mkdir -p "$DEV_DIR"
	MARGS=(--serial "$SERIAL" --network-gid "$NETWORK_GID" --device-dir "$DEV_DIR")
	[[ -n "$MESH_PSK_FILE" ]]    && MARGS+=(--mesh-psk-file "$MESH_PSK_FILE")
	[[ -n "$LIAHONA_PSK_FILE" ]] && MARGS+=(--liahona-psk-file "$LIAHONA_PSK_FILE")
	[[ -n "$MESH_ID" ]]          && MARGS+=(--mesh-id "$MESH_ID")
	"$SCRIPT_DIR/provisioning/gen-device-manifest.sh" "${MARGS[@]}"
	cp "$DEV_DIR/device.toml" "$STAGE/device.toml"
else
	echo "seed: no --serial → seeding a COMMON image (drop device.toml via serial, then run prudent-firstboot.sh)"
fi

# --- Copy base image → output, then seed it inside a privileged container ----
mkdir -p "$(dirname "$OUTPUT")"
echo "==> copying base image → $OUTPUT"
cp "$IMAGE" "$OUTPUT"

echo "==> seeding rootfs (privileged container, ext4 loop-mount)"
docker run --rm --privileged \
	-v "$OUTPUT":/work/image.img \
	-v "$STAGE":/stage:ro \
	-e ROOT_PW="$ROOT_PW" \
	ubuntu:24.04 bash -euo pipefail -c '
	apt-get update -qq && apt-get install -y -qq util-linux fdisk e2fsprogs whois >/dev/null
	# OrbStack does not surface loopXp1 partition nodes, so mount the rootfs by
	# byte offset instead of relying on partition scanning. Read the partition
	# start sector from the GPT and mount -o loop,offset.
	start=$(sfdisk -d /work/image.img | grep -oE "start=[[:space:]]*[0-9]+" | head -1 | grep -oE "[0-9]+")
	[ -n "$start" ] || { echo "could not read rootfs partition start sector"; exit 1; }
	offset=$((start * 512))
	echo "rootfs partition: start=${start} sectors -> offset ${offset} bytes"
	mkdir -p /mnt/root
	mount -o loop,offset="$offset" /work/image.img /mnt/root
	cleanup() { sync; umount /mnt/root 2>/dev/null || true; }
	trap cleanup EXIT

	install -D -m0755 /stage/prudent-meshd               /mnt/root/usr/bin/prudent-meshd
	install -d -m0755                                    /mnt/root/etc/prudent-mesh
	install -m0644 /stage/config.toml                    /mnt/root/etc/prudent-mesh/config.toml
	[ -f /stage/device.toml ] && install -m0600 /stage/device.toml /mnt/root/etc/prudent-mesh/device.toml || true
	install -D -m0755 /stage/prudent-firstboot.sh        /mnt/root/usr/local/sbin/prudent-firstboot.sh
	install -D -m0755 /stage/halow-mesh-up.sh            /mnt/root/usr/local/sbin/halow-mesh-up.sh
	# ADR-0077 Part B host-network scripts → /usr/local/sbin (renamed without
	# the .sh where the unit ExecStart expects the bare name).
	[ -f /stage/sbin/prudent-netmgr.sh ] && install -D -m0755 /stage/sbin/prudent-netmgr.sh /mnt/root/usr/local/sbin/prudent-netmgr.sh || true
	[ -f /stage/sbin/nat64-up.sh ]   && install -D -m0755 /stage/sbin/nat64-up.sh   /mnt/root/usr/local/sbin/prudent-nat64-up.sh || true
	[ -f /stage/sbin/nat64-down.sh ] && install -D -m0755 /stage/sbin/nat64-down.sh /mnt/root/usr/local/sbin/prudent-nat64-down.sh || true
		# ATAK CoT gateway script: bare name at /usr/local/sbin for the unit ExecStart.
		[ -f /stage/sbin/cot_gateway.py ] && install -D -m0755 /stage/sbin/cot_gateway.py /mnt/root/usr/local/sbin/prudent-cot-gateway || true
	for w in /stage/wireless/*; do [ -f "$w" ] && install -m0600 "$w" /mnt/root/etc/prudent-mesh/ || true; done
	install -m0644 /stage/systemd/*.service             /mnt/root/etc/systemd/system/
	compgen -G "/stage/systemd/*.timer" >/dev/null && install -m0644 /stage/systemd/*.timer /mnt/root/etc/systemd/system/ || true
	# prudent-meshd ordering drop-in (After=prudent-timesync / network).
	if [ -d /stage/systemd/prudent-meshd.service.d ]; then
		install -d -m0755 /mnt/root/etc/systemd/system/prudent-meshd.service.d
		install -m0644 /stage/systemd/prudent-meshd.service.d/*.conf /mnt/root/etc/systemd/system/prudent-meshd.service.d/
	fi

	# Pre-paired keyset + cross-peer bootstrap (firstboot keeps them, idempotent).
	if [ -d /stage/keys ]; then
		install -d -m0700 /mnt/root/etc/prudent-mesh/keys
		install -m0600 /stage/keys/*.pem /mnt/root/etc/prudent-mesh/keys/
		echo "seeded: pre-generated keyset"
	fi
	[ -f /stage/bootstrap.cbor ] && install -m0644 /stage/bootstrap.cbor /mnt/root/etc/prudent-mesh/bootstrap.cbor && echo "seeded: cross-peer bootstrap (pre-paired)" || true

	# Enable the units offline (systemctl-enable equivalent = WantedBy symlinks).
	install -d -m0755 /mnt/root/etc/systemd/system/multi-user.target.wants
	# prudent-netmgr owns the lifecycle of liahona-ap/dhcp, wifi-sta, and nat64
	# (no boot symlinks for those — they start/stop on role + uplink changes).
	# prudent-dns64 is the exception: it is boot-enabled (ADR-0077), running
	# per-node so the NAT64 *ingress* board synthesises AAAA even when it is a
	# non-gateway client — decoupled from the uplink/NAT lifecycle.
	for u in prudent-firstboot prudent-meshd prudent-halow-mesh prudent-timesync prudent-netmgr prudent-dns64 prudent-cot-gateway; do
		[ -f "/mnt/root/etc/systemd/system/${u}.service" ] \
			&& ln -sf "../${u}.service" "/mnt/root/etc/systemd/system/multi-user.target.wants/${u}.service"
	done
	# Enable timers (the HaLow watchdog) under timers.target.
	if compgen -G "/mnt/root/etc/systemd/system/*.timer" >/dev/null; then
		install -d -m0755 /mnt/root/etc/systemd/system/timers.target.wants
		for t in /mnt/root/etc/systemd/system/*.timer; do
			ln -sf "../$(basename "$t")" "/mnt/root/etc/systemd/system/timers.target.wants/$(basename "$t")"
		done
	fi

	# SSH access — ALWAYS installed (decoupled from the WiFi substrate).
	if [ -d /stage/ssh ]; then
		install -D -m0644 /stage/ssh/99-prudent.conf /mnt/root/etc/ssh/sshd_config.d/99-prudent.conf
		if [ -f /stage/ssh/authorized_keys ]; then
			install -d -m0700 /mnt/root/root/.ssh
			install -m0600 /stage/ssh/authorized_keys /mnt/root/root/.ssh/authorized_keys
			echo "ssh: seeded authorized_keys (passwordless root)"
		fi
	fi

	# Optional WiFi substrate (staged only when --wifi-ssid was given).
	if [ -d /stage/wifi ]; then
		install -D -m0600 /stage/wifi/wpa_supplicant-wlan0.conf /mnt/root/etc/wpa_supplicant/wpa_supplicant-wlan0.conf
		install -D -m0644 /stage/wifi/aic8800.conf             /mnt/root/etc/modules-load.d/aic8800.conf
		install -m0644    /stage/wifi/prudent-wifi.service     /mnt/root/etc/systemd/system/prudent-wifi.service
		ln -sf ../prudent-wifi.service /mnt/root/etc/systemd/system/multi-user.target.wants/prudent-wifi.service
		echo "wifi: seeded wlan0 hotspot-join substrate"
	fi

	# Headless serial login: skip Armbian first-login wizard + set a known root pw.
	rm -f /mnt/root/root/.not_logged_in_yet
	hash=$(mkpasswd -m sha-512 "$ROOT_PW")
	sed -i "s|^root:[^:]*:|root:${hash}:|" /mnt/root/etc/shadow

	# Provenance stamp (host-side generated; see seed-info block above).
	install -m0644 /stage/seed-info /mnt/root/etc/prudent-mesh/seed-info

	# --- VERIFY (July-2 bench post-mortem): byte-compare the load-bearing
	# files back out of the mounted rootfs before declaring success. A seed
	# that exits 0 must mean the image really carries what was staged.
	verify() { # verify <staged> <installed>
		cmp -s "$1" "$2" || { echo "VERIFY FAILED: $2 does not match staged $1" >&2; exit 1; }
	}
	verify /stage/prudent-meshd /mnt/root/usr/bin/prudent-meshd
	verify /stage/seed-info     /mnt/root/etc/prudent-mesh/seed-info
	[ -f /stage/ssh/authorized_keys ] && verify /stage/ssh/authorized_keys /mnt/root/root/.ssh/authorized_keys
	[ -f /stage/sbin/prudent-netmgr.sh ] && verify /stage/sbin/prudent-netmgr.sh /mnt/root/usr/local/sbin/prudent-netmgr.sh
	[ -f /stage/bootstrap.cbor ] && verify /stage/bootstrap.cbor /mnt/root/etc/prudent-mesh/bootstrap.cbor
	[ -f /stage/device.toml ] && verify /stage/device.toml /mnt/root/etc/prudent-mesh/device.toml
	echo "verify: daemon, seed-info, ssh key, netmgr, bootstrap, device.toml all match staged bytes"

	echo "seeded: $(ls -1 /mnt/root/etc/prudent-mesh/ | tr "\n" " ")"
	echo "--- seed-info:"; cat /mnt/root/etc/prudent-mesh/seed-info
	ls -l /mnt/root/etc/systemd/system/multi-user.target.wants/
'

echo "==> seeded image ready: $OUTPUT"
echo "    ssh key baked:       $SSH_KEY_FPR"
echo "    flash EXACTLY this path (worktree vs main-checkout copies differ!):"
echo "      $SCRIPT_DIR/flash-image.sh --device /dev/diskN --image $OUTPUT --verify"
echo "    serial login after boot: root / ${ROOT_PW}   (lab-only; isolated bench)"
echo "    on-board provenance:  cat /etc/prudent-mesh/seed-info"
