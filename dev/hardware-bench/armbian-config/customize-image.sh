#!/bin/bash
# customize-image.sh — runs INSIDE the Armbian rootfs chroot (qemu-aarch64
# emulated) near the end of the image build, with the kernel + linux-headers
# already installed and apt/network available. This is where the ENTIRE HaLow
# stack is baked into the image so a freshly flashed ROCK 2A boots directly into
# a usable mesh with ZERO post-boot manual steps.
#
# Bakes (all the things we used to do by hand on the booted board):
#   1. morse.ko + dot11ah.ko  — built out-of-tree against THIS image's kernel
#   2. MM8108 firmware + ALL board BCFs into /lib/firmware/morse
#   3. wpa_supplicant_s1g + morse_cli into /usr/local/sbin
#   4. chrony + fake-hwclock (the clock-skew fix; RK3528 has no RTC)
#   5. /etc/modprobe.d/morse.conf -> country=US (chip defaults AU; kernel reg US)
#   6. the PCIe-rail-always-on overlay (.dtbo + armbianEnv user_overlays)
#   7. iw + runtime libs (libnl-route-3 etc — the easy-to-miss wpa link dep)
# Deliberately does NOT add morse to /etc/modules-load.d: it must load via USB
# modalias AFTER wlan0 settles, never unconditionally at boot (that renamed the
# AIC8800 off wlan0 and hung boot ~5 min — a hard-won lesson).
#
# Inputs are staged by armbian-build.sh into userpatches/overlay (bind-mounted
# here at /tmp/overlay): pins.env, chrony-prudent.conf, the PCIe overlay .dts.
set -euo pipefail

OVERLAY=/tmp/overlay
log() { echo "[prudent-customize] $*"; }

# pins.env carries the morse repo refs (single source of truth = debian/pins.env,
# staged into the overlay by armbian-build.sh).
# shellcheck source=/dev/null
. "$OVERLAY/pins.env"

KVER="$(ls -1 /lib/modules | sort -V | tail -1)"
KSRC="/lib/modules/${KVER}/build"
log "kernel = ${KVER}; headers = ${KSRC}"
[ -d "$KSRC" ] || { echo "FATAL: kernel headers missing at $KSRC (need INSTALL_HEADERS=yes)" >&2; exit 1; }

export DEBIAN_FRONTEND=noninteractive

# ---------------------------------------------------------------------------
# 1. Build + runtime dependencies.
# ---------------------------------------------------------------------------
log "apt: build toolchain + HaLow runtime deps + chrony"
apt-get update -qq
apt-get install -y --no-install-recommends \
	build-essential bc git kmod libssl-dev pkg-config \
	libusb-1.0-0-dev libnl-3-dev libnl-genl-3-dev libnl-route-3-dev \
	device-tree-compiler iw ca-certificates \
	chrony fake-hwclock
# Mark the RUNTIME libs as manually-installed so any later autoremove can't drop
# the shared libs our /usr/local/sbin binaries link against.
apt-get install -y --no-install-recommends \
	libnl-3-200 libnl-genl-3-200 libnl-route-3-200 libusb-1.0-0 || true

# ADR-0077 Part B host networking layer: Liahona AP (hostapd + dnsmasq), the
# configured-Wi-Fi STA (wpasupplicant), DHCP client (dhcpcd5), firewall/NAT
# (nftables), and NAT64/DNS64 (tayga + unbound). All driven by prudent-netmgr;
# the distro default services for these MUST be disabled so they don't fight
# our per-role units (e.g. a default dnsmasq on :53, unbound on :53, or hostapd
# trying to start at boot).
log "apt: Part B host-network stack (hostapd/dnsmasq/nftables/wpasupplicant/dhcpcd5/tayga/unbound)"
apt-get install -y --no-install-recommends \
	hostapd dnsmasq nftables wpasupplicant dhcpcd5 tayga unbound iproute2 || \
	apt-get install -y --no-install-recommends \
		hostapd dnsmasq nftables wpasupplicant dhcpcd tayga unbound iproute2
# Disable the packaged defaults — prudent-netmgr owns these lifecycles. dhcpcd
# is included: its master service manages ALL interfaces by default and would
# run a DHCP client on wlan0, clobbering the static Liahona AP address; prudent-
# netmgr instead drives DHCP per-interface via `dhcpcd -n <iface>` (unaffected
# by masking the unit, which only blocks `systemctl start`).
for svc in hostapd dnsmasq unbound tayga dhcpcd systemd-resolved; do
	systemctl disable "$svc" >/dev/null 2>&1 || true
	systemctl mask    "$svc" >/dev/null 2>&1 || true
done
# hostapd ships masked-by-default on Debian via /etc/default/hostapd; our unit
# invokes the binary directly with our config, so the default is irrelevant.

WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT

# ---------------------------------------------------------------------------
# 2. morse.ko + dot11ah.ko — out-of-tree, against THIS kernel.
# ---------------------------------------------------------------------------
log "morse driver: clone ${MORSE_DRIVER_REF} (with submodules) + build"
git clone --depth 1 --recurse-submodules --branch "$MORSE_DRIVER_REF" \
	"$MORSE_DRIVER_REPO" "$WORK/morse_driver"
git -C "$WORK/morse_driver" submodule update --init --recursive
# CONFIG_MORSE_VENDOR_COMMAND=y is REQUIRED (wiphy/mesh/bss_stats call
# morse_vendor_* unconditionally; without it modpost dies on ~10 undefined syms).
make -C "$WORK/morse_driver" KERNEL_SRC="$KSRC" \
	CONFIG_WLAN_VENDOR_MORSE=m CONFIG_MORSE_USB=y \
	CONFIG_MORSE_USER_ACCESS=y CONFIG_MORSE_VENDOR_COMMAND=y \
	-j"$(nproc)"
install -d -m0755 "/lib/modules/${KVER}/extra"
find "$WORK/morse_driver" -name '*.ko' -exec install -m0644 {} "/lib/modules/${KVER}/extra/" \;
log "installed: $(find "/lib/modules/${KVER}/extra" -name '*.ko' -printf '%f ')"
depmod -a "$KVER"     # regenerates modules.alias -> USB modalias autoload (325b:8100)

# ---------------------------------------------------------------------------
# 3. MM8108 firmware + ALL board BCFs (the repo's `make install` ships only the
#    mm6108 subset; the GW16167 needs mm8108b2-rl.bin + bcf_boardtype_0807.bin).
#    `-xtype f`: the per-board BCFs are SYMLINKS; -type f would skip them -> -2.
# ---------------------------------------------------------------------------
log "morse firmware: clone ${MORSE_FW_REF} + flatten all blobs into ${MORSE_FW_DIR}"
git clone --depth 1 --branch "$MORSE_FW_REF" "$MORSE_FW_REPO" "$WORK/morse-firmware"
install -d -m0755 "$MORSE_FW_DIR"
( cd "$WORK/morse-firmware" && find firmware bcf -xtype f -name '*.bin' -print0 \
	| xargs -0 -I{} install -m0644 {} "$MORSE_FW_DIR/" )
log "firmware files: $(ls -1 "$MORSE_FW_DIR" | wc -l) ($(ls -1 "$MORSE_FW_DIR" | grep -cE 'mm8108|boardtype') mm8108/boardtype)"

# ---------------------------------------------------------------------------
# 4. wpa_supplicant_s1g (Morse hostap fork). Target is `wpa_supplicant_s1g`
#    (NOT `wpa_supplicant`). Needs libnl-route-3 (installed above) + the -Werror
#    strip for GCC-15. The four mandatory S1G mesh keys live in the runtime conf.
# ---------------------------------------------------------------------------
log "wpa_supplicant_s1g: clone hostap ${MORSE_HOSTAP_REF} + build"
git clone --depth 1 --branch "$MORSE_HOSTAP_REF" "$MORSE_HOSTAP_REPO" "$WORK/morse-hostap"
(
	cd "$WORK/morse-hostap/wpa_supplicant"
	cp defconfig .config
	grep -q '^CONFIG_MESH=y' .config || echo 'CONFIG_MESH=y' >> .config
	sed -i 's/-Werror//g' Makefile ../src/*/Makefile 2>/dev/null || true
	CFLAGS="-Wno-error" make -j"$(nproc)" wpa_supplicant_s1g
	install -m0755 wpa_supplicant_s1g /usr/local/sbin/wpa_supplicant_s1g
)
/usr/local/sbin/wpa_supplicant_s1g -v 2>&1 | head -1 | sed 's/^/[prudent-customize] /'

# ---------------------------------------------------------------------------
# 5. morse_cli (S1G control utility). NL80211 transport + libusb include path.
# ---------------------------------------------------------------------------
log "morse_cli: clone ${MORSE_CLI_REF} + build"
git clone --depth 1 --branch "$MORSE_CLI_REF" "$MORSE_CLI_REPO" "$WORK/morse_cli"
(
	cd "$WORK/morse_cli"
	sed -i 's/-Werror/-Wno-error/g' Makefile 2>/dev/null || true
	C_INCLUDE_PATH=/usr/include/libusb-1.0 CONFIG_MORSE_TRANS_NL80211=1 make -j"$(nproc)"
	install -m0755 morse_cli /usr/local/sbin/morse_cli
)

# ---------------------------------------------------------------------------
# 6. Regulatory: the chip defaults country=AU but the kernel reg is US -> mesh0
#    up fails EPERM. Localized fix (doesn't touch wlan0): a modprobe option.
# ---------------------------------------------------------------------------
log "morse country=US modprobe option"
printf 'options morse country=US\n' > /etc/modprobe.d/morse.conf

# ---------------------------------------------------------------------------
# 7. chrony config template + ordering. The per-node PEER ULA is filled in at
#    first boot (prudent-firstboot knows the host id). fake-hwclock + chrony are
#    enabled by their package postinst; just stage the config.
# ---------------------------------------------------------------------------
log "chrony config template (peer ULA filled at first boot)"
if [ -f /etc/chrony/chrony.conf ] && [ ! -f /etc/chrony/chrony.conf.orig ]; then
	cp -a /etc/chrony/chrony.conf /etc/chrony/chrony.conf.orig
fi
install -m0644 "$OVERLAY/chrony-prudent.conf" /etc/chrony/chrony.conf
systemctl enable chrony      >/dev/null 2>&1 || systemctl enable chronyd >/dev/null 2>&1 || true
systemctl enable fake-hwclock >/dev/null 2>&1 || true

# ---------------------------------------------------------------------------
# 8. M.2 slot USB + rail-always-on overlay — holds vcc3v3_pcie on for the
#    GW16167's USB power and muxes the slot to USB, but does NOT enable the PCIe
#    controller (which has no endpoint here, fails to link, and starves GMAC1's
#    125 MHz TX clock → dead Ethernet). Compile the .dts -> .dtbo into
#    /boot/overlay-user and enable via armbianEnv. See the overlay header.
# ---------------------------------------------------------------------------
log "M.2 USB + rail overlay (no PCIe controller): compile + enable"
OVL_NAME="rk3528-rock-2a-m2-usb-rail"
install -d -m0755 /boot/overlay-user
dtc -@ -I dts -O dtb -o "/boot/overlay-user/${OVL_NAME}.dtbo" "$OVERLAY/${OVL_NAME}.dts" 2>/dev/null \
	|| dtc -I dts -O dtb -o "/boot/overlay-user/${OVL_NAME}.dtbo" "$OVERLAY/${OVL_NAME}.dts"
ENV=/boot/armbianEnv.txt
touch "$ENV"
if grep -q '^user_overlays=' "$ENV"; then
	grep -q "$OVL_NAME" "$ENV" || sed -i "s/^user_overlays=.*/& ${OVL_NAME}/" "$ENV"
else
	echo "user_overlays=${OVL_NAME}" >> "$ENV"
fi
log "armbianEnv user_overlays: $(grep '^user_overlays=' "$ENV")"

log "HaLow stack baked into the image. morse autoloads via USB modalias; mesh +"
log "timesync are brought up by their systemd units (seeded per-node)."
