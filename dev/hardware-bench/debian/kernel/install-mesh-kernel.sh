#!/usr/bin/env bash
#
# Install the mesh-enabled BSP kernel (.debs from build-mesh-kernel.sh) on a
# Radxa bench node, and verify boot integration. Run ON the node.
#
#   install-mesh-kernel.sh [DEB_DIR]     (default: $HOME)
#
# Installs BOTH linux-image + linux-headers: the image's postinst runs
# u-boot-update (adds a new menu entry, keeps the stock kernel as fallback)
# and triggers dkms to rebuild out-of-tree modules (AIC8800) against the new
# kernel — which needs the headers present. After reboot the payoff is
# `iw list` showing "mesh point" on the Morse phy.

set -euo pipefail
DEB_DIR="${1:-$HOME}"
imgs=$(ls "$DEB_DIR"/linux-image-*-mesh_*.deb 2>/dev/null || true)
hdrs=$(ls "$DEB_DIR"/linux-headers-*-mesh_*.deb 2>/dev/null || true)
[ -n "$imgs" ] || { echo "no linux-image-*-mesh_*.deb in $DEB_DIR" >&2; exit 1; }

echo "==> installing (headers first so the image postinst dkms build finds them):"
echo "    $hdrs"; echo "    $imgs"
# shellcheck disable=SC2086
sudo dpkg -i $hdrs $imgs

echo "==> u-boot menu (expect the new -mesh entry AND the stock fallback):"
grep -E 'menu label|vmlinuz' /boot/extlinux/extlinux.conf | sed 's/^/  /'
echo "==> rail-fix overlay still referenced (GW16167 power hold)?"
grep -i fdtoverlays /boot/extlinux/extlinux.conf | sed 's/^/  /' \
    || echo "  WARN: no fdtoverlays line — re-add the rock-2a PCIe rail overlay before rebooting!"

cat <<'EOF'
==> reboot to test:  sudo reboot
    Verify after boot:
      uname -r                              # *-mesh
      lsusb | grep -i 325b:8100             # GW16167 still enumerates (rail held)
      /sbin/iw list | grep -A8 'interface modes'   # expect "* mesh point" on the Morse phy
    Then rebuild + load the morse driver against the new kernel:
      cd ~/prudent-bench/morse && ./build-morse-driver.sh && ./install-firmware.sh && sudo modprobe morse
    Recovery: if the new kernel misbehaves, select the stock entry from the
    u-boot menu over the USB serial console (10 s timeout).
EOF
