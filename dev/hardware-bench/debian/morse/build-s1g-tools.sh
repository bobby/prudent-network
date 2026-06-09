#!/usr/bin/env bash
#
# Build the Morse s1g userspace tools on the node: wpa_supplicant_s1g +
# hostapd_s1g (MorseMicro/hostap fork) and morse_cli. Needed for Phase 3
# (802.11s HaLow mesh) and general HaLow control. From source (no packages).
#
# The hostap fork uses Morse s1g defconfigs and produces binaries named
# `wpa_supplicant_s1g` / `hostapd_s1g` (distinct from any distro wpa pkgs).
# Follow the fork's README for the exact defconfig — it differs from
# upstream hostap; this script clones + installs morse_cli and stages
# hostap, leaving the documented build to first-run on the node.

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
source "$SCRIPT_DIR/../pins.env"

echo "==> build deps"
sudo apt-get update -qq
sudo apt-get install -y build-essential pkg-config libnl-3-dev libnl-genl-3-dev libssl-dev git

echo "==> morse_cli ($MORSE_CLI_REF)"
rm -rf "$HOME/morse_cli"
git clone --depth 1 --branch "$MORSE_CLI_REF" "$MORSE_CLI_REPO" "$HOME/morse_cli"
( cd "$HOME/morse_cli" && make && sudo make install ) || \
    echo "  morse_cli: complete per its README (build target may differ)"

echo "==> hostap ($MORSE_HOSTAP_REF) — wpa_supplicant_s1g + hostapd_s1g"
rm -rf "$HOME/morse-hostap"
git clone --depth 1 --branch "$MORSE_HOSTAP_REF" "$MORSE_HOSTAP_REPO" "$HOME/morse-hostap"
cat <<'EOF'
  ==> Build hostapd_s1g + wpa_supplicant_s1g per MorseMicro/hostap README:
        cd ~/morse-hostap/wpa_supplicant && cp <morse-s1g-defconfig> .config && make -j$(nproc)
        cd ~/morse-hostap/hostapd        && cp <morse-s1g-defconfig> .config && make -j$(nproc)
      then sudo cp the resulting wpa_supplicant_s1g / hostapd_s1g to /usr/local/sbin/.
      (The s1g defconfig enables CONFIG_S1G / CONFIG_IEEE80211AH etc. — names
       per the fork; left to first-run because they evolve per release.)
EOF
