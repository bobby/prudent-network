#!/usr/bin/env bash
#
# Rebuild the Radxa BSP kernel with 802.11s mesh enabled, for the HaLow bench.
#
# WHY: the stock Radxa rk3528 BSP kernel ships mac80211 BUILT-IN
# (CONFIG_MAC80211=y) with mesh compiled out (CONFIG_MAC80211_MESH not set).
# The Morse HaLow phy therefore offers IBSS/managed/AP but NO mesh point, so
# real 802.11s is impossible without a kernel rebuild — a module swap or the
# Morse mac80211 backport can't override a built-in stack. This produces a
# NEW, distinctly-versioned kernel (6.1.84-mesh) as Debian .debs; the stock
# kernel stays installed as a fallback boot entry. Install: install-mesh-kernel.sh.
#
# Build ONCE, install on every node (identical hardware) — do not rebuild per
# node. Runs on any aarch64 builder; a bench node works (~2 h on the quad-A53,
# needs ~4 GB RAM + a few GB disk).
#
# Reproducibility: we PIN THE COMMIT (pins.env KERNEL_REF), not the branch.
# The rolling rkr4.1 branch advanced 6.1.43 -> 6.1.84 between the factory
# image and our build (2026-06); a branch ref would silently drift again.

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
source "$SCRIPT_DIR/../pins.env"

SRC="$HOME/kernel-src"
# Config of record: the stock running config captured from the board. Override
# with BASELINE_CONFIG=/boot/config-$(uname -r) to seed from a live node.
BASELINE="${BASELINE_CONFIG:-$SCRIPT_DIR/config-rk3528-bookworm.baseline}"
FRAGMENT="$SCRIPT_DIR/mesh.config"
[ -r "$BASELINE" ] || { echo "baseline config missing: $BASELINE" >&2; exit 1; }
[ -r "$FRAGMENT" ] || { echo "config fragment missing: $FRAGMENT" >&2; exit 1; }

echo "==> build deps"
sudo apt-get install -y build-essential bc bison flex libssl-dev libelf-dev \
    dwarves rsync kmod cpio debhelper git >/dev/null

echo "==> fetch radxa/kernel @ pinned ${KERNEL_REF:0:12} (branch $KERNEL_BRANCH)"
rm -rf "$SRC"; mkdir -p "$SRC"; cd "$SRC"
git init -q
git remote add origin "$KERNEL_REPO"
# Fetch the EXACT pinned commit (GitHub allows SHA fetch); fall back to the
# branch tip + hard checkout if a server refuses a bare-SHA want.
if ! git fetch -q --depth 1 origin "$KERNEL_REF"; then
    echo "    (bare-SHA fetch refused; fetching branch then checking out the pin)"
    git fetch -q --depth 50 origin "$KERNEL_BRANCH"
fi
git checkout -q "$KERNEL_REF" 2>/dev/null || git checkout -q FETCH_HEAD
echo "    HEAD $(git rev-parse HEAD)  ($(make -s kernelversion))"

echo "==> seed config (baseline + mesh.config deltas + distinct localversion)"
cp "$BASELINE" .config
# merge_config applies every delta in mesh.config (enable mesh, disable the
# broken/unneeded Mali GPU) — the fragment is the single source of truth.
ARCH=arm64 ./scripts/kconfig/merge_config.sh -m -O . .config "$FRAGMENT" >/dev/null
./scripts/config --set-str CONFIG_LOCALVERSION "-mesh"
./scripts/config --disable CONFIG_LOCALVERSION_AUTO
: > .scmversion                       # suppress the git "+" suffix
make olddefconfig >/dev/null
REL="$(make -s kernelrelease)"
echo "    kernelrelease = $REL"
grep -q '^CONFIG_MAC80211_MESH=y' .config || { echo "mesh NOT enabled in .config" >&2; exit 1; }
grep -qE '^CONFIG_MALI.*=(y|m)' .config && { echo "Mali still enabled — build will fail at modpost" >&2; exit 1; } || true
case "$REL" in
    *-mesh) : ;;
    6.1.43-26-rk2312) echo "ERROR: release collides with the stock kernel" >&2; exit 1 ;;
    *) echo "WARN: release '$REL' is not *-mesh (still distinct, continuing)" >&2 ;;
esac

echo "==> build bindeb-pkg (-j$(nproc)) — ~2 h on a quad-A53"
make -j"$(nproc)" bindeb-pkg

echo "==> built:"; ls -1 "$HOME"/linux-image-"$REL"_*.deb "$HOME"/linux-headers-"$REL"_*.deb 2>/dev/null | sed 's/^/  /'
echo "==> install on this node:  $SCRIPT_DIR/install-mesh-kernel.sh \$HOME"
echo "    other nodes (identical hw): copy the SAME .debs over + run install — no rebuild."
