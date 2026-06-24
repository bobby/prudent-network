# Armbian build customization for the H1 HaLow bench

This directory is the **Armbian `userpatches/` tree** for building the Prudent
HaLow bench image (Radxa ROCK 2A / RK3528A). It lives here — in the prudent
repo, outside the `armbian/` git submodule — so our customization is version
controlled with the rest of the bench. `dev/hardware-bench/armbian-build.sh`
symlinks `armbian/userpatches → armbian-config` before invoking `compile.sh`
(Armbian hard-codes `USERPATCHES_PATH=${SRC}/userpatches`, read-only, so the
symlink is the clean way to point it here without forking the submodule).

## What it does

`extensions/prudent-mesh-kernel/prudent-mesh-kernel.sh` hooks Armbian's
`custom_kernel_config` and enables **`CONFIG_MAC80211_MESH=y`** (plus the
`CFG80211`/`MAC80211` parents the vendor savedefconfig omits). This is the one
thing no rk3528 distro ships and the load-bearing requirement for *real* 802.11s
mesh over the Gateworks GW16167 (Morse MM8108) HaLow radio. `mac80211` is
built into the kernel, so the mesh code can only be added at kernel-build time —
hence the rebuild. See `../ARMBIAN-HANDOFF.md` for full context.

## Build

```bash
# from repo root; Docker (OrbStack) must be running
dev/hardware-bench/armbian-build.sh
```

Target: Ubuntu **Resolute**, `vendor` kernel (6.1, `rk-6.1-rkr5.1`), minimal/CLI,
board `rock-2a`. Output image lands in `armbian/output/images/`.

After flashing, **verify the kernel actually has mesh + working Ethernet**
(the radxa `rkr4.1` base had a GMAC clock ÷2 regression — confirm Armbian's
vendor base doesn't share it):

```bash
zcat /proc/config.gz | grep -E 'CONFIG_MAC80211_MESH|CONFIG_MAC80211=|CONFIG_AIC8800_WLAN'
iw list | grep -A10 'Supported interface modes'   # expect "mesh point"
ethtool eth0                                       # link up AND passes data
```

## Notes

- The Armbian build artifacts (`output/`, `cache/`, `.tmp/`) and the
  `userpatches` symlink all live inside the `armbian/` submodule, which is
  gitignored there — they never dirty the submodule or this repo.
- The superseded Radxa-BSP kernel rebuild scripts are kept for reference at
  `../debian/kernel/` but are no longer used.
