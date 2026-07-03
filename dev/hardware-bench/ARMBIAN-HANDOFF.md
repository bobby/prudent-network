# H1 HaLow bench — Armbian pivot handoff

Written 2026-06-12 to carry hard-won state across a session compaction. The
bench is **2× Radxa ROCK 2A (RK3528A)** + **Gateworks GW16167 (Morse MM8108)
WiFi HaLow** + on-board **AIC8800** WiFi. Goal: validate **Prudent Mesh
Stage 1-2** (QUIC/TOFU peering + tree routing + overlay `ping6`) over **real
802.11s HaLow**.

## Decision: build the bench on Armbian (Ubuntu Resolute, minimal/CLI)

Pivoting from the Radxa Debian image to **Armbian** (build repo added as a
submodule at `dev/hardware-bench/armbian/`). Use the **default Armbian Ubuntu
Resolute, `vendor` kernel, minimal/CLI** target for `rock-2a`.

Why: better software supply chain than Radxa's repos; minimal headless image
(no desktop/`gdm`/`plymouth` baggage that bit us); **AIC8800 is in Armbian's
kernel config** (`CONFIG_AIC8800_WLAN_SUPPORT=m` — cleaner than Radxa's dkms).

**Crucial constraint that drove every dead-end below:** NO rk3528 distro ships
`CONFIG_MAC80211_MESH` (verified: Radxa Debian off, Armbian off, OpenWrt on but
USB-dead). `mac80211` is built-in, so **802.11s requires a full kernel rebuild
with `CONFIG_MAC80211_MESH=y`** — there is no module/overlay shortcut. Armbian's
build system is the clean, reproducible way to do that rebuild (a kernel config
fragment under `userpatches/`), which is the whole reason for the pivot.

## What's PROVEN to work (don't re-derive)

- **The mesh kernel approach works.** We rebuilt the Radxa BSP kernel with
  `CONFIG_MAC80211_MESH=y`; it booted fully and `iw`/config confirmed mesh
  support. So "kernel rebuild → 802.11s" is validated — just do it on Armbian now.
- **GW16167 = Morse MM8108, USB** (lsusb `325b:8100`). The driver detects it as
  **MM8108** and needs firmware `mm8108b2-rl.bin` + BCF `bcf_boardtype_0807.bin`.
- **AIC8800** = on-board USB WiFi (`a69c:8d81`), works.

## Hard-won hardware facts (carry these forward)

1. **morse driver:** build the **Gateworks fork** `github.com/Gateworks/morse_driver`
   @ `1.16.4-gateworks` (NOT bare MorseMicro). Clone **`--recurse-submodules`**
   (else `mmrc-submodule/.../mmrc.h` missing). Build with **`CONFIG_MORSE_VENDOR_COMMAND=y`**
   (else modpost dies on ~10 undefined `morse_vendor_*` symbols) plus
   `CONFIG_WLAN_VENDOR_MORSE=m CONFIG_MORSE_USB=y CONFIG_MORSE_USER_ACCESS=y`.
   USB is built INTO `morse.ko` → **`modprobe morse`** (no `morse_usb.ko`).
   The phy presents **dot11ah-translated 5 GHz** channels; the RF is really
   sub-1 GHz S1G (use `morse_cli` for real channels).
2. **firmware:** from `github.com/MorseMicro/morse-firmware` @ `1.16`. Its
   `make install` ONLY lays down `mm6108.bin` — you must **copy `mm8108b2-rl.bin`
   + all `bcf/**/*.bin` (incl `bcf_boardtype_0807.bin`) manually** to
   `/lib/firmware/morse`. (Scripts in `debian/morse/` already do this.)
3. **GW16167 power (PCIe-to-M.2-E HAT):** the card is USB silicon but draws 3.3V
   from the PCIe slot rail `vcc3v3_pcie`, which the stock PCIe overlay cuts ~2s
   after the (inevitable) PCIe link-fail. Fix = a DT overlay forcing
   `regulator-always-on` on `vcc3v3_pcie` (see `debian/overlays/` +
   `apply-pcie-rail-fix.sh`). **Re-verify on Armbian** (its overlay system differs;
   a USB-powered M.2-E adapter / MM8108 USB dongle avoids this entirely). Also: a
   loose HAT USB pigtail mimics the power-cut symptom — seat it first.
4. **Serial console:** 40-pin header **pin 6 = GND, pin 8 = TX, pin 10 = RX**,
   **1500000 8N1**, no flow control. Use the **Raspberry Pi Debug Probe** "U"
   (UART) port. On macOS it enumerates as `/dev/cu.usbmodem*`; **`stty` can't set
   1.5 Mbaud — use pyserial** (it applies the `IOSSIOSPEED` ioctl). A working
   capture loop + interactive-login helper pattern is in this session's history.
5. **fsck gotcha:** after a kernel/fs change the first boot may force a slow
   rootfs `fsck` (>10 min on the SD). **Do NOT power-cycle during it** — a hard
   cut re-dirties the fs → it fscks again forever. Clean shutdowns only.
6. **RK3528 + OpenWrt is dead** for this bench: OpenWrt 25.12.x = kernel 6.12,
   and RK3528 ROCK 2A USB host support only lands in mainline **6.18**
   (`-517` power-domain error). Abandon OpenWrt until an OpenWrt release ships ≥6.18.
7. **Radxa kernel branch trap (why Armbian, not a Radxa rebuild):** `radxa/kernel`
   branch `rkr1` = 6.1.43 (the clean factory base), but `rkr4.1` = 6.1.84 (newer
   *dev* HEAD) carries regressions — a **mali** modpost break (DMA_BUF namespace)
   AND a **GMAC clock ÷2 bug** (`clk_gmac1_125m` = 62.5 MHz not 125 → Ethernet
   link-up-but-no-data). We wasted a build on `rkr4.1`. Lesson: pin the *release*
   branch, not branch HEAD. (On Armbian, verify Ethernet actually passes data
   after the mesh rebuild — its vendor base could share the GMAC issue.)

## Reusable assets in `dev/hardware-bench/debian/` (mostly distro-agnostic)

Ubuntu(Armbian) and Debian are both systemd + apt, so most of `debian/` carries
over (adapt iface names / paths as needed):
- `morse/` — `build-morse-driver.sh`, `install-firmware.sh`, `build-s1g-tools.sh` (good as-is).
- `wireless/` — `wpa_supplicant_s1g-mesh.conf` (802.11s + SAE), `hostapd-liahona.conf`, `halow-mesh-up.sh`.
- `firewall/nftables.conf`, `deploy.sh`, `prudent-firstboot.sh`, `systemd/*.service`.
- `overlays/` + `apply-pcie-rail-fix.sh` — the rail fix (re-target for Armbian).
- **`debian/kernel/` (rkr rebuild scripts) is SUPERSEDED by the Armbian build** —
  keep for reference but don't use; the Armbian `userpatches` config fragment
  replaces it. These `kernel/` files are still UNCOMMITTED.

## Repo / git state

- `main` already has the QUIC stream-carrier fix (ADR-0076, L29) + `prdt0`/MTU-1280.
- **PR #16** (`feat/hardware-bench-debian`) is OPEN — the Debian subtree. Decide
  whether to land it (the morse/wireless/firewall scaffolding is reused) and add
  an `armbian/` config track alongside, or refactor to a shared layout.
- `prudent-meshd` builds static aarch64-musl with `--features daemon`.
- The Armbian build repo is a **submodule** at `dev/hardware-bench/armbian/` — do
  NOT put our files inside it; our customization goes in `userpatches/` (or a
  sibling `dev/hardware-bench/armbian-config/`).

## Build status — DONE (2026-06-16)

The mesh image is built and verified:
`armbian/output/images/Armbian-unofficial_26.08.0-trunk_Rock-2a_resolute_vendor_6.1.115_minimal.img`
(2.0 GB, kernel **6.1.115-vendor-rk35xx**). Kernel config confirmed:
`CONFIG_MAC80211_MESH=y`, `CONFIG_MAC80211=y`, `CONFIG_CFG80211=y`,
`CONFIG_AIC8800_WLAN_SUPPORT=m`, `CONFIG_STMMAC_ETH=y`, `CONFIG_USB_DWC3=y`.

Build it with **`dev/hardware-bench/armbian-build.sh`** (no args). That wrapper:
re-execs under Homebrew bash 5.x (+ coreutils — `brew install bash coreutils`),
mirrors `armbian-config/` → the submodule's `userpatches/`, pre-loads ext4 into
the OrbStack VM kernel, and runs `./compile.sh build BOARD=rock-2a BRANCH=vendor
RELEASE=resolute BUILD_MINIMAL=yes BUILD_DESKTOP=no KERNEL_CONFIGURE=no
ENABLE_EXTENSIONS=prudent-mesh-kernel`. Our customization lives in
`armbian-config/` (committed here, mirrored into the gitignored submodule
`userpatches/`); the mesh + apt-proxy fixes are in
`armbian-config/extensions/prudent-mesh-kernel/prudent-mesh-kernel.sh`.

**Two macOS/OrbStack build gotchas (both handled by the wrapper + extension):**
1. *ext4 host-compat* — OrbStack's VM kernel has ext4 as a module the build
   container can't see; the wrapper pre-loads it (`modprobe ext4` via a privileged
   container with `/lib/modules` mounted) so Armbian's host-compat check passes.
2. *Poisoned rootfs cache* — when the Mac's VPN is up it advertises an apt-cacher
   `10.0.40.2:3142` the container can't reach; if active during rootfs creation,
   mmdebstrap bakes it into the rootfs's `99mmdebstrap` apt.conf, which gets
   CACHED → every later build's apt step fails ("no installation candidate") even
   with proxy env empty. The extension prevents it (empty proxy `--env`) and cures
   it (strips `Acquire::*::Proxy` drop-ins from the chroot). **Cleanest: VPN off
   during builds** — it also causes intermittent `Could not resolve host` DNS drops.

## Next steps

1. ~~Build Armbian mesh image~~ **DONE** (see Build status above).
2. **Flash both ROCK 2A** with the resulting image. Serial-console available for
   bring-up; get SSH once Ethernet/DHCP is up (VERIFY Ethernet passes data —
   watch for the GMAC clock regression).
3. **Provision** each node: rail-fix (re-targeted), `morse/build-morse-driver.sh`
   + `install-firmware.sh`, then `modprobe morse` → `iw list` should now show
   **mesh point** on the Morse phy (the payoff of the mesh kernel).
4. **Phase 3:** bring up `mesh0` as an 802.11s mesh point (`wpa_supplicant_s1g`,
   shared mesh_id/SAE, set the S1G channel — both nodes match), pair the two
   `prudent-meshd` nodes (`pair-nodes.sh --iface mesh0 --restart-cmd
   'systemctl restart prudent-meshd'`), validate **Stage 1-2 over HaLow**
   (overlay `ping6` across `prdt0`, Ethernet unplugged).
5. Then Phase 4 (Liahona AP on AIC8800) + Phase 5 (NAT gateway).

## Bench access cheatsheet

- Network: 192.168.1.0/24, gateway .1; Mac at .12. Boards get DHCP (re-flash → new state).
- Mac has NO local serial except via the RPi Debug Probe (`/dev/cu.usbmodem*`).
- **NordVPN must be OFF** on the Mac — its LAN-block silently kills all board SSH.
- `radxa`/`radxa` was the Debian default login; Armbian first-boot sets its own
  user (the minimal image prompts on first serial login).
