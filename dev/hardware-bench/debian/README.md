# Prudent Mesh H1 bench — Radxa Debian (BSP) wireless path

The wireless bench (HaLow + on-board WiFi) runs on **Radxa's official
Debian (BSP)** instead of OpenWrt. `prudent-meshd` is OS-agnostic, so the
daemon + `config.toml` + provisioning commands are identical to the
OpenWrt path (`../openwrt/`); only the OS glue changes (systemd +
`wpa_supplicant_s1g`/`hostapd` instead of UCI/procd).

## Why not OpenWrt (the pivot)

On OpenWrt 25.12.2 (kernel **6.12.74**) the RK3528 **USB host and PCIe
never initialize** — the rockchip power-domain controller fails to probe
(`failed to get clk at index 0: -517`). The fixes land in mainline **6.15**
(power-domain/SDHCI) plus a July-2025 DTS patch enabling the ROCK 2A USB
ports — both postdate OpenWrt's kernel. Radxa's **BSP ~6.1 kernel** is the
vendor-supported config where USB/PCIe/SDIO, the on-board AIC8800, and the
Morse HaLow driver all work. (Keep `../openwrt/` for a future appliance
image once OpenWrt reaches 6.15+.)

## Image + flashing

Radxa official Debian (Bookworm, BSP kernel `6.1.43-26-rk2312`), shared
across E20C / ROCK 2A / ROCK 2F:
- `radxa-rk3528_bookworm_*` from
  https://github.com/radxa-build/radxa-rk3528/releases (prefer a CLI/server
  variant over KDE for a headless bench).
- Flash: `xz -dc <img>.img.xz | sudo dd of=/dev/rdiskN bs=4m && sync`.
- Boots with SSH up; default login `radxa` / `radxa` (sudo).

## ⚠️ Phase-0 hardware learnings (load-bearing — verified on real boards)

1. **USB card on the PCIe slot needs `regulator-always-on`.** The Gateworks
   **GW16167** HaLow card is **USB silicon** (Morse MM8108) but sits in a
   **Waveshare PCIe-to-M.2-E HAT** and draws 3.3V from the PCIe slot rail
   `vcc3v3_pcie`. The stock PCIe overlay lets `rk-pcie` disable that rail
   ~2s after the (inevitable, no-PCIe-device) link-fail, dropping the
   card. **Fix: `./apply-pcie-rail-fix.sh` then reboot** — it enables the
   PCIe overlay and forces `vcc3v3_pcie` always-on. Then the GW16167
   enumerates at boot (`325b:8100 MM81xx Wi-Fi HaLow 802.11ah
   Transceiver`) and stays. (Source: `overlays/rock-2a-enable-pcie-rail-always-on.dts`.)
   The PCIe link never trains (`lspci` empty) — expected; the card is USB.
2. **Seat the HAT USB pigtail firmly.** A loose pigtail looks *identical*
   to the power-cut symptom (card absent in `lsusb`, nothing in dmesg).
   This cost hours — check the cable before debugging power.
3. **The on-board AIC8800 / Liahona works out of the box** — it's internal
   USB (`a69c:8d81`), driver + firmware loaded, `wlan0` up at boot. Phase 4
   is mostly free.
4. **Robust alternative to #1+#2:** a native USB connection — a USB-powered
   M.2-E adapter or an **MM8108 USB dongle** (Morse `MM8108-EKH19`, Mouser)
   — avoids the PCIe-HAT power hack entirely (same `morse_usb` driver).

## Access setup (per node, once)

```bash
ssh-copy-id -o StrictHostKeyChecking=accept-new radxa@<ip>
ssh -t radxa@<ip> 'echo "radxa ALL=(ALL) NOPASSWD:ALL" | sudo tee /etc/sudoers.d/99-prudent-bench >/dev/null && sudo chmod 440 /etc/sudoers.d/99-prudent-bench'
# Push + run the GW16167 PCIe-rail fix on the node, then reboot:
scp apply-pcie-rail-fix.sh radxa@<ip>: && ssh radxa@<ip> 'sudo bash ~/apply-pcie-rail-fix.sh && sudo reboot'
```
Lab-only posture (open key + NOPASSWD sudo), mirroring the OpenWrt bench.

## Deploy prudent-meshd

`deploy.sh` pushes the static aarch64-musl binary + reused `config.toml` +
per-device `device.toml` (via `../provisioning/gen-device-manifest.sh`) +
the systemd units + the **full host networking layer** (`prudent-netmgr.sh`
with the ADR-0077 gateway + M5 federation arms, `nftables.conf`, NAT64/DNS64,
Liahona DHCP, the STA supplicant config) + the **ATAK cot-gateway** over SSH,
and boot-enables `prudent-{firstboot,meshd,netmgr,dns64,cot-gateway}`:
```bash
./deploy.sh --target radxa@<ip> --serial PM-HW-0001 \
    --network-gid <hex10> --mesh-psk-file ../mesh.psk
```
Re-running it after a git pull refreshes everything it owns; operator state
(`netmgr.env`, `cot-gateway.env`) is preserved.
First boot runs `prudent-firstboot.service` (`prudent-firstboot.sh`):
keys, stub site-root, empty bootstrap, hostname, and the per-node mesh ULA
(recorded to `/etc/prudent-mesh/mesh.env`). `prudent-meshd.service` then
opens `prdt0` at the `/48` (MTU 1280). Pair over the HaLow mesh with
`../pair-nodes.sh --iface mesh0 --topology full|chain
--restart-cmd 'systemctl restart prudent-meshd'` (N nodes; `chain` is the
M1 multi-hop shape — see `../BENCH-M1-M2-M5.md`).

## Phase 1 — `morse_driver` build ✅ (validated on board B, 2026-06-09)

Gateworks confirms there is **no prebuilt driver package** for generic
Debian/Ubuntu/Armbian (no `.deb`/DKMS/apt/precompiled `.ko`) — build from
source. All sources are **public on GitHub** (no portal/EULA, firmware
included); exact revs pinned in `pins.env`. The build is scripted — run on
the node, in order:

```bash
sudo apt-get install -y iw build-essential   # iw lands in /sbin (off ssh PATH)
# 1. driver (Gateworks fork — GW16167-correct config; clones WITH submodules)
./morse/build-morse-driver.sh
# 2. firmware (mm8108 + all BCFs → /lib/firmware/morse)
./morse/install-firmware.sh
# 3. s1g userspace tools (wpa_supplicant_s1g + hostapd_s1g + morse_cli)
./morse/build-s1g-tools.sh
# 4. load + verify
sudo modprobe morse                # USB is built INTO morse.ko (NOT a morse_usb.ko)
/sbin/iw dev                       # -> wlanN with Morse OUI 0c:bf:74 (the HaLow radio)
dmesg | grep -i morse              # MM8108 + mm8108b2-rl.bin + bcf_boardtype_0807 load
```

What the hardware taught us (the scripts now bake these in):
- **Driver build needs `CONFIG_MORSE_VENDOR_COMMAND=y`** — without it the
  per-object compile succeeds but modpost dies on ~10 undefined `morse_vendor_*`
  symbols (`wiphy.c`/`mesh.c`/`bss_stats.c` call them; `vendor.o` is flag-gated).
  `Gateworks/morse_driver@1.16.4-gateworks`, native aarch64 USB build against
  the BSP headers; clone **with submodules** (the `mmrc-submodule` `mmrc.h`
  failure was a `--depth 1`-without-submodules clone).
- **`make install` in `morse-firmware` only lays down `mm6108.bin`** — its
  `SRC_FILES` hardcodes the MM6108 blob, so the GW16167 (which the driver
  detects as **MM8108**) gets `mm8108b2-rl.bin not found (-2)`. The mm8108
  firmware AND the per-board BCFs (`bcf_boardtype_0807.bin` for the GW16167)
  *are* in the repo, just uninstalled — `install-firmware.sh` now copies the
  whole `firmware/` + `bcf/` set.
- **The phy presents `dot11ah`-translated 5 GHz channels** to mac80211; the RF
  is really sub-1 GHz S1G. `iw phy` showing a 5 GHz band is expected — use
  `morse_cli` for real S1G channels.
- **s1g tools:** `MorseMicro/hostap` @ `1.16.4` (→ `wpa_supplicant_s1g`,
  `hostapd_s1g`) + `MorseMicro/morse_cli` @ `1.16.4` — finish the hostap build
  per its README (Morse s1g defconfig).

## Real 802.11s — mesh-enabled BSP kernel (`kernel/`)

The stock BSP kernel ships **`# CONFIG_MAC80211_MESH is not set`** with
`mac80211` **built-in** (`=y`), so the Morse HaLow phy advertises
IBSS/managed/AP/monitor but **no mesh point** — and a module swap / Morse's
mac80211 backport can't override a built-in stack. The "mesh point" you see in
`iw list` is the *AIC8800's* phy, not HaLow. Real 802.11s over HaLow therefore
needs a **kernel rebuild** (IBSS/ad-hoc would carry IP between nodes without
one, but Prudent already meshes at L3, so we went for genuine 802.11s).

`kernel/` makes this reproducible — same discipline as `morse/`:
```bash
./kernel/build-mesh-kernel.sh      # clone @ PINNED commit, baseline+mesh.config, bindeb-pkg (~2h)
./kernel/install-mesh-kernel.sh ~  # dpkg -i image+headers; new boot entry, stock kept as fallback
# reboot; then rebuild morse against the new kernel (vermagic changed)
```
- **Build once, install on every node** (identical hw) — copy the `.deb`s, don't rebuild.
- **Pin the commit, not the branch** (`pins.env KERNEL_REF`): the rolling
  `rkr4.1` branch advanced **6.1.43 → 6.1.84** between the factory image and our
  build — a branch ref would silently drift. `config-rk3528-bookworm.baseline`
  is the captured config of record; `mesh.config` holds the deltas (enable mesh,
  **and disable the Mali GPU** — the Bifrost `mali.ko` fails modpost on 6.1.84
  with a DMA_BUF-namespace import error, collateral of the version drift; a
  headless mesh node needs no GPU).
- The new kernel is `6.1.84-mesh`, **distinct** from stock `6.1.43-26-rk2312`,
  so the working kernel remains a u-boot fallback entry (serial-console recoverable).
- The `.deb`s are build artifacts (gitignored, like the daemon binary + OS image).

## Phases 2–5 (config templates staged here)

2. `prudent-meshd` systemd service — `systemd/*.service` + provisioning (done).
3. 802.11s HaLow mesh — after the mesh kernel is in, bring up `mesh0` via
   `wireless/wpa_supplicant_s1g-mesh.conf` (mode=5) + `halow-mesh-up.sh`, then
   pair + validate Stage 1-2 over HaLow (overlay `ping6`, Ethernet unplugged).
   *Set the S1G channel/op_class before TX — both nodes must match.*
4. Liahona AP on the AIC8800 — `wireless/hostapd-liahona.conf` (`wlan0`,
   WPA3-SAE; driver already loaded).
5. NAT gateway — `firewall/nftables.conf` (masquerade Liahona → uplink;
   allows QUIC/16384 + ICMPv6). Set `WAN`/`LAN` iface names to the node's.

## Subtree layout

```
debian/
├── pins.env                      driver/firmware/tool revs (all public GitHub)
├── deploy.sh                     push binary + configs + units over SSH
├── apply-pcie-rail-fix.sh        on-node: GW16167 PCIe-slot rail always-on
├── prudent-firstboot.sh          on-node first-boot provisioning + templating
├── systemd/                      prudent-meshd.service, prudent-firstboot.service
├── overlays/                     rock-2a-enable-pcie-rail-always-on.dts
├── morse/                        build-morse-driver.sh, install-firmware.sh,
│                                 build-s1g-tools.sh
├── kernel/                       build-mesh-kernel.sh, install-mesh-kernel.sh,
│                                 mesh.config, config-rk3528-bookworm.baseline
├── wireless/                     wpa_supplicant_s1g-mesh.conf, hostapd-liahona.conf,
│                                 halow-mesh-up.sh
└── firewall/                     nftables.conf
```

## Status (2026-06)

- ✅ Phase 0 — platform up on Radxa Debian; **both radios enumerate on USB**
  (GW16167 HaLow stable at boot with the rail fix; AIC8800/Liahona OOB).
- ✅ Phase 1 — `morse_driver` built + loaded on **board B (192.168.1.40)**;
  MM8108 firmware + BCF load, HaLow netdev `wlan1` (Morse OUI `0c:bf:74`) up.
  Scripts corrected for the vendor flag + mm8108/BCF install. Node A (.37)
  pending (needs key/access setup + the same build).
- 🔨 Mesh kernel — `kernel/` build scripts + pinned source landed; `6.1.84-mesh`
  building on board B (one-time, then the `.deb` installs on both nodes).
- ⏳ Phase 3 — gated on the mesh kernel booting + `iw list` showing mesh point,
  then `mesh0` bring-up + Stage 1-2 validation over HaLow.
- 📝 Phases 4–5 config templates staged (`wireless/`, `firewall/`).
