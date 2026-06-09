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
the systemd units over SSH:
```bash
./deploy.sh --target radxa@<ip> --serial PM-HW-0001 \
    --network-gid <hex10> --mesh-psk-file ../mesh.psk
```
First boot runs `prudent-firstboot.service` (`prudent-firstboot.sh`):
keys, stub site-root, empty bootstrap, hostname, and the per-node mesh ULA
(recorded to `/etc/prudent-mesh/mesh.env`). `prudent-meshd.service` then
opens `prdt0` at the `/48` (MTU 1280). Pair over the HaLow mesh with
`../pair-nodes.sh --iface mesh0 --restart-cmd 'systemctl restart prudent-meshd'`.

## Phase 1 — `morse_driver` build (resume here)

Gateworks confirms there is **no prebuilt driver package** for generic
Debian/Ubuntu/Armbian (no `.deb`/DKMS/apt/precompiled `.ko`) — build from
source. All sources are **public on GitHub** (no portal/EULA, firmware
included); exact revs pinned in `pins.env`. The build is scripted — run on
the node, in order:

```bash
# 1. driver (Gateworks fork — GW16167-correct config; clones WITH submodules)
./morse/build-morse-driver.sh
# 2. firmware (public binaries → /lib/firmware/morse via the repo Makefile)
./morse/install-firmware.sh
# 3. s1g userspace tools (wpa_supplicant_s1g + hostapd_s1g + morse_cli)
./morse/build-s1g-tools.sh
# 4. load + verify
sudo modprobe morse_usb
iw phy            # expect a sub-1 GHz (S1G) phy
dmesg | grep -i morse
```

Key facts behind the scripts (from the Gateworks GW16167 wiki):
- **Driver:** `Gateworks/morse_driver` @ `1.16.4-gateworks` — the GW16167
  fork, **not** bare `MorseMicro/morse_driver`. Native aarch64 USB build
  against the BSP headers (`/lib/modules/$(uname -r)/build`, present). The
  first manual attempt failed on `mmrc-submodule/src/core/mmrc.h` from a
  `--depth 1` clone without submodules; the script uses `--recurse-submodules`.
- **Firmware:** `MorseMicro/morse-firmware` @ `1.16` — public prebuilt
  binaries (`mm8108b2-rl.bin` + BCFs); the repo Makefile installs them to
  `/lib/firmware/morse` (= `MORSE_FW_DIR`). No portal. *Confirm the GW16167
  board-config (BCF) is the right one for TX power/antenna/region.*
- **s1g tools:** `MorseMicro/hostap` @ `1.16.4` (→ `wpa_supplicant_s1g`,
  `hostapd_s1g`) + `MorseMicro/morse_cli` @ `1.16.4`. The hostap fork uses
  Morse s1g defconfigs — finish that build per its README on first run.

## Phases 2–5 (config templates staged here)

2. `prudent-meshd` systemd service — `systemd/*.service` + provisioning (done).
3. 802.11s HaLow mesh — `wireless/wpa_supplicant_s1g-mesh.conf` (mesh point +
   SAE; PSK templated by firstboot), brought up by `wireless/halow-mesh-up.sh`
   (creates `mesh0`, assigns the mesh ULA from `mesh.env`). Then pair +
   validate Stage 1-2 over HaLow (overlay `ping6`, Ethernet unplugged).
   *Set the S1G channel/op_class in the conf before TX — both nodes must match.*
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
├── wireless/                     wpa_supplicant_s1g-mesh.conf, hostapd-liahona.conf,
│                                 halow-mesh-up.sh
└── firewall/                     nftables.conf
```

## Status (2026-06)

- ✅ Phase 0 — platform up on Radxa Debian; **both radios enumerate on USB**
  (GW16167 HaLow stable at boot with the rail fix; AIC8800/Liahona OOB).
- ⏳ Phase 1 — build scripts + pinned sources staged (`morse/`, `pins.env`);
  the build/load/verify-S1G loop runs on the node when boards are reachable.
- 📝 Phases 3–5 config templates staged (`wireless/`, `firewall/`) — applied
  during their phases once the HaLow phy is up.
