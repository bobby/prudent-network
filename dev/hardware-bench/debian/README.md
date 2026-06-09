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
sudo ./apply-pcie-rail-fix.sh   # (run on the node; then reboot)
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
`../pair-nodes.sh --iface mesh0 --restart-cmd 'systemctl restart prudent-meshd'`
(once `pair-nodes.sh` gains `--restart-cmd`).

## Phase 1 — `morse_driver` build (resume here)

Kernel headers are present (`/lib/modules/$(uname -r)/build`,
`linux-headers-radxa-rk3528`), plus `gcc`/`make`/`git`. Build **natively**
on the node (no cross-compile), for **USB**:

```bash
# IMPORTANT: clone WITH submodules — the build needs mmrc-submodule
git clone --recurse-submodules https://github.com/MorseMicro/morse_driver.git
cd morse_driver
make KERNEL_SRC=/lib/modules/$(uname -r)/build \
     CONFIG_WLAN_VENDOR_MORSE=m CONFIG_MORSE_USB=y CONFIG_MORSE_USER_ACCESS=y -j"$(nproc)"
```
(First attempt failed with `mmrc-submodule/src/core/mmrc.h: No such file`
because of a `--depth 1` clone without submodules — the fix is
`--recurse-submodules` / `git submodule update --init --recursive`.)

Still TODO for Phase 1:
- **Firmware is NOT in the driver repo** (only the loader `firmware.c`,
  which reads from `MORSE_FW_DIR`). Source the **MM8108 firmware blobs**
  (`bcf_*.bin`, `fmac…`) from Morse Micro's release/portal **or** extract
  them from Gateworks' `gw-openwrt-packages` `mm8108-firmware` package, and
  drop them in `MORSE_FW_DIR` (grep `firmware.c`/`firmware.h` for the exact
  path; commonly `/lib/firmware/morse`).
- Install + load: `insmod` the dot11ah shim then `morse_usb`; verify `iw
  phy` shows a **sub-1 GHz (S1G)** phy and `dmesg` shows MM8108 registering.
- Grab the **s1g userspace tools** (`wpa_supplicant_s1g`, `hostapd_s1g`,
  `morse_cli`) from the Morse release / Gateworks feed for Phase 3.

## Phases 2–5

2. `prudent-meshd` systemd service (done — units + provisioning here).
3. 802.11s HaLow mesh via `wpa_supplicant_s1g`; pair + validate Stage 1-2
   over HaLow (overlay `ping6`, Ethernet unplugged).
4. Liahona AP on the AIC8800 (`hostapd`) — driver already loaded.
5. NAT gateway (`nftables` masquerade `prudent → wan`).

## Status (2026-06)

- ✅ Phase 0 — platform up on Radxa Debian; **both radios enumerate on USB**
  (GW16167 HaLow stable at boot with the rail fix; AIC8800/Liahona OOB).
- ⏳ Phase 1 — `morse_driver` build in progress (needs submodules +
  firmware, above).
