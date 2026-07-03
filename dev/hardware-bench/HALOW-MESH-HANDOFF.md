# H1 HaLow bench — field-session handoff

## STATUS 2026-06-29: ✅ ANTENNA RESOLVED — WORKING MESH; gateway hot-reload + IPv4-over-mesh landed

**The antenna blocker is CLOSED.** The corrected SMA-male antenna (W1063M-class,
resolving the RP-SMA↔SMA polarity mismatch diagnosed 2026-06-24) brings the S1G link
to working quality — no more ~70–80 dB excess loss / open center conductor. With it
mated, the **2026-06-28 session proved the full gateway path end-to-end over real
HaLow**: Mac (client on board A's open "Liahona" AP) → board A → 802.11s HaLow → board B
(gateway) → iPhone Personal Hotspot → IPv6 internet, `ping6` 6/6 0% loss with real
`hlim` decrement, and board A's `forwarding_forward_total` climbed past 22k. The mesh
RF is no longer a blocker; latency is now link-normal, not multi-second. (Frontier
fiber has NO native IPv6, so the upstream uplink in that run was the iPhone's carrier
IPv6 — the mesh itself is fine.)

**Root-cause fix that made gateway selection work (2026-06-28, commit `5f5470d`):**
`emit_peer_advertisement` was deriving the advertised `node_address` with a placeholder
all-zero GID, so a non-gateway node's `direct_gateway_ipv6()` never matched the
gateway's real cert-derived address → every gateway was filtered out → internet-bound
traffic silently dropped. Fixed via `TreeRunner::set_network_gid` from
`endpoint.network_gid()`. Two-daemon regression test added (`runtime_ping6.rs`).

**New this session (2026-06-29), code-complete + all SW lanes green + reflashed:**
- **Gateway hot-reload via SIGHUP — no daemon restart.** `prudent-netmgr` now
  `systemctl reload prudent-meshd` (SIGHUP) instead of `restart` when an uplink
  comes/goes; the daemon swaps its gateway role on the live `DirectPeersNextHopTable`
  (`Arc<AtomicBool>`) + re-advertises, with **no QUIC teardown / no mesh re-convergence**.
  New counter `gateway_reload_applied_total`. ADR-0077 refinement marked adopted.
- **IPv4-from-iPhone across the IPv6-only mesh** (DNS64 + gateway NAT64 + iOS 464XLAT/
  CLAT, no IPv4 on the wire). Liahona RDNSS → the board's own DNS64; `prudent-dns64`
  (unbound) now runs **per-node** (boot-enabled, forwards to public v6 resolvers) so the
  ingress board synthesises even as a non-gateway; tayga stays gateway-only;
  `64:ff9b::/96 dev nat64` route already present.
- **GitHub #19 closed:** the gateway counters (incl. `gateway_reload_applied_total`) are
  now readable on the stats UDS via `get <name>` (were format-only before).

**This session's reflash + bring-up observations (2026-06-29):**
- Both cards reflashed from freshly regenerated `seed-pair.sh` images (new musl binary +
  updated units/configs; `prudent-dns64` boot-enabled; `ExecReload=kill -HUP`).
- **Board B booted zero-touch correctly:** `prudent-meshd` active (PID 1385), `prdt0` up
  with the right `fd9c:509b:4592::/48` overlay, `gateway = false`, Ethernet unplugged —
  exactly the right pre-test state.
- **GW16167 did NOT enumerate on board B this boot** (LED off; `lsusb` shows only the
  AIC8800; no morse USB device) despite the PCIe-rail-always-on overlay being active
  (`user_overlays=rk3528-rock-2a-enable-pcie-alwayson` confirmed). Diagnosed as the
  **physical loose-pigtail / unseated-M.2 symptom** (jostled during card-swapping), NOT a
  software regression. **Action: power down board B, reseat the GW16167 M.2 card + its USB
  pigtail, confirm the GW16167 LED lights, then re-check.** A clean `systemctl reboot`
  alone did not bring it back (card had no power).
- **GW16167 reseat → mesh up:** after reseating the M.2/USB pigtail the GW16167 enumerated
  (`325b:8100`), HaLow mesh came up (`mesh plink: ESTAB`, **signal −3 dBm** with the new
  antenna), and `prudent-meshd` peered with board A (`bootstrap_loop: all bootstrap peers
  connected connected=1`). Mesh fully working.
- **✅ Gateway hot-reload VALIDATED on hardware.** Drove the SIGHUP path on board B: set
  `gateway=true` in config + `systemctl reload prudent-meshd` (and back to false). The
  daemon **held PID 1235 through every reload** — gateway role flips with no process
  restart, no QUIC teardown, no mesh re-convergence (ADR-0077). The pure-IPv6 / IPv4
  egress demos remain gated on a working uplink (see the GMAC bug below).

### ✅ Ethernet (`end1`) RESOLVED 2026-06-30 — it was OUR PCIe overlay starving the GMAC TX clock

**Symptom:** link autonegotiates 1 Gbps/full, `end1` *receives* LAN traffic fine, but
**nothing it transmits is acted on** — DHCP `DISCOVER` gets no `OFFER`, ARP to the gateway
stays `INCOMPLETE`, a static IP can't reach `.1`. Classic **one-way TX**.

**Real root cause (NOT a kernel/DT-clock bug — earlier #7836 "missing mac_clk_rx/tx/speed"
theory was a red herring; those are benign warnings from the generic dwmac):** the
`rk3528-cru.h` clock `clk_gmac1_125m` (the RGMII GTXCLK, `clock_in_out = "output"`) was
sitting at **rate 0** while the PCIe controller was up. The board's **PCIe and GMAC1 share
the PPLL** — and *we* enabled PCIe ourselves. The `rk3528-rock-2a-enable-pcie-alwayson`
overlay (added so the GW16167 HaLow USB card in the M.2 slot keeps power) also set the PCIe
**controller** `status = "okay"`. But the slot is in USB mode (the GW16167 is a USB device,
`morse_usb`), so the PCIe LTSSM never links (`PCIe Link Fail ... failed to initialize
host`) — and bringing that pointless controller up grabs the PPLL and drives
`clk_gmac1_125m` to 0, killing TX (RX is PHY-clocked, so it survives). The base
`rk3528-rock-2a.dts` leaves PCIe disabled by default; only our overlay turned it on.

**Fix (DT-only, no kernel change):** stop enabling the PCIe controller — keep the rail
always-on + the USB mux for the GW16167, but leave PCIe at its `rk3528.dtsi` default
(disabled). New overlay **`rk3528-rock-2a-m2-usb-rail.dts`** supersedes the old
`enable-pcie-alwayson` one (it's the same minus the fatal PCIe-enable fragment). Wired into
`armbian-build.sh` + `customize-image.sh`.

**Verified live on board B (2026-06-30):** with the new overlay, `clk_gmac1_125m` = **125
MHz**, `end1` gets a real DHCP lease (`192.168.1.58`), the gateway is `REACHABLE` (ping 2
ms, 0% loss), the GW16167 HaLow still enumerates on USB, PCIe emits no link-fail, and the
802.11s mesh still reaches `ESTAB`. Fixes both boards (same image). The diagnostic clue —
"when PCIe is powered the Ethernet stops" — came from the operator's read of several RK3528
forum threads.

**Bonus hardening:** the PCIe-disable changed boot timing and tripped a pre-existing
`halow-mesh-up.sh` race where the morse iface transiently appears as `wlan0` (before the
AIC8800 settles) and the mesh came up on the wrong iface, then failed. `find_morse_if` now
skips `wlan0` (the AIC8800 slot) so it only ever picks the MAC-named `wlx<mac>` morse iface.

---

## STATUS 2026-06-23 (FINAL+): ✅ ZERO-TOUCH RE-FLASH VALIDATED

The whole stack is now baked into the image/seed pipeline — a fresh re-flash boots
DIRECTLY into a working mesh with NO post-boot manual steps. Validated end-to-end:
both cards flashed from `seed-pair.sh` output, powered on, and **self-assembled**
with zero SSH — all 6 services active (firstboot/timesync/halow-mesh/meshd/chrony/
wifi), morse autoloaded via modalias, GW16167 enumerated, clocks NTP-synced to <1 s,
802.11s S1G mesh `plink: ESTAB`, `prudent-meshd` peered via the baked cross-bootstrap
(`production_peer_connected=1`), and the overlay forwards bidirectionally
(`forwarding_local`/`forwarding_forward` climbing; direct HaLow ULA ping 0% loss;
prdt0 overlay ping delivers, multi-second RTT only because of the marginal antenna).
What's baked: `armbian-config/customize-image.sh` (morse.ko+dot11ah.ko built against
the image kernel, MM8108 firmware+BCF, wpa_supplicant_s1g+morse_cli, chrony+fake-hwclock,
country=US, PCIe overlay), the boot services (`prudent-halow-mesh.service`,
`prudent-timesync.service`), and `seed-pair.sh` (per-node keys + cross-peer bootstrap).
Remaining = antenna RF quality only (latency), a hardware item.

**ANTENNA ROOT CAUSE CONFIRMED (2026-06-24): RP-SMA↔SMA connector-polarity mismatch.**
Not impedance/band (MMCX/U.FL/SMA are all 50 Ω broadband). The ~70-80 dB excess loss
was an OPEN center conductor: the bought antenna is a Pulse **W1063 (RP-SMA)**, but the
Waveshare M.2 HAT has **standard SMA female** jacks — needs the **W1063M (tilt SMA male)**.
RP-SMA-male (socket) into SMA-female (socket) = socket-to-socket = open. Fix = W1063M, or
an RP-SMA-female↔SMA-male adapter as a stopgap on the existing W1063. Mated correctly,
expect RSSI ~-25…-50 dBm and overlay RTT in ms — no software change. Chain: GW16167 MMCX-F
→ MMCX-M-to-U.FL pigtail → HAT SMA-F → antenna.

---

## STATUS 2026-06-23 (FINAL): ✅ FULL STACK PROVEN END-TO-END OVER REAL HaLow

**The bench goal is achieved.** Overlay `ping6` across `prdt0` reaches the peer
**bidirectionally over real 802.11s WiFi HaLow** (40/40 = 0% loss in one run; 0–20%
on spaced runs), through the complete Prudent data path: kernel TUN → tree routing →
QUIC/TOFU → HaLow S1G. Every layer is validated:
- mesh-enabled Armbian kernel (`CONFIG_MAC80211_MESH`)
- GW16167/MM8108 HaLow: morse driver + firmware + BCF + PCIe-rail power
- 802.11s S1G mesh peering (`mesh plink: ESTAB`, 904.5 MHz/1 MHz) via `wpa_supplicant_s1g`
- `prudent-meshd` QUIC/TOFU pairing over the HaLow ULAs (`production_peer_connected_total`)
- **clock sync** (the non-obvious gate — see below) → tree root election + RootAnnouncement
  acceptance → bidirectional overlay forwarding (`forwarding_forward`/`forwarding_local`)

**Two non-obvious bugs were fixed to get here (after the wpa_supplicant_s1g build):**
1. **Clock skew silently blocks all routing.** RK3528 has no battery RTC and NTP can't
   reach servers over the Starlink hotspot, so clocks reset on reboot + drift; the two
   boards were ~65 s apart. RootAnnouncements have a tight freshness gate (cf. ±60 s
   Roughtime) so **every one was received-but-rejected** (`root_announcements_accepted`
   stuck at 0 while `..._received` climbed to 100s) → no tree → no forwarding.
   PeerAdvertisements DON'T gate on the clock so they sailed through and masked it.
   **FIXED durably (2026-06-23):** `debian/timesync/` — chrony tracking public NTP over
   the WiFi substrate (NTP/123 is open on BrownMobile) + symmetric-peering the other
   board over its static HaLow ULA (consensus if the internet blips) + `fake-hwclock`
   (cold boot starts near last-known, not the build epoch) + `prudent-timesync.service`
   ordering prudent-meshd AFTER the clock is stepped/synced. Install per board:
   `debian/timesync/install-timesync.sh` (auto-derives the peer ULA from mesh.env).
   Verified: both boards NTP-locked to <1 s; a deliberately injected +90 s skew was
   stepped back by chrony. (NB: `timedatectl`'s `NTPSynchronized` reads `no` now that
   chrony replaced systemd-timesyncd — use `chronyc tracking`, that's the truth.)
2. The data plane uses **unreliable QUIC datagrams** (no retransmit by design), so the
   marginal link's loss shows up as latency (multi-second, heavy queueing) rather than
   clean failure — packets all arrive, just slowly.

**Remaining issue is RF link quality (antenna), now a QUALITY follow-up, not a blocker.**
Signal is −93…−98 dBm and moving the boards from ~5 m to <1 m gained only ~5 dB (a working
antenna would gain ~20 dB over that 10× distance change) — proof the S1G antenna is barely
coupling (~70 dB fixed loss): U.FL unseated / wrong GW16167 port / a 2.4-5 GHz antenna
mismatched at 900 MHz. Replace/re-seat the 900 MHz S1G antenna to bring RTT from seconds
down to usable. Nothing in software changes.

---

## (historical) the software path that got us here
- `wpa_supplicant_s1g` built on both boards (the build blocker was a missing
  `libnl-route-3-dev` → `cannot find -lnl-route-3`; now in `install-build-prereqs.sh`).
- S1G mesh **peered**: both nodes `mesh plink: ESTAB` on 904.5 MHz / 1 MHz, each
  seeing the other's MAC. Config + bring-up are in `debian/wireless/`
  (`wpa_supplicant_s1g-mesh.conf`, `halow-mesh-up.sh`) — see the four MANDATORY
  config keys in the conf header (channel-not-frequency, quoted country,
  dtim_period=1, beacon_int=100).
- L3 over HaLow worked: ULA ping6 hit **0% loss / 22 ms avg** in a good window.
- `prudent-meshd` **paired over HaLow**: TOFU/QUIC connected,
  `production_peer_connected_total` incremented, `/48` overlay route on `prdt0`.

**THE REMAINING BLOCKER IS PHYSICAL RF, NOT SOFTWARE.** The link sits at
**-106…-107 dBm** (noise floor) even at ~5 m with antennas. TX is at full power
(`tx_max_power_mbm: 2200` = 22 dBm in dmesg), so ~80 dB of *excess* path loss vs
the ~-25 dBm expected at 22 dBm/5 m/904 MHz ⇒ the S1G antenna is effectively not
radiating: U.FL not seated / on the wrong GW16167 port / a 2.4-5 GHz antenna
mismatched at 900 MHz. The link flaps in and out (one window gave 0% loss; minutes
later 100% loss on a 64 B ping), and `prudent-meshd`'s QUIC connection therefore
keeps **timing out after ~35 s and reconnecting** — and big control frames
(RootAnnouncement ~2.4 KB; the daemon also logs `sendmsg EIO; halting segmentation
offload` because the morse UDP path rejects GSO) never get through, so the overlay
never converges (overlay ping6 = 100% loss while `production_peer_connected_total`
still ticks on the transient connects).

**Physical remediation (operator):** (1) re-seat the S1G antenna U.FL on the
correct GW16167 port; confirm it's a 900 MHz antenna, not 2.4/5 GHz. (2) Diagnostic:
put the two boards ~30 cm apart — if RSSI jumps to ~-50 dBm it was placement/range;
if it stays ~-100 it's the antenna/connector. (3) Re-run `halow-mesh-up.sh` on both,
confirm `iw dev <morse-if> station dump` shows a healthy signal (target < -75 dBm),
then re-pair with the steps below — the overlay should converge once the link is
solid. Nothing in software changes.

---

## (original) field handoff — building wpa_supplicant_s1g + S1G config

Everything below is the original "last step" handoff. It is now DONE (above); kept
for the hard-won values + the pairing recipe.

## Current board state (cable-free, over WiFi)

Two **Radxa ROCK 2A** boards, booted from the mesh-enabled Armbian image, on a
Starlink hotspot **SSID `BrownMobile`** (PSK in `dev/hardware-bench/wifi.psk`):

- **PM-HW-0001** — last seen `192.168.1.204`
- **PM-HW-0002** — last seen `192.168.1.20`
- IPs are **DHCP and churn** across reboots — rediscover by hostname/MAC
  (board MACs `88:00:44:00:00:ee` / `88:00:44:00:01:a4`). Sweep `192.168.1.0/24`,
  filter ARP to resolved entries, ssh-probe for `PM-HW-*`.
- **SSH: passphrase-less bench key** `~/.ssh/prudent_bench` (root). Use
  `-o IdentitiesOnly=yes -i ~/.ssh/prudent_bench`. (The Mac's `id_rsa` is
  passphrase-protected and useless to automation; the bench key is in both
  boards' `authorized_keys`.) Mac must be on BrownMobile, **VPN off**.

What's confirmed working on BOTH boards:
- Mesh kernel `6.1.115-vendor-rk35xx` (`CONFIG_MAC80211_MESH=y`), fast ~11 s boot.
- `prudent-meshd` active, `prdt0` overlay up (`fd9c:509b:4592:…/48`, MTU 1280).
- `wlan0` = AIC8800 on BrownMobile (management link).
- GW16167 HaLow enumerated (`325b:8100`), `morse` driver loaded (via USB
  modalias), firmware + BCF loaded, `phy` Morse present.
- `mesh0` interface created (mesh point) and **joined** 802.11s id `prudent-halow`.

## The remaining problem (precise)

`mesh0` is up + joined on both, but **0 peers**: each radio transmits beacons,
neither receives the other's (`iw … station dump` empty; morse_cli stats show
`DTIM beacons RX: 0`). Diagnosed with `morse_cli`:

- **Both chips ARE on the same S1G channel: 904.5 MHz, 1 MHz BW** (US S1G ch 5).
  Antennas attached, boards ~5 m apart, RF is fine (`RX total` nonzero, FCS-pass).
- **Root cause:** raw `iw mesh join freq 5180` set the mac80211 side to
  **ch36 / 20 MHz**, but the Morse chip runs the **1 MHz** S1G channel. The mesh
  beacons are framed for 20 MHz and radiated on a 1 MHz channel → undecodable.
  Raw `iw` cannot reconcile the dot11ah-translated mac80211 channel with the
  real S1G PHY channel. **`wpa_supplicant_s1g` is the supported tool that
  programs both consistently** — this is the fix.

## Finish it: build wpa_supplicant_s1g + configure S1G mesh

### Build (the current blocker)
On each board (deps already installed: `build-essential libnl-3-dev
libnl-genl-3-dev libssl-dev pkg-config libusb-1.0-0-dev`):
```
cd /root && git clone --depth 1 --branch 1.16.4 https://github.com/MorseMicro/hostap.git morse-hostap
cd morse-hostap/wpa_supplicant && cp defconfig .config && echo CONFIG_MESH=y >> .config
sed -i 's/-Werror//g' Makefile          # GCC-15 -Werror trips the fork's old code
CFLAGS=-Wno-error make wpa_supplicant    # <-- currently fails at LINK (R=2); investigate
```
GCC-15 gotchas already known: `-Werror=unterminated-string-initialization` in
`src/utils/morse.c` (country-code char[2]); fixed by removing `-Werror`. The
**outstanding blocker** is a *link* failure of the `wpa_supplicant` target —
get the undefined-reference list from `/tmp/wpa3.log` and add the missing
`CONFIG_*`/lib. (`wpa_passphrase_s1g` also fails to link — ignore it, we only
need `wpa_supplicant`.) morse_cli built fine with
`CONFIG_MORSE_TRANS_NL80211=1 C_INCLUDE_PATH=/usr/include/libusb-1.0 make`
(+ the `-Werror` sed) — it's at `/usr/local/sbin/morse_cli` on both boards.

### S1G mesh config (values derived from `src/utils/morse.c` US table)
Target the chip's current channel: **US, S1G channel 5 = 904.5 MHz, 1 MHz BW,
op_class 68** (global) / 1 (s1g). wpa_supplicant network-block keys (Morse fork):
`op_class`, `s1g_prim_chwidth` (0=1 MHz), `s1g_prim_1mhz_chan_index` (0), plus
`frequency=` (the HT-paired 5 GHz freq). Template:
`debian/wireless/wpa_supplicant_s1g-mesh.conf` (fill the S1G section). Open mesh
is fine for the test (`key_mgmt=NONE`, `mode=5`) — Prudent's TOFU layer is the
real security. Run on both: `wpa_supplicant_s1g -i mesh0 -c <conf> -D nl80211`,
then `iw dev mesh0 station dump` must show the peer.

### Then pair Prudent over HaLow
```
pair-nodes.sh --gid 9c509b4592 --iface mesh0 \
  --restart-cmd 'systemctl restart prudent-meshd' \
  --node root@<ip-0001> --node root@<ip-0002>
```
Gate = `production_peer_connected_total ≥ 1` and overlay `ping6` across `prdt0`
**over HaLow** (the mesh0 IPv6 ULAs `fdab:cdef:1234:ffff::1|2` are the peer
addresses, so traffic rides mesh0/HaLow, not wlan0/WiFi).

## Hard-won fixes from this session (do NOT relearn)

1. **NEVER auto-load `morse` at boot.** Putting `morse` in
   `/etc/modules-load.d/` loaded it before `wlan0` settled → renamed the AIC8800
   off `wlan0` (breaking `prudent-wifi`, hardcoded to wlan0) AND hung boot to
   ~5 min. It loads itself via USB modalias once the GW16167 enumerates — leave
   it. (We removed the file from both cards with macOS `debugfs` — see below.)
2. **PCIe-rail-always-on overlay** is required for the GW16167's USB power on
   Armbian, same as Radxa Debian. Armbian ships `rk3528-rock-2-enable-pcie`
   (byte-identical to Radxa's minus `regulator-always-on`). Built the always-on
   variant on-board (decompile dtbo, insert `regulator-always-on`, recompile,
   `overlays=rk3528-rock-2-enable-pcie-alwayson` in `/boot/armbianEnv.txt`).
   Saved: `armbian-config/overlays/rk3528-rock-2a-enable-pcie-alwayson.dts`.
   Bake this into the seed next time so it's active from first boot.
3. **BCF symlink bug:** `install-firmware.sh` used `find -type f`, which skips
   the symlinked `bcf_boardtype_*` files → driver probe fails `-2`. Fixed to
   `-xtype f` (committed). Without `bcf_boardtype_0807.bin` the GW16167 won't
   create a netdev.
4. **Regulatory:** the Morse chip defaults to country **AU**; the kernel reg is
   **US** → `ip link set mesh0 up` fails EPERM ("not consistent"). Fix is
   localized (doesn't touch wlan0): `echo 'options morse country=US' >
   /etc/modprobe.d/morse.conf` then reload morse. Persist this in the seed.
5. **WiFi durability (UNRESOLVED):** the AIC8800 link drops intermittently
   (Starlink blips) and `prudent-wifi.service` (one-shot `wpa_supplicant -B` +
   `dhcpcd -b`) doesn't reliably re-associate → both boards fall off the net and
   need a power-cycle. Harden it: supervised `wpa_supplicant` (`Restart=always`)
   + DHCP renewal, and find the AIC8800 iface by driver (not hardcoded `wlan0`).
6. **macOS ext4 surgery without mount:** macOS can't mount ext4, but
   `brew install e2fsprogs` gives `debugfs`/`e2fsck` that edit the raw partition
   directly. Use the **buffered** device `/dev/diskNsM` (NOT `/dev/rdiskNsM` —
   raw fails EINVAL on unaligned writes). `e2fsck -fy` first (replay journal),
   then `debugfs -w -R "rm <path>"`. Auto-detect the card by its
   `Linux Filesystem` partition (disk number changes each re-insert), and the
   card must be physically re-seated after a `diskutil eject`.
7. Build/flash pipeline fixes (already committed): ext4 preload into the
   OrbStack VM, and the `99mmdebstrap`/VPN-proxy poisoning — see
   `ARMBIAN-HANDOFF.md`.

## Repo artifacts
`armbian-build.sh`, `seed-armbian-image.sh` (+ WiFi-substrate layer),
`flash-image.sh`, `armbian-config/` (mesh-kernel extension + overlays),
`debian/morse/*` (incl. `install-build-prereqs.sh`), `debian/wireless/*`.
Nothing committed yet this session — review + land when ready.
