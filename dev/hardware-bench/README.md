# Prudent Mesh — H1 hardware bench (`dev/hardware-bench/`)

Stand up a two-node Prudent Mesh on **2× Radxa ROCK 2A** (RK3528A,
aarch64) over **WiFi HaLow** (Gateworks **GW16167 / MM8108**, USB 2.0),
plus phone access via an on-board WiFi AP and an Ethernet internet
gateway. This is the Demo-3 H1 hardware bench anticipated by ADR-0068 /
ADR-0072.

The target topology:

```
[Phone] --WiFi(Liahona AP)--> [ROCK 2A "A"] --Prudent Mesh over HaLow 802.11s--> [ROCK 2A "B"] --WiFi--> [Phone]
                                    |
                              eth0 --> internet (NAT gateway)
```

This pipeline is adapted from `../../../glassfire/mesh/image/` (the
prior OpenWrt/RK3528 work). The brain is the same — only `sylvanfd`
became `prudent-meshd`, and the addressing/trust/bootstrap shapes follow
Prudent's specs.

## Layer model (what's Prudent vs. host networking)

| Layer | Owner | Status |
|---|---|---|
| 0. HaLow IP link (802.11s mesh + WPA3-SAE on the MM8108) | OpenWrt host (`/etc/config/wireless`) | needs Stage-3 driver |
| 1. `prudent-meshd` over that link (TOFU peering, derived-IPv6 TUN `prdt0`, `ping6`) | **Prudent** | ✅ built + cross-compiled |
| 2. Phone access (Liahona WiFi AP → router services / gateway) | OpenWrt host (hostapd + firewall) | config written |
| 3. Ethernet internet gateway (NAT) | OpenWrt host (firewall `wan` masq) | config written |

> **Known limitation (Layer 2).** `prudent-meshd` routes on per-member
> IIDs (Yggdrasil-class), **not** downstream prefixes. So phone↔router
> and phone↔internet-gateway work; **phone-A↔phone-B *across* the mesh
> does not** in v1 (would need prefix routing — ADR-0047). Sequence the
> bench router-to-router first.

## Status of Phase 0 (build/tooling — done on the Mac)

- ✅ `prudent-meshd` bench subcommands `node-info` / `gen-bootstrap` /
  `gen-stub-site-root` (TOFU two-node provisioning). 4 unit tests + full
  CLI chain verified.
- ✅ Two-node TOFU peering proven over loopback (`production_peer_connected_total ≥ 1`).
- ✅ Cross-compiles to `aarch64-unknown-linux-musl` (statically linked) via
  `cargo-zigbuild`. The TUN crate was swapped `tappers → tun-rs` to fix a
  musl blocker — **ADR-0073**.
- ✅ OpenWrt rootfs overlay + build/flash/pair scripts (this directory).

## Prerequisites (build host = your Mac)

- `cargo-zigbuild` + `zig` (host cross-compile), `docker` (ImageBuilder +
  image seeding), the `aarch64-unknown-linux-musl` rustup target
  (`rustup target add aarch64-unknown-linux-musl`).
- **Disk:** an ImageBuilder run needs a few GB; a `--from-source` build
  (Stage 3+) needs **~20–30 GB free**. As of this writing the build
  host's disk is ~99% full — free space before the from-source build.
- Hardware (Stages 3+): 2× GW16167 + 2× HaLow antennas + USB-A↔M.2-E-key
  break-out (GW16167 is USB 2.0 — plug into any ROCK 2A USB 2.0 port;
  this avoids the PCIe-FPC/USB-OTG multiplex issue entirely).

## Bench stages

### Stage 1–2 — boot + Ethernet TOFU peering (no HaLow driver needed)

```bash
cd dev/hardware-bench
./build-image.sh                          # ImageBuilder fast path
# Keep the PSK out of argv / shell history (see "Security posture" below).
printf '%s' 'bench-psk' > mesh.psk && chmod 0600 mesh.psk
# Node A
./flash-device.sh --media=microsd --device=/dev/diskN \
    --serial=PM-HW-0001 --network-gid=cafebabe11 --mesh-psk-file=./mesh.psk
# Node B — SAME --network-gid
./flash-device.sh --media=microsd --device=/dev/diskN \
    --serial=PM-HW-0002 --network-gid=cafebabe11 --mesh-psk-file=./mesh.psk
```

Each node boots with a deterministic **bench-link ULA** on `eth0`:
`fdab:cdef:1234:ffff::N`, where `N` is the serial's trailing number
(PM-HW-0001 → `::1`, PM-HW-0002 → `::2`; set at first boot by
`99-prudent-firstboot`). This is pure IPv6 and needs **no DHCP/RA** — it's
both how the nodes peer (QUIC/16384) and how you SSH them. The shipped
firewall opens SSH + QUIC for this link via two **LAB-ONLY** rules
(`Bench-SSH-WAN`, `Bench-Prudent-QUIC-WAN` — see "Security posture").

> **Why not just DHCP on your LAN?** `eth0` *is* a DHCP client (for the
> Stage-6 gateway role), but (a) the `wan` zone rejects inbound SSH/QUIC by
> default, and (b) `pair-nodes.sh` needs a **scope-global IPv6** on the
> peering iface, which an IPv4-only LAN won't provide — and dialing an IPv4
> peer from the daemon's `[::]` endpoint is a quinn dual-stack gamble. The
> static ULA sidesteps all three: deterministic, scope-global, pure IPv6.

Put **both nodes *and* your Mac on one L2 segment** — a small unmanaged
Ethernet switch. (A single-port USB/Thunderbolt adapter reaches only one
node at a time, which isn't enough: `pair-nodes.sh` SSHes both nodes and
the nodes must reach each other.) Give the Mac an address in the same /64,
then pair + verify over the ULA:

```bash
# On the Mac (replace en7 with your Ethernet iface):
sudo ifconfig en7 inet6 add fdab:cdef:1234:ffff::100/64
ping6 -c2 fdab:cdef:1234:ffff::1     # node A reachable? (add %en7 if needed)
ping6 -c2 fdab:cdef:1234:ffff::2     # node B reachable?

# Pair over the bench link. pair-nodes.sh reads each node's scope-global
# IPv6 on eth0 (the ULA) and writes it into the other's bootstrap.cbor:
./pair-nodes.sh --gid cafebabe11 --iface eth0 \
    --node root@fdab:cdef:1234:ffff::1 \
    --node root@fdab:cdef:1234:ffff::2

# Verify peering + overlay ping:
ssh root@fdab:cdef:1234:ffff::1 'prudent-meshd stats --socket /var/run/prudent-meshd.sock get production_peer_connected_total'
ssh root@fdab:cdef:1234:ffff::2 'ip -6 addr show prdt0'        # note B's prdt0 addr
ssh root@fdab:cdef:1234:ffff::1 'ping6 -c5 <peer-prdt0-addr>'
```

Pass = both report `production_peer_connected_total ≥ 1` and `ping6`
across `prdt0` is 0% loss.

### Stage 3 — HaLow driver (the crux; needs `--from-source`)

The MM8108 driver is **open-source** (`github.com/MorseMicro/morse_driver`,
builds `morse.ko` + `dot11ah.ko`, kernel-6.6-tested) — unlike glassfire,
which never resolved it. But it needs **mac80211 S1G patches** that
OpenWrt ImageBuilder can't apply (it ships a prebuilt `kmod-mac80211`).
So Stages 3–5 require a from-source OpenWrt build:

1. Pin `MORSE_DRIVER_REV` (and reconcile the mac80211 patch set from the
   Morse Micro OpenWrt fork) in `pins.env`.
2. Clone OpenWrt `@ $OPENWRT_REV`, add the `morsemicro-mm8108` package
   (`openwrt/package/morsemicro-mm8108/`) + Morse's mac80211 patches,
   select `kmod-morsemicro-mm8108`, `make`.
3. Attach the GW16167 via the USB-A break-out; verify
   `dmesg | grep -iE 'morse|halow'`, `iw dev` shows a sub-1GHz phy.

### Stage 4–5 — 802.11s HaLow mesh + Prudent over HaLow

`/etc/config/wireless` already configures `radio0` as an 802.11s mesh
point + WPA3-SAE. Reconcile the exact UCI knobs against Morse Micro's
docs at Stage 4. Then re-pair over the mesh link:

```bash
./pair-nodes.sh --gid cafebabe11 --iface mesh0 --node root@<ip-1> --node root@<ip-2>
# Sever Ethernet on both, confirm ping6 over prdt0 still works → it's over HaLow.
```

### Stage 6 — gateway + phone AP

`/etc/config/firewall` masquerades `prudent → wan`, so a phone on the
`Prudent-Bench` Liahona AP reaches the internet through whichever node
has Ethernet. (Phone-to-phone across the mesh: see the Layer-2 limitation
above.)

### Measuring the encapsulation tax (`bench-throughput.sh`)

Once peered + overlay `ping6` works, quantify what the
IPv6/UDP/QUIC/encapsulated-IPv6 data path costs vs. the bare underlay
link it rides on:

```bash
# Over the HaLow underlay (Stage 5); use --iface eth0 for the Ethernet leg.
./bench-throughput.sh --gid cafebabe11 --iface mesh0 \
    --node root@<ip-1> --node root@<ip-2> --install
```

Runs `iperf3` (TCP + UDP) and `ping6` against B's **prdt0 overlay** addr
(through Prudent) and B's **underlay** addr on `mesh0`/`eth0` (the bare
link), and prints a side-by-side table with the overlay/underlay ratio.
Client on A, server on B (both must be mesh members for the overlay leg).
UDP payload is pinned to 1232 B on both legs so the comparison isolates
encap cost from datagram size (overlay MTU is 1280, `tun/kernel.rs`).

Expectation: byte overhead alone is ~78 B/packet (≈ WireGuard), so on a
CPU-unconstrained link the TCP ratio should be >~0.9. On HaLow the radio
dominates by 100–1000×, so the overlay column should track the underlay
closely — a much lower ratio points at the userspace datapath / GSO-off
path. See **`decisions/ADR-0079`** for the analysis of that ceiling and
whether a kernel-side (WireGuard-style) data path is on the roadmap
(short version: deferred, measurement-gated, eBPF/XDP is the escape hatch
— not an in-kernel-QUIC rewrite).

### batman-adv head-to-head (`bench-batman.sh`)

Capture real numbers for the **prudent-mesh ⇄ batman-adv** comparison on
the *same* radio. batman-adv is a stock L2 kernel-module mesh, so it runs
on these boards over the same physical iface prudent's QUIC underlay
rides on:

```bash
# batman-adv over the same HaLow radio, then compare to the prudent run.
./bench-batman.sh --iface mesh0 \
    --node root@<ip-1> --node root@<ip-2> --install
```

It brings up `bat0` on both nodes, waits for the OGM path, then runs the
**identical** iperf3/ping6 legs (`bench-lib.sh`) against B's `bat0` and B's
bare underlay. Output is a `underlay | batman | ratio` table.

**How to read the head-to-head.** The **underlay column is the common
denominator** — both scripts measure it with byte-identical code. So run
both on the same link and compare each protocol's *overlay/underlay
ratio*: `bench-throughput.sh` gives prudent's ratio, `bench-batman.sh`
gives batman's. Compare the ratios, not the raw Mbit/s across runs (radio
conditions drift).

Scope + caveats (don't over-claim from these numbers):

- **Single-hop datapath A/B** (2 nodes). It measures per-packet datapath
  cost + constant control overhead — **not** the multi-hop routing-protocol
  differences (batman OGM broadcast O(N) vs prudent tree-routing +
  PinSketch/Negentropy anti-entropy, path selection under churn). Those
  need a 3+ node topology; future work.
- **L2 vs L3.** batman-adv is L2; the prudent overlay is L3. Both ride the
  same underlay here, so the per-hop datapath is the honest comparison. On
  `--iface mesh0` batman rides *on top of* the 802.11s L2 (mesh-on-mesh); a
  "batman owns routing" test would need the radio in IBSS/ad-hoc mode.
- **prudent-meshd is stopped** on both nodes for the batman leg (unless
  `--no-stop-prudent`) so the stacks don't share the radio; restarted on
  teardown. Teardown always runs (`trap`); `--keep` leaves `bat0` up.
- **Requires** `batctl` + a kernel with `CONFIG_BATMAN_ADV=m` on both
  nodes. The custom Armbian mesh kernel (built for `CONFIG_MAC80211_MESH`)
  must also enable `CONFIG_BATMAN_ADV` — check `modprobe batman-adv` before
  the bench, and add it to the kernel config if missing.
- **Safety:** the script refuses to enslave the interface the SSH session
  itself rides on (that would drop your control channel); override with
  `--force` only if you're certain management is on a different iface.

## Files

```
build-image.sh        host zigbuild prudent-meshd → musl, then ImageBuilder
flash-device.sh       per-device manifest → seed → dd (microSD) / rkdeveloptool (eMMC)
pair-nodes.sh         post-boot TOFU pairing over SSH (thumbprint exchange)
bench-throughput.sh   prudent overlay-vs-underlay iperf3/ping6 encap-tax (ADR-0079)
bench-batman.sh       batman-adv-vs-underlay iperf3/ping6 (head-to-head A/B)
bench-batman-l2.sh    prudent-l2 (ADR-0084) over batman-adv two-node bring-up + group-decrypt check
BENCH-L2.md           runbook for bench-batman-l2.sh (Gate V6)
bench-lib.sh          shared measurement core, sourced by both bench scripts
pins.env              OpenWrt 25.12.2 rockchip + Morse driver pins
provisioning/
  gen-device-manifest.sh   device.toml (serial, network_gid, mesh/liahona PSK)
  seed-firstboot.sh        loopback-inject device.toml into the rootfs
openwrt/
  files/etc/config/{network,wireless,firewall}   UCI: mesh + AP + NAT gateway
  files/etc/init.d/prudent-meshd                 procd service
  files/etc/prudent-mesh/config.toml             daemon config (TOFU, kernel TUN)
  files/etc/uci-defaults/99-prudent-firstboot    on-device keygen + provisioning
  package/morsemicro-mm8108/Makefile             HaLow kmod (from-source path)
```

## Provisioning flow (how a node comes up)

1. `flash-device.sh` writes `device.toml` (serial, `network_gid`, PSKs)
   and seeds it into the image.
2. First boot: `99-prudent-firstboot` runs `prudent-meshd genkey`,
   `gen-stub-site-root` (TOFU requires a decodable site root — ADR-0068
   §4), `gen-bootstrap` (network_gid, **zero peers**), patches the
   wireless PSKs + hostname, starts the daemon.
3. `pair-nodes.sh` (from the Mac) reads each node's `node-info`
   thumbprint + reachable IPv6 and rewrites the other node's
   `bootstrap.cbor`, then restarts — establishing TOFU peering.

See **ADR-0072** (daemon track) and **ADR-0073** (TUN crate swap).

## Security posture (this is a lab bench, not a deployment topology)

This pipeline is for the H1 hardware bench on an isolated lab network.
Two deliberate trade-offs make it convenient but **must not** be carried
into any real deployment:

- **Open root SSH.** `pair-nodes.sh` and the runbook drive each node as
  `root@<ip>` over Dropbear, the `prudent-meshd` daemon runs as `root`
  (it needs `CAP_NET_ADMIN` to open the kernel TUN), and the image ships
  no enforced root password / key step. That is a fully-open root SSH
  surface. Acceptable only on an air-gapped bench; before this topology
  goes anywhere else, set a root password or install authorized keys and
  disable password login in the Dropbear UCI.
- **TOFU trust, no admission control plane.** The daemon is built
  *without* the `admission-trust` feature → `TrustMode::TofuOpen`. The
  stub `site-root.cbor` satisfies the ADR-0068 §4 required-decodable-file
  invariant but is never a real trust anchor. There is no revocation, no
  credential expiry, no federation — peers are trusted on first sight.
- **PSK handling.** Prefer the `--mesh-psk-file` / `--liahona-psk-file`
  flags on `flash-device.sh` / `gen-device-manifest.sh`: the PSK is read
  from a file and forwarded as a *path*, so it never lands in argv (where
  it would leak via `ps`, `/proc/<pid>/cmdline`, and shell history). The
  `--mesh-psk` argv forms remain for single-user lab hosts only. The
  on-device `device.toml` is written `0600`.
