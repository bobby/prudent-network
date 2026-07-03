# Bench session — close out M1, M2, M5

One sitting, three exit gates (`hardware/DESIGN.md` §7.3):

| Milestone | Gate | Proof |
|-----------|------|-------|
| **M1** | 3-node multi-hop | chain A—B—C (no direct A↔C QUIC link): overlay `ping6` A↔C relays through B (`forwarding_forward_total` climbs on B); internet path works multi-hop |
| **M2** | **G2** ATAK | two EUDs on different nodes see each other's SA + exchange GeoChat, ATAK in default multicast config |
| **M5** | **G4** federation | a mesh client reaches a *peer-network* address through the federation carrier, gated by the scoped advert (never via the internet gateway) |

G3 (internet-gateway SIGHUP move) is already hardware-validated (2026-06-29);
a quick re-verify is listed as a stretch step.

Everything below assumes the Radxa-Debian bench (`debian/README.md`) with the
HaLow mesh working per `HALOW-MESH-HANDOFF.md` / `ARMBIAN-HANDOFF.md`.

---

## Hardware inventory (bring all of it)

- **3 mesh nodes** (2 validated ROCK 2A + the third board). Each: GW16167
  HaLow card seated (PCIe-rail fix applied — `debian/apply-pcie-rail-fix.sh`),
  on-board AIC8800 for the Liahona AP.
- **2 EUDs** with ATAK/iTAK in default multicast config (e.g. iPhone iTAK +
  tablet ATAK-CIV).
- **Peer-site host** for G4: the Mac (or any Linux box) + a **USB-Ethernet
  dongle** (the dedicated federation link into node C — do NOT reuse the
  internet-uplink Ethernet).
- Internet uplink for node A: Ethernet drop, or the iPhone-hotspot Wi-Fi STA
  path used on 2026-06-29.
- Serial probe (RPi pins 6/8/10 @ 1.5M) as rescue access.

Known footguns (all cost real time before):
- A loose HAT USB pigtail is indistinguishable from the power-cut symptom —
  **check the cable first**.
- Never power-cycle a board mid-fsck.
- NordVPN on the Mac kills board SSH sessions — disconnect it.
- ICMPv6 must be allowed in every firewall (`nftables.conf` already does);
  without it the overlay never forms neighbors.

---

## Phase 0 — prep at the desk (before the bench)

1. **Build the daemon** (TOFU bench build) and confirm it carries M5.1c:

   ```bash
   cargo zigbuild -p prudent-mesh --features daemon --bin prudent-meshd \
       --target aarch64-unknown-linux-musl --release
   ```

   Sanity: a config with `federated_prefixes = ["fd99:aabb::/32"]` must pass
   `prudent-meshd check-config`; one with `["fd99:aabb::1/32"]`
   (non-canonical) and one with `["2001:db8::/32"]` (non-ULA, ADR-0082) must
   each FAIL naming entry 0.

2. **Deploy to all three nodes** (per `debian/README.md`; the third board gets
   the same treatment as the first two):

   ```bash
   cd dev/hardware-bench/debian
   ./deploy.sh --target radxa@<ip> --serial PM-HW-000N \
       --network-gid <hex10> --mesh-psk-file ../mesh.psk
   ```

   deploy.sh pushes the binary, configs, **and the updated
   `prudent-netmgr.sh` + systemd units** — the netmgr must be the version
   with the `FED_*` federation arm (check:
   `ssh radxa@<ip> grep -c FED_IFACE /usr/local/sbin/prudent-netmgr.sh` ≥ 1).

3. Copy the updated `pair-nodes.sh` usage into your head: the bench chain is

   ```bash
   ./pair-nodes.sh --gid <hex10> --iface mesh0 --topology chain \
       --restart-cmd 'systemctl restart prudent-meshd' \
       --node radxa@<A> --node radxa@<B> --node radxa@<C>
   ```

4. Pre-stage the peer-site host (Mac): know the USB-Ethernet interface name
   (`networksetup -listallhardwareports`), and have these ready:

   ```bash
   # Mac side (peer-site host), iface = the USB dongle, e.g. en7:
   sudo ifconfig en7 inet6 fd99:aabb::1/64
   # return route to the mesh /48 via node C's federation address:
   sudo route add -inet6 fd<gid>::/48 fd99:aabb::2
   ```

   (Linux peer host equivalent: `ip -6 addr add fd99:aabb::1/64 dev eth1`,
   `ip -6 route add fd<gid>::/48 via fd99:aabb::2`.)

5. Per-node quick health after deploy: `prdt0` up at the `/48`, `mesh0` up,
   clock sane (`prudent-timesync`), and

   ```bash
   ssh radxa@<ip> 'prudent-meshd stats --socket /var/run/prudent-meshd.sock \
       get production_peer_connected_total'
   ```

   answers (even with 0) — proves daemon + stats socket alive.

---

## Phase 1 — M1: 3-node chain, multi-hop

Topology: `A — B — C` in pairing order. All three radios hear each other on
the bench; the **chain bootstrap** is what forces multi-hop (A and C hold no
direct QUIC link).

1. Pair:

   ```bash
   ./pair-nodes.sh --gid <hex10> --iface mesh0 --topology chain \
       --restart-cmd 'systemctl restart prudent-meshd' \
       --node radxa@<A> --node radxa@<B> --node radxa@<C>
   ```

2. Verify peer counts: A=1, B=2, C=1 (`production_peer_connected_total`).

3. **The M1 exit test** — from A, ping C's overlay address:

   ```bash
   # C's overlay addr: ssh radxa@<C> ip -6 addr show prdt0
   ssh radxa@<A> ping6 -c 20 <C-prdt0-addr>
   ```

   Pass: 0% loss AND B's `forwarding_forward_total` climbs by ~the packet
   count (before/after read on B). A↔C with no relay increment = the tree
   isn't carrying it — stop and debug before continuing.

4. **Internet multi-hop**: give A its uplink (Ethernet or STA). netmgr flips
   A to `gateway = true` (watch `gateway_reload_applied_total` on A). From
   **C** (two hops from the gateway):

   ```bash
   ssh radxa@<C> ping6 -c 5 2606:4700:4700::1111
   ```

   Pass: replies; A's `gateway_egress_total` climbs; B relays.

5. *(Optional, non-gating)* mDNS self-assembly smoke: set `mdns = true` on
   all three configs, wipe bootstraps to empty, restart, confirm full-mesh
   self-peering. Then RESTORE the chain via pair-nodes before Phase 2/3 (the
   chain is the topology the rest of the session assumes).

**M1 closes** when 3 + 4 pass.

---

## Phase 2 — M2 (G2): ATAK SA + chat across the mesh

The cot-gateway (`debian/cot-gateway/`) is per-node; `pair-nodes.sh` already
wired each node's `COT_PEERS` to the other two nodes' `prdt0` addresses
(app-level full fan-out; the chain carries A↔C CoT via B).

1. EUD-1 joins **A**'s Liahona AP; EUD-2 joins **C**'s Liahona AP. ATAK stays
   in default multicast config (SA `239.2.3.1:6969`, chat `224.10.10.1:17012`)
   — zero per-client setup is part of the gate.

2. Watch the gateways:

   ```bash
   ssh radxa@<A> journalctl -fu prudent-cot-gateway   # or COT_DASHBOARD=1
   ```

3. Pass criteria (**G2**):
   - EUD-1's position marker appears on EUD-2's map and vice versa (SA both
     directions, across two mesh hops);
   - a GeoChat message round-trips both directions;
   - cot-gateway journals show intercept→relay→re-inject counts moving on A
     and C, and relay traffic transiting B's overlay (B's
     `forwarding_forward_total` keeps climbing while SA beacons flow).

If SA appears one-directional: check `COT_MCAST_IFACE=wlan0` in
`/etc/prudent-mesh/cot-gateway.env` on both AP nodes (multicast must join the
Liahona-facing iface), and that UDP :6970 shows in `nft list ruleset` input
accept for `prdt0`.

**M2 closes** when all three pass.

---

## Phase 3 — M5 (G4): federation to a peer network

Node **C** becomes the federation carrier toward the peer site (the Mac on the
USB-Ethernet link). Node A stays the internet gateway — proving the two roles
are disjoint and traffic classifies per-prefix.

1. **Peer-site host** (Mac): bring up the link per Phase-0 step 4
   (`fd99:aabb::1/64` + return route to `fd<gid>::/48` via `fd99:aabb::2`).

2. **Node C** — add the federation stanza to `/etc/prudent-mesh/netmgr.env`
   (iface name per `ip link`; the USB dongle on the Radxa side is usually
   `enx…` — this is C's SECOND ethernet, not the uplink):

   ```bash
   FED_IFACE="enx..."               # link to the peer-site host
   FED_ADDR="fd99:aabb::2/64"       # C's address in the peer network
   FED_PREFIXES="fd99:aabb::/32"    # what C advertises it can reach
   FED_PROBE_ADDR="fd99:aabb::1"    # the Mac; unanswered probe withdraws
   ```

   Then `systemctl restart prudent-netmgr`. Within a tick (≤ 20 s + a probe):

   ```bash
   ssh radxa@<C> 'prudent-meshd stats --socket /var/run/prudent-meshd.sock \
       get federation_reload_applied_total'    # → 1
   grep federated_prefixes /etc/prudent-mesh/config.toml   # → ["fd99:aabb::/32"]
   ```

   and `federation_advertised_total` starts climbing on C (one per advert
   tick). **The daemon was NOT restarted** — same PID, peerings intact.

3. **Node A** (the internet gateway) — steer the peer prefix into the mesh
   (its uplink default would otherwise swallow it):

   ```bash
   # in A's netmgr.env:
   FED_REMOTE_PREFIXES="fd99:aabb::/32"
   ```

   `systemctl restart prudent-netmgr` on A. (B needs nothing: non-gateway
   `::/0 dev prdt0` already sends it into the mesh.)

4. **The G4 exit test** — from **B** (non-gateway, one hop from C):

   ```bash
   ssh radxa@<B> ping6 -c 10 fd99:aabb::1
   ```

   Pass: replies from the Mac, AND
   - B's `federation_selected_total` ≥ 1 (B chose C as carrier),
   - C's `federation_egress_total` climbs (C terminated the mesh path and
     the kernel route carried it across),
   - A's `gateway_egress_total` did **NOT** move for these packets (the
     federated prefix never leaked to the internet gateway — the M5 leak
     guard, observable).

   Then repeat from **A** (the internet gateway itself — this is what
   `FED_REMOTE_PREFIXES` enables) and, for the full DESIGN story, from a
   Liahona **phone** on A or B (NAT66 masquerades it onto the board's mesh
   address; the Mac sees the board's address).

5. **Withdrawal test** (the scoped-advert point): pull the USB-Ethernet from
   C (or `FED_PROBE_ADDR` stops answering). Within a netmgr tick +
   advertisement interval (~30 s):
   - C's config returns to `federated_prefixes = []`,
     `federation_reload_applied_total` → 2, still no restart;
   - B's pings to `fd99:aabb::1` now **drop at the first hop** (ADR-0082: a
     ULA never falls back to the internet gateway — that would leak it toward
     the uplink). Watch the counters tell the story: during the stale-advert
     window (B still holds C's old prefix advert but C's link is gone) drops
     count as `federation_no_carrier_drop`; once C's withdrawn advert
     refreshes B's peer table (~30 s tick) they count as
     `ula_no_route_drop`. `gateway_egress_total` on A must NOT move for
     these packets at any point.
   - Replug: everything returns without touching any daemon.

**M5 closes** when 4 + 5 pass. (Governance note: the bench runs TOFU, so the
signed advert is trusted as-is; the `mesh.federation` VC gate is proven by
the in-workspace e2e `unauthorized_federation_advert_cleared` and needs no
bench step.)

---

## Stretch (time permitting)

- **G3 re-verify**: move the internet uplink A→B via SIGHUP hot-reload
  (validated 2026-06-29; `gateway_reload_applied_total` on both, egress
  continues, no QUIC teardown).
- **Both-roles-one-node**: give C an uplink too (C = internet gateway AND
  federation carrier); confirm internet traffic egresses C's uplink while
  `fd99:aabb::/32` still exits the federation link (per-prefix
  classification on one box).
- **mDNS + chain interplay** from Phase 1 step 5 if skipped.

## Record before leaving the bench

Per node, before/after each phase (paste into the session log):

```bash
for c in production_peer_connected_total forwarding_forward_total \
         gateway_egress_total gateway_selected_total gateway_reload_applied_total \
         federation_advertised_total federation_selected_total \
         federation_egress_total federation_no_carrier_drop_total \
         ula_no_route_drop_total federation_reload_applied_total; do
  echo -n "$c "; prudent-meshd stats --socket /var/run/prudent-meshd.sock get "$c"
done
```

Plus: `journalctl -u prudent-netmgr --since <session start>` from A and C,
and the cot-gateway journals from Phase 2.

Close-out: mark M1 (#2), M2 (#3), M5 (#6) done in the tracker; record any
new lesson-worthy incident against `ROADMAP §2` numbering.
