# ADR-0079 — Kernel-side data path for Prudent Mesh (WireGuard-style): analysis + deferral

**Status:** Accepted (decision is to **defer**; userspace datapath is v1)
**Date:** 2026-06-29
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0047 (Yggdrasil-class IP overlay; QUIC is the inter-peer link), ADR-0051 (`quinn` glue), ADR-0073 (`tun-rs` backend), ADR-0076 (control frames on QUIC uni streams), `MESH_ROUTING.md §4`; lessons **L4** (hybrid `COSE_Sign`, two entries), **L15** (cross-protocol identity binding), **L18** (madsim determinism), **L29** (PQ-signed control frames ride streams)

## Context

The data plane today is a **userspace** path (`prudent_mesh::data_plane::forwarder`, ADR-0047/0051): the kernel hands an outbound IPv6 packet to the `prdt0` TUN, the daemon reads it, runs the §3.5 next-hop decision, AEAD-encrypts it into a QUIC datagram (`quinn`/`rustls`), and sends it over UDP on the underlay; inbound reverses that. Every packet crosses the kernel↔userspace boundary twice per node and is AEAD-processed once per hop.

The recurring question — surfaced again while scoping the `bench-throughput.sh` measurement harness — is whether Prudent should follow **WireGuard's model**: an in-kernel data path with no userspace round-trip per packet. WireGuard runs entirely in kernel space (a `net_device` + crypto in softirq context); a userspace daemon (`wg`) only configures it. The result is near-line-rate throughput at multi-Gbps with low CPU.

This ADR records the analysis and the decision, so the question is not relitigated from scratch each time it recurs (L11 visibility applied to architecture).

## What WireGuard actually gets from being in-kernel

1. **No per-packet kernel↔userspace copy + scheduler hop.** The packet never leaves kernel space; encryption happens in softirq/`kworker` context on the forwarding path.
2. **GSO/GRO end-to-end.** The kernel batches super-segments through the crypto and UDP stack; WireGuard added explicit GSO support. This is the single biggest throughput lever on fast links.
3. **NIC offload reach.** Checksum/segmentation offload stays available because the stack owns the path.

WireGuard can do this because its data plane is **deliberately tiny and fixed**: one Noise handshake state machine, ChaCha20-Poly1305, a static peer→endpoint table, and stateless point-to-point tunnels. No congestion control, no connection migration, no streams, no routing protocol.

## Why Prudent's data plane is not a drop-in candidate for that model

Prudent's inter-peer link is **QUIC**, chosen (ADR-0047, ADR-0051) for congestion control, connection migration (multihoming, `MESH_ROUTING §4.2`), and a shipping authenticated hybrid-PQ TLS 1.3 handshake. The cost of those features is that the data path is entangled with a large userspace state machine:

- **QUIC lives in userspace.** `quinn` (and every production QUIC stack except a handful of experimental in-kernel efforts) runs in userspace. There is no mainline in-kernel QUIC the way there is in-kernel WireGuard. Putting Prudent's data path in the kernel means either (a) abandoning QUIC for the data plane, or (b) building/maintaining an in-kernel QUIC — neither is a v1 undertaking.
- **The hybrid handshake is load-bearing and PQ.** L4 requires `COSE_Sign` with two signatures (Ed25519 + ML-DSA-44); the KEX is X25519 + ML-KEM-768. ML-KEM/ML-DSA in kernel crypto is nascent. A WireGuard-style fixed Noise handshake is exactly what Prudent rejected (ADR-0047 "Noise + custom multiplex" alternative) because it lacks migration + CC + the PQ posture.
- **L18 determinism.** The routing/forwarding logic runs under the madsim determinism lane. A kernel-module datapath cannot be exercised by madsim; we would lose the determinism gate over the forwarding decision (or have to keep a userspace twin in sync — the two-implementation problem, in-house).
- **Per-hop, not point-to-point.** WireGuard tunnels are point-to-point; Prudent relays decrypt → re-decide next-hop → re-encrypt (`forwarder::inbound_loop`). The forwarding decision is a membership-state lookup (`PeerTable::find_by_address`), not a static peer table — more state than a kernel module wants to own.

So "be WireGuard" is not a tuning change; it is a different protocol with a different transport and a different security posture. That is out of scope for v1 and would undo three accepted ADRs.

## Decision

**v1 keeps the userspace QUIC-datagram data path. We do NOT build a kernel module.** Before any kernel-side work is even evaluated, we exhaust the userspace levers, in this order:

1. **Measure first (this is the gating step).** `dev/hardware-bench/bench-throughput.sh` quantifies the overlay-vs-underlay tax (TCP/UDP goodput, loss, jitter, RTT). No datapath optimization ships without a before/after number from it. On the HaLow bench the radio is the bottleneck by 100–1000× (per-packet byte overhead ≈ 78 B ≈ WireGuard; AEAD on the RK3528 is hundreds of Mbit/s–multi-Gbit/s), so the kernel path buys **nothing** there — this ADR's deferral is cheap to honour until an underlay faster than ~a few hundred Mbit/s is in scope.
2. **GSO/GRO on the QUIC UDP socket.** `quinn` supports UDP GSO via the OS; this is the highest-leverage userspace win on fast underlays. ⚠️ The morse (MM8108 HaLow) UDP path **rejects GSO** (`sendmsg EIO; halting segmentation offload`, `HALOW-MESH-HANDOFF.md`) — so GSO is a fast-Ethernet/Starlink lever, not a HaLow one.
3. **Datapath copy reduction.** `sendmmsg`/`recvmmsg` batching, buffer reuse on the TUN↔socket bridge, pinning the forwarder off the async general pool.
4. **Larger overlay MTU on high-MTU underlays.** `MESH_TUN_MTU` is pinned at 1280 (always-carriable); a path-MTU-aware bump toward 1500 on Ethernet/Starlink recovers ~15% framing efficiency. Separate ADR if pursued (interacts with the no-PMTU-tuning simplicity in `tun/kernel.rs`).

**Revisit trigger.** Re-open the kernel-datapath question only if, after (2)–(4), a *required* use case needs sustained >~1 Gbit/s end-to-end through Prudent relays and the userspace path is measured as the bottleneck. At that point the realistic kernel options are, cheapest-first:

- **eBPF/XDP fast path for the forwarding decision only**, leaving crypto/QUIC in userspace (e.g. XDP redirect for already-established flows; AF_XDP to cut copies). Keeps QUIC, keeps the hybrid handshake, keeps L18 over the control plane. This is the most plausible path and does **not** require in-kernel QUIC.
- **In-kernel QUIC** (tracking the nascent mainline efforts) — large, speculative, not Prudent's to build.
- **A WireGuard-style fixed kernel tunnel as a separate "fast-link" transport** alongside QUIC, used only between peers that negotiate it, sacrificing migration/CC on that link. A real protocol addition; needs its own ADR and a security review of the reduced handshake.

## Consequences

**Positive.**
- The userspace path keeps QUIC's migration + CC + PQ hybrid handshake (the reasons ADR-0047/0051 chose it) and stays inside the L18 determinism lane.
- The deferral is measurement-gated, not faith-based: `bench-throughput.sh` is the evidence. On the H1/HaLow target there is provably nothing to gain.
- The eBPF/XDP escape hatch is identified, so if a fast-underlay requirement lands we optimize the *forwarding decision* without touching the QUIC/crypto/handshake stack — no protocol change, no security relitigation.

**Negative.**
- On fast underlays (Gbit/s Ethernet/Starlink) the userspace path will be CPU-bound below line rate, same regime as Yggdrasil / userspace-Tailscale. Accepted for v1; these run in production at these rates.
- We carry a known ceiling we have chosen not to engineer away yet. `bench-throughput.sh` makes it visible rather than surprising.

**Neutral / discipline.**
- No security relitigation: the kernel-path analysis does **not** argue any Prudent security discipline (L4 hybrid signatures, L15 binding, L29 control-frame carrier) should be relaxed to fit a kernel module. If a future fast-link transport is proposed, its reduced handshake gets a full security review on its own merits — the discipline applies (see `feedback_no_security_rule_relitigation.md`).

## Alternatives considered

- **Build the kernel module now.** Reject. Premature: no measured need on any in-scope underlay, and it would require either dropping QUIC (undoing ADR-0047/0051) or building in-kernel QUIC + kernel ML-KEM/ML-DSA. Cost is enormous; benefit on the HaLow target is zero.
- **Drop QUIC for the data plane, keep it only for control.** Reject for v1 — re-introduces the "Noise + custom multiplex" alternative ADR-0047 already rejected (loses migration + CC + shipping PQ handshake). Listed above only as the far-future "separate fast-link transport" option, gated behind a measured >1 Gbit/s requirement and its own ADR.
- **Do nothing, don't document.** Reject. The question recurs; an undocumented "no" gets relitigated every time bandwidth comes up. This ADR is the durable answer + the revisit trigger.

## References

- WireGuard — `https://www.wireguard.com/` (in-kernel `net_device`, Noise, GSO) — the model under analysis
- ADR-0047, ADR-0051 — why QUIC is the inter-peer link (the features a kernel module would sacrifice)
- `MESH_ROUTING.md §4` — the two-layer (inter-peer QUIC link / user-facing TUN) architecture
- `dev/hardware-bench/bench-throughput.sh` — the measurement that gates any datapath work
- `dev/hardware-bench/HALOW-MESH-HANDOFF.md` — the GSO-off-on-morse finding + measured HaLow latency
