# ADR-0047 — Prudent Mesh is a Yggdrasil-class IP overlay; QUIC is the inter-peer link, not the session abstraction

**Status:** Accepted
**Date:** 2026-05-22
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** `MESH_ROUTING.md §4` (rewritten in this commit), `CLAUDE.md` "What Prudent does not do" (amended in this commit), `ROADMAP §6.1 Phase 2C` (rewritten in this commit); lessons **L1** (CDDL first), **L11** (visible decisions)

## Context

`CLAUDE.md` and the brand framing describe Prudent Mesh as a "single-tier IP overlay mesh routing protocol (Yggdrasil-class)". `MESH_ROUTING.md §4` (pre-this-ADR) said:

> No custom session protocol on top of QUIC. QUIC streams are the session abstraction.
> No SOCK_DGRAM transparency. Applications wanting datagram semantics use QUIC datagrams (RFC 9221).

The two framings contradict. Yggdrasil-class means applications see a normal IPv6 network and use any IP-speaking software unmodified. The §4.3 text required apps to speak QUIC, which is a fundamentally different kind of overlay (a QUIC-only tunnel, not an IP overlay).

Surfaced during Phase 2C scoping (the conversation that produced this ADR). The original spec author appears to have conflated "QUIC is the inter-peer link" (correct) with "QUIC is what applications use" (incorrect — that would force every TCP / UDP / ICMPv6 / SCTP / app-layer-QUIC user to rewrite for the mesh).

## Decision

**Prudent Mesh is a Yggdrasil-class IPv6 overlay.** Two layers:

1. **Inter-peer link layer (QUIC).** Adjacent mesh peers communicate via authenticated, encrypted QUIC sessions with hybrid TLS 1.3 (X25519+ML-KEM-768 KEX, Ed25519+ML-DSA-44 hybrid cert). QUIC gives us authentication, encryption, connection migration (for multihoming per `MESH_ROUTING §4.2`), and congestion control. This is what `prudent_mesh::quic` lands in Phase 2C.
2. **User-facing IPv6 interface (TUN).** The OS sees a normal IPv6 network interface; applications use any IP-speaking software unmodified. Outbound IPv6 packets from the TUN are dispatched by the §3.5 per-hop forwarding decision; inbound packets from inter-peer QUIC links are injected into the TUN. This is what `prudent_mesh::tun` lands alongside 2C's QUIC work.

The forwarding decision (`prudent_mesh::routing::forward::pick_next_hop`, ADR-0043) operates on the **inner IPv6 packet's destination address** (after reverse-deriving the destination thumbprint from the address via the §2.1 mapping). The decision is payload-agnostic — TCP, UDP, ICMPv6, SCTP, application-layer QUIC, anything that puts bytes in an IPv6 packet routes through it.

### Frame families inside the inter-peer QUIC session

Each inter-peer QUIC session carries two distinct frame families over QUIC datagrams (RFC 9221):

- **Control frames** — the hybrid-signed `RootAnnouncement` and `PeerAdvertisement` envelopes from `MESH_ROUTING §3.2–§3.4`. Lossy.
- **Data frames** — encapsulated IPv6 datagrams routed under the §3.5 decision. Lossy by design (QUIC datagrams provide congestion control but not retransmit semantics, which matches IPv6's no-delivery-guarantee model).

QUIC streams (reliable, ordered) are reserved for control-plane traffic that needs delivery guarantees — the Phase 2D anti-entropy reconciliation flow. The mesh data plane stays datagram-based.

## Consequences

**Positive.**

- Applications above the mesh use whatever IP protocol they want (TCP, UDP, application-layer QUIC, ICMPv6, SCTP). No rewrite required. This is the value proposition of an IP overlay — Tor v3, Wireguard, Yggdrasil all share it.
- QUIC's role is narrow and well-justified: authenticated inter-peer link + connection migration + congestion control. Not "QUIC eats the world".
- The §3 routing primitive (election + forwarding + peer table) and the §6 anti-entropy primitive both remain payload-agnostic. They route bytes; what's inside is the application's concern.
- The 2B forwarding decision (`ForwardingDecision::{Local, Forward, Drop}` keyed by `PubkeyThumbprint`) is correctly shaped for this architecture — Phase 2B did the right thing without depending on the QUIC-as-session framing.

**Negative.**

- Per-platform TUN integration adds scope to Phase 2C. Linux + macOS in v1; Windows (WinTUN) deferred. The `tun` Rust crate covers both Linux + macOS reasonably; embedded-target platforms (no `std::io`) require their own integration.
- The address-to-thumbprint reverse mapping is a real responsibility. The local node forwards toward destinations it has heard advertised (via `PeerAdvertisement`, §3.3); destinations the local node has never heard about result in `ForwardingDecision::Drop` — same as any IP network's "no route to host". Anti-entropy (Phase 2D) reconciles membership across the mesh; pre-2D, only direct-peer destinations resolve.
- This ADR is a spec amendment that arrived after `MESH_ROUTING v0.2` was published — the v0.3 publication will carry it. No 2A/2B byte-format changes; the discovery was at the §4 framing layer only.

**Neutral / discipline.**

- No relitigation of any project security discipline. Hybrid TLS 1.3 + the hybrid signature requirement for inter-peer auth (L4) is unchanged; address derivation (L15) is unchanged; the forwarding decision (L9 no-truncation) is unchanged.
- L1 (CDDL first) holds: the inter-peer data-frame format gets its own CDDL definition when 2C lands. Today no bytes have shipped; the spec amendment is text-only.
- L11 visibility: the address-to-thumbprint reverse lookup's `None` result (destination not in membership view) becomes a typed `ForwardingDecision::Drop` already; no change needed for the route-resolution layer.

## Alternatives considered

### Keep QUIC as the application session abstraction (status quo pre-this-ADR)

Reject. This is not what the brand framing promises ("Yggdrasil-class") and is a significantly weaker value proposition than an IP overlay — every application would need a QUIC port, and ubiquitous IP-speaking tools (curl, ssh, ping, tcpdump, wireshark, k8s networking) wouldn't work unmodified. It would also make Prudent Mesh harder to compose with existing overlays (Tor v3, Nym) which expect IP semantics.

### Application-layer QUIC over a custom datagram protocol

Reject. Inventing a custom datagram protocol means inventing a custom congestion controller (or accepting bufferbloat), a custom path validation (or accepting multihoming churn during link flap), and a custom authenticated handshake (or accepting weakly-authenticated peers). QUIC + TLS 1.3 already solves all three problems with shipping production stacks (`quinn` for Rust, msquic, ngtcp2, quiche).

### Use Noise + a custom multiplex layer instead of QUIC

Reject. Same rationale as the original `MESH_ROUTING §4.1` "Why QUIC over Noise" paragraph: Noise lacks built-in connection migration (we'd build it), lacks built-in congestion control (we'd build it), and lacks the deployment surface of QUIC's shipping stacks. We'd be re-implementing what `quinn` already does.

### Defer TUN integration to Phase 2D / 2F

Reject. Without TUN, Phase 2C ships a routing primitive that nothing can actually use — applications have no way to inject IPv6 traffic. The 2C close-out gate ("end-to-end `ping6` between two TUN-attached Linux hosts wired via a 3-node mesh succeeds") is the right shape: 2C should produce a working data plane, not a half-finished one.

## Implementation notes

### TUN crate selection

The `tun` Rust crate (commonly `tun-rs` / `tun2` / `tappers`) covers Linux + macOS reasonably. Windows (WinTUN, Wireguard's approach) is deferred. The specific crate selection is a Phase 2C implementation choice; this ADR doesn't pin one.

### Address-thumbprint reverse mapping

`MESH_ROUTING §2.1` defines `IPv6 IID = HKDF-SHA256(...)`. The forward direction (thumbprint → address) is the existing `prudent_core::address` work. The reverse direction (address → thumbprint) is a lookup against the local membership state — populated by `PeerAdvertisement`s (each carries both `node_pubkey_thumbprint` and `node_address`, see ADR-0043's runner integration). The reverse lookup is `peer_table.find_by_address(addr) -> Option<PubkeyThumbprint>`; Phase 2C adds this method to `PeerTable` if it's not already inferrable.

### Frame discrimination

The current `RoutingFrame::{RootAnn, PeerAd}` enum becomes `RoutingFrame::{RootAnn, PeerAd, Data}` in Phase 2C, where `Data { ipv6_payload: Vec<u8> }` carries the encapsulated datagram. The existing two variants stay control-plane; the new variant is data-plane. The QUIC-datagram-vs-stream split applies inside the inter-peer transport (`prudent_mesh::quic`), not at this enum layer.

### Per-platform considerations

Linux: `/dev/net/tun`, `IFF_TUN` mode (Layer-3, IPv6 datagrams), per-interface MTU configured to match the QUIC datagram MTU after framing overhead.

macOS: `utun` via `SYS_CONTROL` socket; same semantics as Linux TUN. The TUN-injection path is wrapped in a system-call-fallback for the per-OS API differences.

Windows: WinTUN (Wireguard's wrapper). Deferred from v1; the protocol is platform-agnostic but the integration crate is per-platform.

### `MESH_ROUTING.md` v0.3 trigger

This ADR's spec rewrite (§4 in this commit) is the substantive change that triggers a `MESH_ROUTING.md` v0.2 → v0.3 publication. Other Phase 2A/2B changes were either internal (ADR-only) or wire-format additions consistent with v0.2's framing. The version bump should land alongside this ADR's first 2C code commit.

## References

- `MESH_ROUTING.md §4` (rewritten — see this commit's diff)
- `CLAUDE.md` "What Prudent does not do" (amended — see this commit's diff)
- `ROADMAP §6.1 Phase 2C` (rewritten — see this commit's diff)
- ADR-0041, ADR-0042, ADR-0043, ADR-0044, ADR-0045, ADR-0046 (Phase 2B sub-batches; payload-agnostic by construction, validated by this ADR)
- Yggdrasil network — `https://yggdrasil-network.github.io/` (the architectural model this ADR confirms)
- WireGuard — `https://www.wireguard.com/` (a different IP-overlay model, included for contrast; Wireguard uses Noise rather than QUIC, but the TUN-integration shape is similar)
- L1 — CDDL first (applies to the new `Data` frame format in Phase 2C; no bytes have shipped today)
- L11 — visible decisions (the `Drop` outcome on unknown-destination is already typed)
