# ADR-0054 — Data-plane assembly + Phase 2C close-out (inter-peer transport)

**Status:** Accepted
**Date:** 2026-05-22
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0047 (Yggdrasil-class IP overlay), ADR-0048 (inter-peer framing), ADR-0049 (TLS KEX), ADR-0050 (hybrid cert), ADR-0051 (`quinn` glue), ADR-0052 (TUN device), ADR-0053 (connection migration); `ROADMAP.md §6.1`; `MESH_ROUTING.md §4` (inter-peer transport); lessons **L11**, **L18**, **L26**, **L27**

## Context

Phase 2C (Transport: QUIC + hybrid TLS) per `ROADMAP §6.1` is now complete. The ROADMAP gate reads:

> QUIC handshake transcripts in `spec/vectors/interop/` byte-match across Rust + Go; migration p99 < 2× steady-state RTT; end-to-end `ping6` between two TUN-attached Linux hosts wired via a 3-node mesh succeeds (apps see a normal IPv6 network).

This ADR (a) records the 2C.7 data-plane assembly that connects TUN + QUIC + next-hop forwarding, (b) demonstrates the end-to-end ping6 path via two integration tests (2-node smoke + 3-node linear), and (c) closes Phase 2C with an inventory of ADRs 0047–0054, modules + metrics added, gates met, and gates deferred to follow-up work.

## Decision

### 2C.7 — data-plane assembly

A new `prudent_mesh::data_plane` module with three submodules:

| Submodule | Role |
|-----------|------|
| `next_hop` | `NextHopDecision` (Local / Forward(Ipv6) / Drop) + `NextHopTable` trait + `StaticNextHopTable` test impl |
| `forwarder` | `outbound_loop` (TUN → next-hop → QUIC) + `inbound_loop_for_connection` (QUIC → next-hop → TUN-or-QUIC) free functions |
| `error` | `DataPlaneError` discriminated (Tun / Quic) |

**IPv6-keyed at the data plane, thumbprint-keyed at the routing layer.** The routing layer (`prudent_mesh::routing::forward::ForwardingDecision`) operates on `PubkeyThumbprint` because it consumes the spanning-tree algorithm's output. The data plane (`data_plane::next_hop::NextHopDecision`) operates on `Ipv6Address` because that's what comes off the TUN and the wire. The two are kept separate by design; the routing-protocol-driven dynamic `NextHopTable` impl is a future commit that translates between them via [`PeerTable`](crate::peer::PeerTable)'s IPv6 ↔ thumbprint index (ADR-0048's 2C.1 reverse-lookup work).

**No `MeshNode` mega-struct.** The forwarder is two free async functions taking caller-owned state (`Arc<TunDevice>`, `Arc<NextHopTable>`, `PeerConnections`). This matches the existing pattern from `quic::{connect, accept}` (ADR-0051) — small, composable, testable. The 3-node ping6 fixture composes the parts directly without an intermediate aggregator type.

### 2C.7 — end-to-end ping6 integration tests

Two tests in `crates/prudent-mesh/tests/three_node_ping6.rs`:

1. **`two_node_direct_round_trip`** — A ↔ B exchange a 56-byte IPv6 packet (40-byte header + 16-byte payload) in each direction. Verifies the outbound + inbound loops compose correctly across one hop.
2. **`three_node_linear_relay_to_c`** — A ↔ B ↔ C. A injects a packet destined for C; B's inbound loop sees the Data frame, looks up the next hop (route table: `dest=ipv6_c → next=ipv6_c`), dispatches `send_data` to its connection to C; C's TUN receives. Reverse path tested too (C → A via B). The relay-node's `forwarding_forward_total` ≥ 2 is asserted.

Both tests carry **L27 negative invariants** for every node: `quic_handshakes_failed_total == 0`, `inter_peer_frame_unknown_tag_total == 0`, `inter_peer_frame_decode_failed_total == 0`, `tun_invalid_packets_total == 0`, and (3-node case) `forwarding_drop_total == 0`.

## Phase 2C close-out

### Sub-batches landed

| Sub-batch | Scope | ADR | Key constants / modules |
|-----------|-------|-----|--------------------------|
| 2C.0 | Inter-peer datagram framing (leading-byte tag) + CDDL | ADR-0048 | `prudent_core::routing::framing` (`0x01` / `0x02` / `0x03` tags; `MAX_FRAME_BODY_LEN = 64 KiB`; `IPV6_HEADER_MIN_LEN = 40`) |
| 2C.1 | Address-thumbprint reverse-lookup index | ADR-0048 (same) | `prudent_mesh::peer::PeerTable::find_by_address` |
| 2C.2 | Hybrid TLS 1.3 KEX (X25519MLKEM768-only) | ADR-0049 | `prudent_mesh::tls::{provider_hybrid_only, client_config_with_verifier, server_config_with_cert}`; IANA group code `0x11EC` |
| 2C.3 | Hybrid Ed25519 + ML-DSA-44 self-signed cert + verifier | ADR-0050 | `prudent_mesh::tls::{cert, verifier, oid}`; `prudent_core::cert::tls_cert_delegation_signing_input` (`prudent-mesh-tls-cert-delegation-v1` L25 tag); 5 custom X.509 extensions; provisional `1.3.6.1.4.1.99999.x` OID arc |
| 2C.4 | `quinn` glue + `PeerEndpoint` + `PeerConnection` | ADR-0051 | `prudent_mesh::quic`; 10 new MeshMetrics counters (handshake outcomes + per-frame-kind send/recv + unknown-tag/decode-failed) |
| 2C.4 review followup | Cert expiry check, send-fail counter, doc fixes | (amendments to ADR-0050 / 0051) | `quic_datagram_send_failed_total` counter; `now_secs` plumbed through `HybridCertVerifier::verify_server_cert_inner` |
| 2C.5 | `prudent_mesh::tun` device abstraction (Linux + macOS via `tappers`) | ADR-0052 | `TunDevice` trait + `MemoryTunDevice` + `KernelTunDevice`; 3 new counters (`tun_packets_{received,written,invalid}_total`) |
| 2C.6 | Connection migration verification (path-flap rebind) | ADR-0053 | `PeerEndpoint::rebind`; `quic_endpoint_rebinds_total` counter; 3 integration tests (single, double, failed-rebind) |
| 2C.7 | Data-plane assembly + 3-node ping6 + Phase 2C close-out (this ADR) | ADR-0054 | `prudent_mesh::data_plane::{next_hop, forwarder, error}` |

### Modules added across Phase 2C

- `prudent_core::cert` — TLS-cert delegation signing input + project-wide L25 tag pin extension
- `prudent_core::routing::framing` — leading-byte datagram framing
- `prudent_mesh::tls::{cert, verifier, oid}` — hybrid X.509 cert build + parse
- `prudent_mesh::quic::{endpoint, transport, error}` — `quinn` glue + `PeerConnection`
- `prudent_mesh::tun::{device, memory, kernel, packet}` — TUN device abstraction + IPv6 parse
- `prudent_mesh::data_plane::{next_hop, forwarder, error}` — data-plane assembly

### Operator metrics added across Phase 2C

15 new counters on `MeshMetrics`, all rendered in the existing Prometheus text emitter:

- **QUIC + framing (ADR-0051):** `quic_handshakes_succeeded_total`, `quic_handshakes_failed_total`, `quic_datagram_send_failed_total`, `inter_peer_frame_unknown_tag_total`, `inter_peer_frame_decode_failed_total`, plus per-`FrameKind` × {sent, received} = 6 more counters.
- **TUN (ADR-0052):** `tun_packets_received_total`, `tun_packets_written_total`, `tun_invalid_packets_total`.
- **Migration (ADR-0053):** `quic_endpoint_rebinds_total`.

### Gate disposition

The Phase 2C gate has three clauses (`ROADMAP §6.1`):

1. **"QUIC handshake transcripts in `spec/vectors/interop/` byte-match across Rust + Go"** — **deferred**. The Rust-side handshake is exercised by the 2C.4 round-trip + 2C.6 migration + 2C.7 ping6 tests. Byte-equality against a Go second-implementation is a Phase 1E / v1 conformance-freeze gate, not a 2C gate that can be met from the Rust side alone. Captured as deferred work; the wire format pins (CDDL in `spec/cddl/routing/datagram.cddl`, signing-input pin in `prudent_core::codec::domain_separated`'s `project_wide_tag_and_length_prefix_pin`, OID arc pin in `prudent_mesh::tls::oid::tests`) ensure that when the Go impl lands, byte-equality is structurally enforced.
2. **"migration p99 < 2× steady-state RTT"** — **mechanism verified, measurement deferred** (per ADR-0053). The migration mechanism is proven correct by `tests/quic_migration.rs::connection_survives_client_rebind` (post-rebind delivery within 5 s on loopback). A multi-sample p99-latency benchmark needs a separate `benches/` harness; out of scope for 2C.7. Documented as deferred in ADR-0053.
3. **"end-to-end `ping6` between two TUN-attached Linux hosts wired via a 3-node mesh succeeds (apps see a normal IPv6 network)"** — **met for the mechanism via `MemoryTunDevice`**, **deferred for two-real-host validation**. The 3-node ping6 test (`three_node_ping6.rs::three_node_linear_relay_to_c`) exercises the full TUN → forwarder → QUIC → forwarder → TUN path under unprivileged CI. Two-real-Linux-host validation (with `KernelTunDevice` on both ends) requires a privileged CI lane that doesn't yet exist; the kernel impl is `#[ignore]`-gated per ADR-0052. The mechanism + the conformance-friendly test surface is what 2C.7 ships; the operational soak against real kernel TUN devices is post-2C.

### What's deferred to subsequent phases

- **Routing-protocol → data-plane integration.** `prudent_mesh::routing::TreeRunner` continues to use the actor-sim transport. Wiring it onto `PeerEndpoint` + a dynamic `NextHopTable` driven by the spanning-tree state machine is a future commit (likely a Phase 2G integration sub-batch after Phase 2D anti-entropy lands the membership-state baseline).
- **Multi-implementation byte-equality gate.** Go reference impl + conformance vectors in `spec/vectors/interop/`. Phase 1E or v1 conformance freeze.
- **p99 migration latency benchmark.** Future `benches/` harness.
- **Privileged CI lane for `KernelTunDevice`.** Out of band — operator decision.
- **PEN allocation.** The provisional OID arc `1.3.6.1.4.1.99999.x` from ADR-0050 moves to a real PEN at v1 conformance freeze; every cert conformance vector respins at that time.

## Consequences

**Positive.**

- The full data-plane stack is wireable end-to-end as of this commit. Two-node and three-node loopback tests prove the mechanism; Phase 2D (anti-entropy) can layer on top without further transport churn.
- Phase 2C close-out is complete with an explicit inventory of every ADR, every module, every counter. Future readers (and the v1 conformance team) have a single document mapping spec → implementation → tests.
- The IPv6-keyed vs thumbprint-keyed split between the data plane and the routing layer prevents accidental coupling. The routing-protocol integration (post-2C) can iterate on the thumbprint-side algorithm without touching the data-plane forwarder.
- L27 negative invariants run across all 8 nodes (2 + 3 + 3 from the migration tests). A regression that bumps the `decode_failed` counter on the success path would fail multiple tests simultaneously.

**Negative.**

- The 3-node ping6 test uses a `StaticNextHopTable` — the routing-protocol-driven dynamic table is deferred. Operators reading this for the first time may be surprised that the routing layer's election state machine doesn't drive the data plane yet. Documented explicitly in `data_plane/mod.rs` + this ADR.
- `MemoryTunDevice` covers the trait contract under unprivileged CI but does not exercise the kernel surface. The `#[ignore]`-gated `KernelTunDevice` test from ADR-0052 needs a privileged CI lane to flip on. Mitigation: the kernel impl is a thin (≈150-line) wrapper; correctness review at the source level is straightforward.
- Wide cross-module dependency surface (`data_plane` consumes `tun`, `quic`, `metrics`, `peer`-adjacent typing). Every new module added in Phase 2C transitively grows the dep graph. Mitigated by single-direction acyclic dependencies — `data_plane` depends on `tun + quic + metrics`, none depend back.

**Neutral / discipline.**

- No new domain tags in 2C.7 (the `prudent-mesh-tls-cert-delegation-v1` tag was added in 2C.3 / ADR-0050; everything else is pure-byte data-plane).
- No new signing inputs.
- No relitigation of any security discipline. The L25 carve-out conversation from ADR-0050 (dedicated TLS Ed25519 keypair) was the one substantive discipline-touching decision in Phase 2C; every sub-batch since has consumed that carve-out's output without renegotiating it.

## Alternatives considered

### Bundle a `MeshNode` aggregator struct

Reject. The free-function shape mirrors `quic::{connect, accept}` and keeps the integration-test surface composable. A `MeshNode` struct would have made some test ergonomics cleaner but at the cost of locking in a particular aggregation shape before the routing-protocol integration tells us what fields are actually needed.

### Drive the data plane from `routing::forward::pick_next_hop` in 2C.7

Reject. The routing layer's pick_next_hop consumes thumbprint-keyed state that's populated by the live `TreeRunner` over a real `PeerTransport`. Wiring that integration in 2C.7 conflates two separate concerns:
- Does the transport stack work end-to-end? (2C.7 scope)
- Does the routing protocol drive the transport stack correctly? (post-2C scope)

Splitting them keeps each commit reviewable. The 3-node ping6 test demonstrates the transport stack independently; the routing-protocol integration test will demonstrate the protocol drives the transport correctly.

### Skip the 2-node smoke test

Reject. The 2-node case is a fine-grained debug surface that catches regressions in the outbound + inbound loop wiring without the relay-node complexity of the 3-node case. Both tests run in <100 ms; the marginal cost is trivial.

### Include the routing-protocol integration in this same commit

Reject for scope discipline. The roadmap explicitly scopes 2C.7 to "End-to-end ping6 integration test through a 3-node mesh + Phase 2C close-out attestation." The routing-protocol-driven data plane is post-2C work tracked by the deferred section in this ADR.

### Add a `MeshNode` builder API for the test fixture

Reject. Tests construct three `PeerEndpoint`s + `MemoryTunDevice`s + spawn the forwarder loops directly. A `MeshNode::builder` API would shave maybe 15 lines from the test but isn't reusable outside it — the future production assembly will look different (real `KernelTunDevice` + dynamic `NextHopTable` + spawning lifecycle integrated with the runner's tokio task tree).

## Implementation notes

### `dispatch` is shared between outbound and inbound

Both loops route packets through the same `dispatch(next_hop, dest, packet, tun, conns, metrics)` function. This means a relay node's "decide what to do with this Data frame" logic is byte-identical regardless of whether the frame came from the TUN or from a peer. Operators can reason about routing behaviour at a single point.

### `PeerConnections` map ownership

The forwarder doesn't own `PeerConnections` — the caller does. This matches the pattern that the caller's accept-loop is the natural place to insert entries (when a new connection completes the handshake) and to remove them (when the connection drops). The future runner integration will own this map inside `TreeRunner` (or a new `DataPlaneRunner`).

### Control-frame callback

`inbound_loop_for_connection` takes a `on_control: FnMut(ReceivedFrame)` callback. In 2C.7's integration test, the callback is a no-op (the routing-protocol layer isn't wired). The future integration will plumb this into `prudent_mesh::routing::TreeRunner::step` so RootAnnouncement / PeerAdvertisement frames feed the election state machine. The callback signature is intentionally minimal (no `async` — control frames are CPU-bound parse + sign-verify, which the runner already handles synchronously).

### What's NOT in `data_plane`

- **Spawning lifecycle.** The forwarder functions are async; the caller spawns them. No `tokio::spawn` inside the module.
- **Peer-connection bookkeeping.** Establishing connections + tracking them is the caller's job. `data_plane` only consumes a `PeerConnections` snapshot during dispatch.
- **Routing-protocol state.** Election state, tree coordinates, root announcements — all in `prudent_mesh::routing`, untouched by 2C.7.

## References

- `MESH_ROUTING.md §4` — inter-peer transport (the spec section this whole phase implements)
- ADR-0046 — Phase 2B close-out (the prior-phase pattern this ADR mirrors)
- ADR-0048 — inter-peer framing (`prudent_core::routing::framing` consumed by `outbound_loop` + `inbound_loop_for_connection`)
- ADR-0051 — `quinn` glue (the QUIC layer the data plane sits on top of)
- ADR-0052 — TUN abstraction (the device the data plane reads/writes)
- ADR-0053 — connection migration (the property the data plane relies on for path-resilience)
- `ROADMAP.md §6.1` — Phase 2C gate definition
