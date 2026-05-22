# ADR-0053 — QUIC connection migration verification (Phase 2C.6)

**Status:** Accepted
**Date:** 2026-05-22
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0051 (`quinn` glue), ADR-0047 (Yggdrasil-class IP overlay); `MESH_ROUTING.md §4.2` (connection migration handles multihoming and mobility); lessons **L11** (discriminated outcomes), **L26** (no internal non-determinism in madsim-tested code), **L27** (negative invariants in tests)

## Context

`MESH_ROUTING.md §4.2`: *"A node with multiple physical interfaces (Wi-Fi + Ethernet + Starlink + WiFi HaLow) presents one IPv6 address (§2.1). QUIC's path validation moves inter-peer connections across interfaces under load or failure. **No custom multihoming layer.**"*

The roadmap gate (`ROADMAP §6.1` Phase 2C exit): *"QUIC handshake transcripts in `spec/vectors/interop/` byte-match across Rust + Go; migration p99 < 2× steady-state RTT; end-to-end `ping6` between two TUN-attached Linux hosts wired via a 3-node mesh succeeds."*

Phase 2C.6's scope is the **mechanism**: prove the migration path works through the `prudent_mesh::quic` API and surface it to operators via a metric + a deterministic integration test. The **measurement** (p99 < 2× RTT) needs a separate multi-sample benchmark harness — out of scope for this sub-batch.

## Decision

### `PeerEndpoint::rebind(new_bind_addr: SocketAddr) -> Result<(), QuicError>`

A thin wrapper around `quinn::Endpoint::rebind`. Opens a fresh `std::net::UdpSocket` on `new_bind_addr`, hands it to quinn, bumps `quic_endpoint_rebinds_total` on success. On failure (port-in-use, EACCES, etc.), the old socket is retained — quinn's documented behaviour — and the counter is NOT bumped.

The rebind is the operator-driven path-change primitive. In production:
- An IP change (DHCP renewal, WireGuard mesh moving to a new public IP, etc.) triggers `rebind(0.0.0.0:port)` so the new local address takes effect.
- A flaky interface (Wi-Fi → Ethernet handoff) can be implemented as a per-interface endpoint rotation: `rebind(eth0_addr)`.
- NAT rebinding (where the **server** sees a new client address without the client knowing) is handled **automatically** by quinn — no rebind call needed on either side. Server-side migration is enabled by default in `quinn::ServerConfig::default()`.

### `quic_endpoint_rebinds_total` operator metric

A single counter, bumped once per successful `Endpoint::rebind`. Per ADR-0051's coarse-counter discipline, failure causes go to operator logs (`QuicError` discriminated), not to high-cardinality metric labels.

### Integration test posture

Three `#[tokio::test]`s in `crates/prudent-mesh/tests/quic_migration.rs`:

1. **`connection_survives_client_rebind`** — baseline. Two endpoints on `127.0.0.1:0`. Client connects, exchanges a data frame, rebinds to a fresh ephemeral port, sends another data frame. The frame round-trips successfully under a 5 s timeout. L27 invariants: no handshake or decode failure during the migration window.

2. **`connection_survives_two_consecutive_rebinds`** — interface-flap simulation. Three data frames separated by two back-to-back rebinds. Verifies the connection survives oscillating paths and the counter increments to 2.

3. **`failed_rebind_retains_old_socket_and_does_not_bump_counter`** — negative invariant. Attempt to rebind to a port already bound (sentinel `UdpSocket`). Confirm: error returned, old socket retained (`local_addr` unchanged), counter NOT bumped, original connection still functional.

All three are `#[cfg(not(madsim))]` — UDP socket setup + aws_lc_rs entropy keep them out of the determinism lane.

### What 2C.6 deliberately does NOT cover

- **p99-latency benchmark.** A multi-sample histogram of rebind-to-first-successful-delivery latency. Needs a benchmark harness with statistically-valid sample size (typically 1k+ rebinds), separate from the integration test surface. Tracked for the Phase 2C exit gate but lives in a future `benches/` commit.
- **Cross-host migration.** The loopback test exercises the rebind mechanism end-to-end but not the cross-NAT path-validation timing characteristics. The full 3-node `ping6` test in Phase 2C.7 will exercise a more realistic topology.
- **Active-active multihoming.** quinn 0.11 has no multi-path support (single active path per connection). Operator-driven failover via `rebind` is the v1 model.

### Discipline

- **L11** — `PeerEndpoint::rebind` returns `Result<(), QuicError>`; failure causes are surfaced through the existing `QuicError::Io` variant. No silent-drop path.
- **L26** — `rebind` is a synchronous wrapper around quinn's API; no internal non-determinism. The integration test sources its randomness from aws_lc_rs (via the live handshake) but is gated `cfg(not(madsim))`.
- **L27** — every positive test asserts a negative invariant alongside: counters that should stay zero (handshake-failed, decode-failed, unknown-tag) are explicitly checked.

## Consequences

**Positive.**

- The mechanism is verified deterministically without depending on real network conditions. CI runs in a few hundred milliseconds.
- The operator surface (`rebind` + counter) gives ops teams the primitive they need for IP-change handling without inventing a custom multihoming layer.
- The L27 negative-invariant test (failed rebind retains old socket) catches a class of regression that would otherwise only surface in production — a quinn API change that silently dropped the old socket on rebind failure would fail our test.

**Negative.**

- The p99-latency claim from the roadmap gate is asserted but not measured here. Future work needs a benchmark harness; the absence is documented above.
- Loopback testing doesn't exercise PATH_CHALLENGE delivery characteristics over a lossy link. A real-world flaky link with 5% loss would have different convergence behaviour; the test only proves the mechanism works under ideal conditions.
- The `rebind` method takes a `SocketAddr` rather than a pre-bound `UdpSocket`. Operators who want to pre-validate the socket (e.g., set `SO_REUSEPORT`) would need to lower-level access. If that need surfaces, `rebind_with_socket` can be added without breaking the seam.

**Neutral / discipline.**

- No new domain tags, no new signing inputs.
- Migration is a transport-layer concern: the routing layer (`prudent_mesh::routing`) sees a stable peer connection across rebinds and doesn't need to know about them.
- Server-side migration is the default; we don't expose a knob to disable it. If a future deployment needs to disable migration (e.g., NAT pinning enforcement), that's an explicit ADR.

## Alternatives considered

### Custom multihoming layer

Reject. The spec is explicit: *"No custom multihoming layer."* QUIC's path validation is the right tool; layering a Prudent-specific path manager on top would duplicate it.

### Active-active multipath

Reject for 2C.6. Multipath QUIC (`draft-ietf-quic-multipath`) is a separate IETF draft, not in `quinn 0.11`, and adds significant complexity. v1 ships single-active-path with rebind-driven failover; multipath revisit when the IETF draft stabilises + quinn implements it.

### Pre-bound `UdpSocket` parameter

Reject for 2C.6. `PeerEndpoint::rebind(new_addr: SocketAddr)` is the simplest surface for the test scenarios + the documented operator use cases. `rebind_with_socket(UdpSocket)` is a future extension if operators need socket-level control (e.g., `SO_REUSEPORT`).

### Measure p99 latency in the integration test

Reject for 2C.6. The integration test has 1–3 samples per scenario — far short of the statistical sample size needed for a p99 claim. Latency benchmarking lives in `benches/`, which 2C.7's close-out or a follow-up commit can land.

### Defer migration verification to 2C.7's `ping6` test

Reject. 2C.7's scope is the end-to-end TUN ↔ QUIC ↔ routing path through 3 nodes. Bundling migration verification into that commit conflates two different concerns and makes review harder. Splitting migration into its own commit (with three focused tests) keeps the review surface tight.

## Implementation notes

### Why `std::net::UdpSocket` not `tokio::net::UdpSocket`

`quinn::Endpoint::rebind` takes a `std::net::UdpSocket` and internally wraps it via the runtime's `wrap_udp_socket`. Our `PeerEndpoint::rebind` follows the same API. The async wrapping is quinn's job.

### Path validation timing

quinn validates the new path via PATH_CHALLENGE / PATH_RESPONSE. On loopback this takes well under 10 ms. On lossy WANs the spec gate ("p99 < 2× steady-state RTT") sets the operator expectation; the integration test bounds at 5 s for CI robustness, well above any realistic deployment latency.

### Counter semantics

`quic_endpoint_rebinds_total` counts **local-side** rebind calls. Server-side migration (where the remote address changed via NAT but the server side neither called rebind nor noticed locally) is NOT counted by this metric — it's invisible to the local endpoint. If operators need to observe NAT-rebinding-induced migrations on the server side, a follow-up counter could read `quinn::Connection::remote_address` deltas in the per-connection event loop. Not done in this commit.

### `failed_rebind_retains_old_socket_and_does_not_bump_counter`

This test depends on the OS rejecting bind to an in-use port. On most Unix-like OSes the bind-to-busy-port path returns `EADDRINUSE` cleanly. If a future platform supports port-stealing (`SO_REUSEPORT` etc. on FreeBSD configurations) and quinn's rebind succeeded anyway, this test would need a different conflict mechanism. Documented here so future portability work can adjust.

## References

- `MESH_ROUTING.md §4.2` — connection migration handles multihoming and mobility
- ADR-0051 — `quinn` glue (the layer this extends)
- RFC 9000 §9 — Connection Migration
- `quinn::Endpoint::rebind` — https://docs.rs/quinn/0.11/quinn/struct.Endpoint.html#method.rebind
- `draft-ietf-quic-multipath` — future work, out of scope for v1
