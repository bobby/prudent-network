# ADR-0051 — `quinn` glue + `PeerTransport` for inter-peer QUIC (Phase 2C.4)

**Status:** Accepted — *carrier amended by ADR-0076 (control frames moved datagram→uni stream after the H1 bench `SendDatagram(TooLarge)` finding; data plane stays datagrams)*
**Date:** 2026-05-22
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0047 (Yggdrasil-class IP overlay), ADR-0048 (inter-peer datagram framing), ADR-0049 (hybrid TLS KEX config), ADR-0050 (hybrid TLS cert + verifier), ADR-0076 (control-frame carrier amendment); `MESH_ROUTING.md §4.1` (inter-peer QUIC link); lessons **L7** (size caps — inherited from framing module + quinn's own datagram negotiation), **L11** (discriminated outcomes), **L26** (no internal non-determinism in madsim-tested code), **L27** (negative invariants in tests), **L29** (PQ-signed control frames ride streams, not datagrams)

## Context

ADR-0048 specified the inter-peer wire framing; ADR-0049 / ADR-0050 specified the TLS layer the QUIC handshake terminates over. Phase 2C.4 is the glue that combines them into a working transport: a `quinn::Endpoint` bound to a UDP socket, accepting + originating connections under the prudent-mesh hybrid TLS configs, and carrying the leading-byte-tagged framed datagrams.

The roadmap's scope statement is precise: *"`quinn` server + client glue; `prudent_mesh::quic::PeerTransport` impl over the inter-peer link carrying the 2C.0 framed datagrams."* This sub-batch does NOT cover:
- `TreeRunner` integration over the real transport (the actor-sim transport is still authoritative for the routing-level tests until 2C.7).
- TUN integration (2C.5).
- Connection migration verification (2C.6).
- End-to-end `ping6` (2C.7).
- Bootstrap (Phase 2E).

The 2C.4 question that needed an explicit decision: **what shape should the public API take?** Three styles were on the table — fully-typed wrapper (every quinn surface re-exported through prudent-mesh types), thin pass-through (just an `Endpoint` factory + helper functions), or trait-object-driven `PeerTransport`.

## Decision

### Surface shape: thin wrapper around `quinn::Connection` + free `connect` / `accept`

The module's public surface is intentionally small (~150 lines of API):

```text
prudent_mesh::quic
├── endpoint
│   └── PeerEndpoint::bind(bind_addr, cert_bundle, network_gid,
│                           trust_mode, metrics) -> Result<Self, QuicError>
├── transport
│   ├── connect(&endpoint, peer_addr, server_name) -> Result<PeerConnection, QuicError>
│   ├── accept(&endpoint) -> Result<Option<PeerConnection>, QuicError>
│   └── PeerConnection
│       ├── send_root_announcement(envelope_bytes)
│       ├── send_peer_advertisement(envelope_bytes)
│       ├── send_data(ipv6_payload)
│       └── recv_frame() -> Result<Option<ReceivedFrame>, QuicError>
├── error::QuicError
└── ReceivedFrame ::= RootAnnouncement(Bytes) | PeerAdvertisement(Bytes) | Data(Bytes)
```

`PeerEndpoint` and `PeerConnection` wrap `quinn::Endpoint` / `quinn::Connection` (both `Arc`-shaped internally → cheap to clone, no internal lock contention). The send + receive surface speaks the `ReceivedFrame` enum — an owned `Bytes`-backed analogue of `prudent_core::routing::framing::InterPeerDatagram` — so callers can hold a frame across await points and clone for fan-out without re-decoding.

Why not a trait? The single concrete `PeerConnection` impl is enough for 2C.4 + 2C.7's TreeRunner integration. A trait would buy fakeability for tests, but the actor-sim already provides that contract for routing-level tests (`prudent_sim::peer::TransportRegistry`). Adding a trait here would force the routing layer to choose between two transport contracts, doubling the seam surface. We keep `PeerConnection` concrete; the routing layer remains transport-agnostic via the existing sim contract until 2C.7 explicitly wires them.

### Metrics

`MeshMetrics` gains 10 counters (4 + 6 framing counters, all atomic-u64 + Prometheus-text-rendered):

- `quic_handshakes_succeeded_total` — bumped on every successful inbound or outbound handshake.
- `quic_handshakes_failed_total` — single bucket for any handshake failure (cert mismatch, classical-only KX, peer disconnect mid-flight, transport setup error). The discriminated cause lives in operator error logs via `QuicError`. **Coarse-by-design**: a high-cardinality `{kind="..."}` Prometheus label invites the per-label-cardinality footgun; the discriminated cause is in logs already.
- `inter_peer_frame_unknown_tag_total` — the named counter `MESH_ROUTING §4.1` (and ADR-0048's note) references.
- `inter_peer_frame_decode_failed_total` — one bucket for `Empty` / `BodyTooLarge` / `DataFrameTooShort` (the three "malformed wire data" cases not already covered by unknown-tag).
- `inter_peer_frame_{root_announcement,peer_advertisement,data}_{sent,received}_total` — six per-frame-kind counters (one of each kind × direction).

The `FrameKind` enum in `prudent_mesh::metrics::registry` mirrors the leading-byte tags from `prudent_core::routing::framing`; the renderer fans out automatically.

### Discipline

- **L4** — inherited from ADR-0050's hybrid cert verifier; the QUIC handshake fails on classical-only KX (ADR-0049) or cert mismatch (ADR-0050). Both are exercised by the existing TLS module tests.
- **L7** — size caps inherited from `prudent_core::routing::framing::MAX_FRAME_BODY_LEN = 64 KiB` (ADR-0048) + quinn's transport-level datagram-size negotiation at handshake time. The transport layer does not introduce a new cap.
- **L11** — `QuicError` is fully discriminated: TLS config error / no initial cipher suite / cert build / IO / connect setup / connection state / send_datagram / framing decode. The `recv_frame` surface returns `Result<Option<ReceivedFrame>, QuicError>` where `Ok(None)` distinguishes "peer closed cleanly" from `Err(QuicError::Connection(_))` ("peer dropped"). Three-way return matches `Iterator::next`-style discipline.
- **L26** — the integration test is gated `#[cfg(not(madsim))]`. `aws_lc_rs` + tokio + quinn all consume internal `getrandom` during a real handshake; running these under madsim would trip the L18 determinism-check. **The library code itself contains no internal non-determinism** — the cert seeds + serial numbers come through `HybridCertParams`, the `MeshMetrics` is caller-supplied. The QUIC transport is consumable from any deterministic harness that supplies a hand-rolled fake `quinn::Endpoint` (out of scope for 2C.4).
- **L27** — every positive integration assertion is paired with a negative-invariant assertion: `quic_handshakes_failed_total == 0`, `inter_peer_frame_unknown_tag_total == 0`, `inter_peer_frame_decode_failed_total == 0`. A future regression that adds a spurious counter bump on the success path would fail the test.

## Consequences

**Positive.**

- The QUIC + framing path is wireable end-to-end as of this commit. Phase 2C.7's `TreeRunner` integration plugs into a stable concrete API; nothing about the surface should churn between 2C.4 and 2C.7.
- The metrics surface is honest — 10 new counters give operators visibility into every observable transport event without needing per-message tracing.
- Datagram-oriented send / receive matches the routing layer's loss-tolerance: every `RootAnnouncement` / `PeerAdvertisement` is signed + freshness-bounded, so a dropped datagram is replaced by the next one in the 30s ± 5s emission cadence. Data frames inherit IPv6's no-delivery-guarantee semantics (apps handle reliability above).
- The accept-loop is single-shot per call (`accept(&endpoint) -> Result<Option<PeerConnection>, _>`). The runner's accept-loop task calls this in a loop, dispatching each connection. This matches the existing `routing::runner::TreeRunner` event-loop pattern (`recv → step` per iteration) and keeps backpressure visible.

**Negative.**

- `PeerConnection` keeps a clone of `PeerEndpoint` for the metrics handle. Two `Arc` clones per connection (one for `quinn::Connection`, one for `PeerEndpoint`'s metrics). Not significant for the expected scale (≤ a few thousand peers per node per `MAX_PEERS`), but called out so future review doesn't tighten by passing `Arc<MeshMetrics>` directly and decoupling from the endpoint.
- The `unknown_tag` counter is bumped only when the framing decode reaches `UnknownTag`. Any other decode failure goes to `decode_failed`. The split is per `MESH_ROUTING §4.1`'s named counter; operators who want a single "bad data" counter sum the two.
- Connection migration is not verified. quinn enables migration by default on the server side (`migration: true` in `ServerConfig`), and the client side picks up path validation automatically. 2C.6 ships the explicit verification test under simulated path flap; until then the migration behaviour is "whatever quinn does," not "Prudent-tested behaviour."

**Neutral / discipline.**

- No new domain tags. No new signing inputs. The QUIC handshake's `CertificateVerify` signing input is RFC 8446's, signed by the **dedicated TLS Ed25519 keypair** per ADR-0050 — L25 stays satisfied without exception.
- The `accept` / `connect` free functions are deliberately not methods on `PeerEndpoint`. Both functions take `&PeerEndpoint` and return owned `PeerConnection` whose `PeerEndpoint` clone is independent. Future refactors that want to bundle accept-loop bookkeeping (e.g., a `quic::Server` struct holding accept state + per-peer routing) wrap these helpers without breaking the seam.

## Alternatives considered

### Trait-object `PeerTransport` with a fake for tests

Reject. The actor-sim already provides a fakeable transport contract for the routing layer (`prudent_sim::peer::TransportRegistry`). Adding a trait on the QUIC side means the routing layer chooses between two contracts — either the sim's or `dyn PeerTransport`. The right call is: routing layer uses the actor-sim contract for its own tests, and binds to the concrete `PeerConnection` at 2C.7 when end-to-end exercising is the goal. No trait needed.

### Per-stream QUIC framing instead of QUIC datagrams

Reject. ADR-0048 already committed to datagrams. The `MESH_ROUTING §4.1` rationale ("Dropped on QUIC datagram size overflow (the receiver re-derives state from later announcements)") relies on datagram semantics. Switching to streams would add ordering + reliability where the protocol doesn't want them.

### A separate `prudent-quic` crate

Reject. The QUIC transport is tightly coupled to `prudent_mesh::tls` (the cert + verifier types), `prudent_core::routing::framing` (the framing module), and `prudent_mesh::metrics` (the counter registry). Three cross-crate consumers and a single end-user (the future `TreeRunner` integration in 2C.7) — no reuse case justifies the workspace overhead. Keeping it in `prudent-mesh::quic` matches the existing module shape.

### Per-`QuicError`-variant Prometheus label

Reject. High-cardinality labels are a known operator footgun; the variant count is small but the bucketing is already done at the per-frame-kind axis. The single `quic_handshakes_failed_total` counter is the operator-facing summary; the discriminated cause is in error logs.

### Async-trait-based `recv` returning a Stream

Reject for 2C.4. `recv_frame -> Result<Option<ReceivedFrame>, QuicError>` is the smallest surface that supports the existing TreeRunner event-loop shape. A `Stream<Item = Result<ReceivedFrame, QuicError>>` would be ergonomic for fan-out, but the current routing runner's `select!` loop wants the bare async future. If 2C.7's wiring proves cumbersome, a Stream adapter is a 10-line addition on top.

### Defer metrics to 2C.4 close-out

Reject. ADR-0050 explicitly listed the QUIC handshake metrics as Phase 2C.4 scope ("Phase 2C.4 when the QUIC + observability layer lands"). Shipping the transport without the matching observability surface is the wrong ordering — it would mean the 2C.4 → 2C.7 integration window has no operator visibility, exactly when operators most need it.

## Implementation notes

### `aws_lc_rs` + tokio + quinn at runtime

The handshake path consumes `getrandom` inside `aws_lc_rs` (for ephemeral X25519 + ML-KEM-768 shares + AES-GCM nonces) and `OsRng`-equivalent inside quinn (for connection ID randomness + cert serials it doesn't actually mint in our case). These are intentionally NOT in the L18-determinism lane — production handshakes happen on real sockets in `cfg(not(madsim))` builds.

### `bytes::Bytes` for inbound datagrams

`quinn::Connection::read_datagram` returns `bytes::Bytes`. The framing decoder takes `&[u8]` and returns a borrowed `InterPeerDatagram<'_>`; we use `Bytes::slice_ref(&borrowed_body)` to produce an owned `Bytes` view of the body that can outlive the original `Bytes` only by sharing the same underlying refcount. This is zero-copy on the hot path.

### `PeerEndpoint::bind` accepts a single GID

Production deployments are single-network. A node that bridges two networks runs two `PeerEndpoint`s (each on its own UDP socket + each verifying against its own GID). The API doesn't try to multiplex.

### Server name (SNI) handling

`connect(addr, server_name)` passes `server_name` to quinn for the TLS SNI value. The prudent-mesh hybrid cert verifier doesn't gate on SNI (the L15 binding from the cert extensions is authoritative). Callers typically pass the peer's IPv6 address as the SNI string for operator-visibility; any non-empty string works.

### Connection lifecycle

`PeerConnection` does not eagerly close on `Drop`. quinn's `Connection` is `Arc`-shaped; the last clone going out of scope triggers a connection close. Callers that want explicit close can call `connection.quinn().close(...)` or let the `Drop` path handle it (the standard quinn pattern). The runner's accept-loop typically holds `PeerConnection` for the connection's lifetime.

### `ApplicationClosed` vs `LocallyClosed`

`recv_frame` maps both to `Ok(None)` — these are both "the connection ended cleanly," and the caller doesn't need to distinguish. Any other `quinn::ConnectionError` (timed-out, reset, transport error) surfaces as `Err(QuicError::Connection(_))`.

### What's deliberately deferred

- **TreeRunner integration.** 2C.7 wires the runner's event loop onto `PeerEndpoint::accept` + per-peer `PeerConnection::recv_frame`. The runner's existing actor-sim transport contract continues to drive the routing-level tests until then.
- **TUN device.** 2C.5 reads outbound IPv6 packets from `/dev/net/tun` (Linux) or `utun` (macOS), wraps them in `send_data`, and dispatches via the §3.5 forwarding decision. The address-thumbprint reverse lookup from 2C.1 is the consumer.
- **Connection migration verification.** 2C.6 exercises path flap + asserts p99 migration time within `MESH_ROUTING.md §4.2`'s "2× steady-state RTT" gate.
- **End-to-end `ping6`.** 2C.7 ties TUN + QUIC + routing together for the spec's end-to-end test.

## References

- `MESH_ROUTING.md §4.1` — inter-peer QUIC link
- `MESH_ROUTING.md §4.2` — connection migration (Phase 2C.6 deferred)
- `MESH_ROUTING.md §4.4` — TUN integration (Phase 2C.5 deferred)
- ADR-0048 — inter-peer framing (`prudent_core::routing::framing` is the only payload-encoder/decoder consumed here)
- ADR-0049 — hybrid TLS KEX config (the rustls configs this module wraps)
- ADR-0050 — hybrid TLS cert + verifier (the cert this module presents + verifies)
- ADR-0045 — `MeshMetrics` + Prometheus renderer (the counters surface extended here)
- RFC 9000 — QUIC
- RFC 9221 — Unreliable Datagram Extension to QUIC
- quinn 0.11.9 + quinn-proto 0.11.13 — the underlying QUIC stack
