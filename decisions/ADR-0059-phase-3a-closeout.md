# ADR-0059 — Post-Handshake VC Presentation Protocol + Phase 3A close-out

**Status:** Accepted — wire carriers superseded by [ADR-0097](ADR-0097-federation-evidence-carriers.md); signing profile by ADR-0090
**Date:** 2026-05-24
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** `ROADMAP.md §7`; `ADMISSION.md §3`; `PROTOCOLS.md §4.1`; lessons **L4**, **L7**, **L9**, **L11**, **L15**, **L18**, **L26**

## Context

Phase 3A (`ROADMAP §7.1`) integrates the admission control plane with the mesh data plane. Up through Phase 2F the mesh operated in TOFU mode (`TrustMode::TofuOpen`): any peer holding a valid hybrid keypair was admitted. Phase 3 gates peer admission on a verified member VC so that Sybil resistance — formerly a property only of the admission layer — now extends to the mesh's peer-to-peer link layer.

The ROADMAP Phase 3A gate reads:

> Post-handshake VC exchange implemented and gated by feature flag; two nodes with valid VCs connect successfully; revoked VC rejected within 5 min; Re-Affirmation Credential accepted during partition.

## Decision

### 1. `prudent_mesh::trust` module

A new module (`crates/prudent-mesh/src/trust/`) owns all admission-integration logic so the admission crate remains a producer and the mesh crate remains the consumer. The admission crate is not modified by Phase 3A.

Sub-modules:

| File | Role | Phase |
|------|------|-------|
| `mod.rs` | `TrustMode` enum (moved from `tls::verifier`), `TrustError` | 3A.0 |
| `vc_present.rs` | `VcPresentation`, `VcResult`, `negotiate_vc()` | 3A.1 |
| `revocation.rs` | `RevocationMutation` wire type + propagation (stub) | 3B |
| `disaster.rs` | `CachedSnapshot`, `DisasterModeConfig` (stub) | 3D |

`TrustMode` is re-exported via `crate::tls::TrustMode` for backwards compatibility; existing QUIC transport code referencing `tls::TrustMode` is unaffected.

### 2. `TrustMode` variants

```rust
pub enum TrustMode {
    TofuOpen,                                         // Phase 2: any valid hybrid cert
    #[cfg(feature = "admission-trust")]
    AdmissionGated { verifier: Arc<Verifier>, required_scope: Scope },
    #[cfg(feature = "admission-trust")]
    Disaster { verifier: Arc<Verifier>, cached_snapshot: CachedSnapshot },
}
```

`AdmissionGated` and `Disaster` are feature-gated behind `admission-trust`. The base lane (no features) compiles and runs with only `TofuOpen` — no API breakage for consumers that don't need admission integration.

`TrustMode` implements `Clone` (for the `PeerEndpoint` builder) but uses a manual `Debug` impl because `Verifier` does not implement `Debug`.

### 3. Post-handshake VC presentation protocol

**Why stream 0, not datagrams:**
VC envelopes with X-Site TC chains are several KiB — larger than a typical QUIC datagram MTU. Streams provide reliable delivery and backpressure; datagrams are lossy. The protocol is a single round-trip per direction; stream overhead is negligible.

**Why symmetric:**
Prudent Mesh connections are peer-to-peer; both endpoints are equal. The QUIC initiator is not semantically different from the QUIC acceptor. Symmetric presentation avoids an asymmetric trust root.

**Protocol steps (QUIC bidi stream 0):**

1. TLS 1.3 handshake completes (L15 binding + hybrid delegation verified by `HybridCertVerifier`).
2. The initiator opens bidi stream 0; the acceptor accepts it.
3. Both peers **concurrently** write `VcPresentation` (length-prefixed 4-byte LE u32).
4. Both peers read the peer's `VcPresentation`.
5. Each peer runs `Verifier::verify` synchronously.
6. Both peers **concurrently** write `VcResult { accepted, error }`.
7. Both peers read the peer's `VcResult`.
8. Connection is `Trusted` only when **both** sides received `accepted = true`.

Concurrency in steps 3–4 and 6–7 is essential: a naive sequential protocol (initiator sends → acceptor sends → both read) deadlocks when both sides try to send before reading. `tokio::join!` runs both halves concurrently within one async call.

**L7 caps:**
- `MAX_VC_PRESENTATION_BYTES = 128 KiB` — generous for a chain of ~60 hops.
- `MAX_VC_RESULT_BYTES = 1 KiB` — boolean + optional error string.
- `MAX_VC_RESULT_ERROR_LEN = 512` — per-field cap on the human-readable error.

**L11 discriminated errors in `TrustError`:**

| Variant | Meaning |
|---------|---------|
| `PeerRejected { reason }` | The remote sent `VcResult { accepted: false }` (peer rejected our VC) |
| `PeerVcInvalid` | Our local verification of the peer's VC failed |
| `Stream(String)` | QUIC stream 0 I/O error |
| `Codec(String)` | dCBOR encode/decode failure |
| `Timeout` | VC exchange did not complete within the allotted window |
| `ConnectionClosed` | Connection closed before both sides completed VC exchange |

### 4. `PeerConnection::vc_negotiate`

Added to `crates/prudent-mesh/src/quic/transport.rs` behind `#[cfg(feature = "admission-trust")]`. Dispatches on `self.endpoint.trust_mode()`:

- `TofuOpen` → `unreachable!` (caller must check `requires_vc_exchange()` first).
- `AdmissionGated` → calls `negotiate_vc(connection, is_initiator, local_vc, verifier, required_scope, now_ms)`.
- `Disaster` → validates `cached_snapshot.is_valid_at(now_ms)`, then calls `negotiate_vc` with a placeholder `mesh.peer` scope (full Phase 3D scope logic deferred to 3D.1).

### 5. Runner integration: `TreeRunner::admit_direct_peer` / `admit_quic_peer_with_vc`

Two public methods added to `TreeRunner`:

- `admit_direct_peer(thumb) → bool` — unconditional, the QUIC-path equivalent of `TransportEvent::PeerUp`. Enforces `MAX_DIRECT_PEERS` cap (L7). Used by `TofuOpen` callers.
- `admit_quic_peer_with_vc(conn, thumb, is_initiator, local_vc, now_ms) → Result<(), TrustError>` — feature-gated. Calls `vc_negotiate`, bumps `vc_presentations_accepted/rejected_total`, then calls `admit_direct_peer` on success. Cap hit after successful VC is logged + metriced (not a `TrustError`).

The runner's event-loop still uses the actor-sim transport. Full QUIC-to-runner bridging (the accept-loop task that wires `PeerConnection` events into the runner mailbox) is deferred to Phase 2C+ integration; `admit_quic_peer_with_vc` provides the hook that bridging will use.

### 6. Phase 3 metrics (6 new counters)

Added to `MeshMetrics` (`crates/prudent-mesh/src/metrics/registry.rs`) and emitted by the Prometheus renderer (`format.rs`):

| Metric | Type | Description |
|--------|------|-------------|
| `vc_presentations_accepted_total` | counter | Post-handshake VCs that passed admission + were admitted to PeerTable |
| `vc_presentations_rejected_total` | counter | Post-handshake VCs that failed verification or were rejected by the peer |
| `revocations_received_total` | counter | RevocationMutation frames received + verified (Phase 3B) |
| `revocations_forwarded_total` | counter | RevocationMutation frames forwarded after local verification (Phase 3B) |
| `disaster_mode_active` | **gauge** | 1 when in Disaster Mode (Phase 3D), 0 otherwise. Alert if sustained > 72 h |
| `retroactive_ingestions_completed_total` | counter | Retroactive Rekor ingestions completed after Disaster Mode exit (Phase 3D) |

`disaster_mode_active` is a gauge (not a counter); the renderer emits `# TYPE ... gauge` to distinguish it from counters.

### 7. `admission-trust` Cargo feature

```toml
admission-trust = ["dep:prudent-admission"]
```

When disabled, `TrustMode` exposes only `TofuOpen` and the `vc_present` protocol is entirely absent from the binary. When enabled, `prudent-admission` is pulled in and all `AdmissionGated` / `Disaster` paths are compiled.

The `admission-bootstrap` feature (Phase 2E) also pulls `prudent-admission`; the two features are independent and both use `dep:prudent-admission` so Cargo deduplicates the dependency correctly.

## Consequences

**Positive:**
- Mesh peer admission is now Sybil-resistant when `AdmissionGated` mode is configured.
- The stream-0 protocol is testable end-to-end without requiring a running Rekor log or live status-list endpoint (in-memory mocks suffice per the integration test pattern).
- The `TrustMode` abstraction is symmetric; switching a fleet from TOFU to admission-gated is a single config parameter + restart.

**Negative / deferred:**
- The runner's full QUIC-to-runner bridging (the accept-loop task) is not yet wired; `admit_quic_peer_with_vc` is the hook for that work.
- Disaster-mode VC negotiation uses the `mesh.peer` scope as a placeholder; full Phase 3D scope logic is deferred to ADR-0062.
- Re-Affirmation Credential acceptance during partition is wired at the wire-type level (`rac_cbor` field in `VcPresentation`) but not exercised by the integration test (the RAC verification path lives in the admission `Verifier` and will be exercised in the Phase 3D test).

## Gate disposition

| Gate check | Result |
|------------|--------|
| Two nodes with valid VCs connect + exchange routing traffic | ✅ `accepts_mutual_valid_vcs` passes |
| Revoked VC rejected | ✅ `rejects_revoked_vc` passes — PeerVcInvalid on rejector, PeerRejected on initiator |
| Wrong-scope VC rejected | ✅ `rejects_wrong_scope_vc` passes |
| `GET /metrics` includes `vc_presentations_*`, `revocations_*`, `disaster_mode_active` | ✅ emitted by `format::render` |
| Base lane (no features) compiles clean | ✅ `cargo check -p prudent-mesh` |
| `admission-trust` lane compiles clean | ✅ `cargo check -p prudent-mesh --features admission-trust` |
| Existing test suite unaffected | ✅ full `cargo test -p prudent-mesh --features admission-trust` green |
