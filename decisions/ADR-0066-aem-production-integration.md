# ADR-0066 — AEM production integration

**Status:** Accepted
**Date:** 2026-05-25
**Author:** Bobby Calderwood

## Context

The anti-entropy (AEM) `ReconciliationEngine` (`crates/prudent-mesh/src/aem/engine.rs`) is **sim-only** today: it is instantiated by `crates/prudent-mesh/src/aem/sim_runner.rs` for the actor-sim, but the production `TreeRunner` in `crates/prudent-mesh/src/routing/runner.rs` does not run AEM at all. The runner receives only routing + election frames; PinSketch / Negentropy reconciliation never happens on a real QUIC link.

Consequences of the gap today:

- `AemOutput::DemeritPeer { peer }` and `AemOutput::DisconnectPeer { peer }` are emitted only inside the sim (`aem/sim_runner.rs:478,482`) and dropped on the floor with a `tracing::warn!` line. The production runner cannot kick a peer for AEM-driven misbehaviour even when the engine signals it because the engine isn't running.
- `MESH_ROUTING §6` specifies "PinSketch first, Negentropy fallback" with a 30 s ± 5 s jitter per peer — the schedule and the reconciliation algorithm exist, but the production tick driver does not exist.
- The wire format has no tags for AEM frames. The framing module (`crates/prudent-core/src/routing/framing.rs`, ADR-0048) allocates `0x01` (RootAnnouncement), `0x02` (PeerAdvertisement), `0x03` (Data), `0x04` (RevocationMutation, ADR-0060) and treats every other leading byte as `UnknownTag` per L11.
- The production `TreeRunner` has no public peer-removal API. The only path that mutates `direct_peers` is the internal `TransportEvent::PeerDown` event (`runner.rs:565–583`), which also cleans up `authorized_roots` per ADR-0061. Any disconnect added after-the-fact MUST preserve that cleanup invariant or VC-attested admission becomes bypassable on reconnect.

This ADR pins the four design decisions that the Phase 3F sub-batches (`3F.0` through `3F.4`) implement.

## Decisions

### 1. Engine lives in `RunnerState`, not a separate actor

`ReconciliationEngine` is pure data + a step function. Election and revocation already share `Arc<Mutex<RunnerState>>`; AEM joins the same mutex rather than carving out a separate actor with its own mailbox + ordering.

Rejected alternative: a separate `AemRunner` actor that the production `TreeRunner` proxies. That doubles the actor-graph complexity and forces cross-actor message passing for `DemeritPeer` / `DisconnectPeer` outputs. The reconciler steps are already short and non-blocking; the existing mutex granularity is fine.

### 2. AEM runs on a third tick task at 30 s ± jitter

The existing `TreeRunner` has two tasks: `event_task` (event loop on the mailbox) and `tick_task` (election freshness, ~200 ms). AEM gets a third — `aem_tick_task` — running on its own schedule.

Rejected alternative: multiplexing AEM ticks into the existing election tick. The election tick runs every ~200 ms for snake-freshness; AEM runs every 30 s. Multiplexing would either over-tick AEM (200 ms is 150× faster than spec) or under-tick election (30 s is 150× slower than the current cadence). A third task is cheaper than the matching cost.

Jitter source: extend `NonceMaterial` (the existing per-tick L26 entry point on `RunnerConfig`) with an `aem_jitter_ms: u32` field, so all non-deterministic inputs stay in one struct. Tests + the madsim lane swap a deterministic factory; production uses a `getrandom`-fed closure.

### 3. Disconnect MUST emit synthetic `TransportEvent::PeerDown` BEFORE closing the QUIC connection

This is the security-sensitive ordering invariant. The production runner has no peer-removal API today; this ADR introduces `TreeRunner::disconnect_peer(peer)` whose implementation MUST:

1. Synthesize a `TransportEvent::PeerDown(peer)` and feed it through the runner's mailbox **first**, so the existing `runner.rs:565–583` cleanup (`direct_peers.remove`, `election.remove_authorized_root`) runs in its established order.
2. Look up the `PeerConnection` via a new `peer_connections: BTreeMap<PubkeyThumbprint, Weak<PeerConnection>>` field on `RunnerState` (populated on `admit_quic_peer_with_vc`).
3. Then call `connection.quinn().close(code, reason)`.

The synthetic-PeerDown-before-close ordering exists because `authorized_roots` (ADR-0061) gates V2 root-election acceptance. If the QUIC close happens first, the peer's `direct_peers` + `authorized_roots` entries remain stale until the close-side cleanup fires; an attacker re-connecting with the same `pubkey_thumbprint` in that window would skip VC re-verification because `authorized_roots` still contains them. ADR-0061's `PeerDown` cleanup at `runner.rs:565–583` exists precisely to prevent this; ADR-0066 preserves the invariant by routing the disconnect through the same cleanup path.

3F.3's integration test MUST assert `authorized_roots` is cleared after `disconnect_peer`, not just `direct_peers` — verification depth that L27 prescribes.

### 4. Inter-peer TLV tags `0x05 = AemPinSketch`, `0x06 = AemNegentropy`

The framing module allocates two new tags:

- `0x05 = TAG_AEM_PINSKETCH` — body is the raw PinSketch sketch bytes produced by `minisketch_rs` (already in use by `aem/pinsketch_reconciler.rs`).
- `0x06 = TAG_AEM_NEGENTROPY` — body is the raw Negentropy v1 message bytes produced by `rbsr` (already in use by `aem/negentropy_reconciler.rs`).

Both bodies are opaque to the framing layer; size cap is the existing `MAX_FRAME_BODY_LEN = 64 KiB`. No CBOR involvement at the framing layer; the algorithm-specific decoders own the inner shapes.

The sim's `AemFrame::MembershipList(Vec<PubkeyThumbprint>)` (`aem/sim_runner.rs`) — a full-membership-list fallback used to guarantee convergence in the sim because the reconcilers' `ReconcilerStep::Done` does not yet surface decoded diffs — is **NOT** ported to the production wire format. Going production-active is the trigger for the reconcilers to surface real diffs; the fallback's purpose ends here.

No locked vectors at `spec/vectors/routing/aem-*-frame-*.cbor`. The framing layer is intentionally not CBOR-encoded (one-byte tag + opaque body); existing routing vectors at `spec/vectors/routing/` are CBOR envelope bytes (RootAnnouncement, PeerAdvertisement, TreeCoordinate), not framed datagrams. Round-trip correctness lives in the `framing.rs` unit tests; Go-side ports replicate those tests.

## Sub-batch decomposition (L24)

| Sub-batch | Scope | Commit boundary |
|-----------|-------|-----------------|
| **3F.0** (this commit) | ADR + framing tag constants + encode/decode helpers + `InterPeerDatagram` enum extension + `FrameKind` variants + CDDL update + framing unit tests. **No `prudent-mesh` behaviour change.** | `feat(core): inter-peer TLV tags 0x05/0x06 for AEM (ADR-0066)` |
| **3F.1** | Embed `ReconciliationEngine` + reconcilers in `RunnerState`; spawn third tick task; extend `RunnerConfig` (`aem_tick_interval`, `aem_jitter_ms`); extend `NonceMaterial` with `aem_jitter_ms`. Refactor `sim_runner.rs` dispatch into a shared free function. Madsim tick-driver determinism test. | `feat(mesh): embed AEM ReconciliationEngine in production TreeRunner` |
| **3F.2** | Extend `RoutingFrame` with `AemPinSketch(Bytes)` / `AemNegentropy(Bytes)`; production event-loop dispatch; `PeerConnection::send_aem_pinsketch/_negentropy`; two-node madsim convergence + L27 oversize-sketch fallback test. | `feat(mesh): AEM frame dispatch + outbound send through QUIC` |
| **3F.3** | `TreeRunner::disconnect_peer` + `observe_peer_demerit` public methods; `peer_connections: BTreeMap<thumb, Weak<PeerConnection>>` on `RunnerState`; 3 new counters (`aem_peer_demerited_total`, `aem_peer_disconnected_total`, `aem_disconnect_close_failed_total`); wire `AemOutput::DemeritPeer` / `DisconnectPeer`. Integration test asserts **authorized_roots cleared** (not just direct_peers) AND state stays consistent when QUIC close fails. | `feat(mesh): AEM demerit + disconnect dispatch` |
| **3F.4** | 10-node madsim convergence under `MADSIM_TEST_NUM=10 MADSIM_TEST_CHECK_DETERMINISM=1`; ADR-0067 closeout; mark `ROADMAP §4.3` row LANDED. | `feat(mesh): Phase 3F closeout — AEM production-active (ADR-0067)` |

## Open follow-ups (not blocking 3F)

- **`DemeritPeer` forwarding-priority integration.** The engine signals "peer accumulated demerits" — 3F.3 implements this as `aem_peer_demerited_total++` only. Deprioritising forwarding through demerited peers is a separate decision; defer to a follow-up if operators ask for it.
- **`MembershipList` fallback removal.** The sim still uses the full-membership-list shortcut. Once 3F.2 proves the reconcilers' diff extraction is sound in production, the sim can drop the fallback too — separate cleanup.

## Lessons applied

- **L4**: AEM frame bodies ride the existing hybrid-cert TLS channel (ADR-0049/0050/0051), inheriting per-connection authentication — no per-frame signing required.
- **L7**: Body cap unchanged at `MAX_FRAME_BODY_LEN = 64 KiB`; the AEM-specific reconcilers internally cap PinSketch sketch elements and Negentropy batch sizes per their own ADRs (ADR-0055).
- **L11**: Unknown-tag rejection still applies to `0x00` and `0x07..=0xFF` per the existing `FramingError::UnknownTag` path; counters bump on receipt.
- **L18 / L26**: AEM tick uses `tokio::time::interval` + caller-supplied jitter (via `NonceMaterial::aem_jitter_ms`); no internal `getrandom` / `SystemTime`. Madsim deterministic.
- **L27**: 3F.3's integration test pins the negative invariant `authorized_roots.contains(peer) == false` after disconnect — not just the positive `direct_peers.contains(peer) == false`. Without it the ADR-0061 stripping defence would silently degrade.

## What this ADR does not do

- Does not change the AEM algorithm choice (PinSketch primary, Negentropy fallback per `MESH_ROUTING §6.2` / ADR-0055 stay).
- Does not address membership-state persistence across runner restarts (the engine's `BTreeSet<PubkeyThumbprint>` view is rebuilt from `PeerUp` events on restart; out of scope here).
- Does not specify rate limits on AEM frame floods (the per-source `RevMutRateLimiter` from ADR-0060 is a separate concern; AEM frames are point-to-point, not flooded).
- Does not implement deprioritised forwarding through demerited peers — see "Open follow-ups" above.
