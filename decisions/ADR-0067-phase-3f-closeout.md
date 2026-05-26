# ADR-0067 — Phase 3F Close-out: AEM Production Integration

**Status:** Accepted
**Date:** 2026-05-26
**Author:** Bobby Calderwood

## Context

Phase 3F integrates the anti-entropy (AEM) reconciliation engine into the production `TreeRunner`. Before 3F, the `ReconciliationEngine` (`crates/prudent-mesh/src/aem/engine.rs`) and the PinSketch / Negentropy reconcilers were sim-only — exercised by `crates/prudent-mesh/src/aem/sim_runner.rs` for actor-sim convergence tests but never instantiated by the production routing path. `AemOutput::DemeritPeer` / `DisconnectPeer` were dropped on the floor with `tracing::warn!` stubs. The mesh runtime had no public peer-removal surface for AEM-driven kicks.

ADR-0066 pinned the four design decisions:

1. AEM engine lives in `RunnerState`, mutex-shared with election + revocation.
2. Third tick task at 30 s ± jitter (independent of the ~200 ms election tick).
3. Disconnect: synthetic routing-state cleanup BEFORE QUIC close (load-bearing ordering invariant — closing first would leave `authorized_roots` stale through the cleanup window, letting a re-connecting attacker skip VC re-verification per ADR-0061).
4. Inter-peer TLV tags `0x05 = AemPinSketch`, `0x06 = AemNegentropy`.

Phase 3F implements those decisions across five sub-batches (3F.0 → 3F.4) under the L24 stop-and-report cadence, with one post-merge review-followup commit (`2a6a26a`) closing eight findings before this close-out.

## What Phase 3F Shipped

### 3F.0 (`c10d46c`) — Wire-format tags + ADR-0066

- `prudent-core::routing::framing`: tag constants `TAG_AEM_PINSKETCH = 0x05` / `TAG_AEM_NEGENTROPY = 0x06`; `encode_aem_pinsketch_frame` / `encode_aem_negentropy_frame`; `InterPeerDatagram::{AemPinSketch, AemNegentropy}` variants; `FramingError::UnknownTag` doc updated for new RESERVED range `0x07..=0xFF`.
- `prudent-mesh::metrics::FrameKind` + counter fields + emission.
- `prudent-mesh::quic::transport`: `ReceivedFrame::{AemPinSketch, AemNegentropy}`; `recv_frame` dispatch.
- `prudent-mesh::data_plane::forwarder`: control-frame arm extended.
- `spec/cddl/routing/datagram.cddl`: new rules + later rewritten header (review #1) to disclaim that the file is a structural enumeration, not an executable wire-format contract.
- Four unit tests covering round-trip + the renamed RESERVED-range negative.

### 3F.1 (`3b33e1f`) — `ReconciliationEngine` embedded + AEM tick task

- `RunnerState` gains `aem_engine`, `aem_pinsketch`, `aem_negentropy` (reconcilers initially `#[allow(dead_code)]` until 3F.2).
- `RunnerConfig::aem_tick_interval` (default 30s).
- `NonceMaterial::aem_jitter_ms` — extended the existing L26 entry point rather than introducing a parallel jitter factory. ~20 construction sites updated.
- `TreeRunner::aem_tick_task` — third `JoinHandle`. `Drop` aborts.
- `handle_aem_output` free function dispatches `AemOutput`. 3F.1 ship covered only `NoChange` / `Rejected` honestly; actionable variants log "deferred to 3F.2 / 3F.3" stubs.
- `aem_ticks_elapsed_total` counter so tests + operators can observe the third tick task.
- Single integration test under both tokio + madsim: `tests/aem_tick_driver.rs`.

### 3F.2 (`1a0f295`) — Inbound + outbound AEM frame dispatch

- `RoutingFrame::{AemPinSketch, AemNegentropy}` variants.
- `handle_frame` arms: feed `AemInput::{PinSketchReceived, NegentropyFrame}` to engine; on `NoChange` walk the reconciler `step_inbound` to surface `Done` (cycle complete) / `Failed` (transition to fallback) / `Continue { reply }` (Negentropy multi-roundtrip).
- New-peer signal: `PeerAdvertisement::Inserted` outcome feeds `AemInput::PeerAdvertisementNewThumb { peer, jitter_ms }` to engine.
- `execute_aem_output` free function (renamed from `handle_aem_output`) actually emits outbound frames via `initiate_pinsketch` / `initiate_negentropy` / `send_aem_frame` helpers. The `CycleCompleted` arm publishes a runner snapshot.
- `PeerConnection::send_aem_pinsketch` / `send_aem_negentropy` in `quic/transport.rs` for the QUIC integration path.
- `event_task` mints `NonceMaterial` per `TransportEvent` so a single event's AEM dispatches share one L26 jitter.
- Two-node loopback test (`tests/aem_frame_dispatch.rs`, both runtimes): asserts frames flow bidirectionally + L27 negative `aem_pinsketch_decode_failed_total == 0`.
- New ROADMAP §4.3 OPEN row tracks the **AEM reconciler diff extraction** gap (see "Known Limitations" below).

### 3F.3 (`62ae010`) — Demerit + disconnect dispatch (security-sensitive)

- `RunnerState::peer_connections: BTreeMap<PubkeyThumbprint, quinn::Connection>` — populated by `admit_quic_peer_with_vc` on the admission-trust success path.
- `TreeRunner::disconnect_peer(peer)` — public async. **Cleans up routing state (`direct_peers` + `authorized_roots`) BEFORE closing QUIC.** The ADR-0066 §3 ordering invariant.
- `TreeRunner::observe_peer_demerit(peer)` — public sync; counter-only.
- `TreeRunner::{is_authorized_root, has_direct_peer, has_peer_connection_registered}` — test-friendly snapshots.
- `cleanup_after_peer_down(s, peer)` free fn extracted; shared by event-task `PeerDown` arm + `disconnect_peer` + `execute_aem_output::DisconnectPeer` branch (review-followup `2a6a26a` finding #5 hoisted the disconnect-ordering logic into shared helpers so the load-bearing sequence cannot drift across paths; both call sites carry `LOAD-BEARING-AEM-DISCONNECT-ORDERING` grep markers).
- Three new discriminated counters (L11 visible-not-silent): `aem_peer_demerited_total`, `aem_peer_disconnected_total`, `aem_disconnect_close_failed_total`.
- `sim_runner.rs` "deferred to Phase 3" warn-lines replaced with production-path doc references.
- 4 integration tests (`tests/aem_peer_disconnect.rs`, both runtimes): observe-demerit-only / disconnect-clears-both / idempotent-disconnect / unknown-peer-safe. The load-bearing assertion is L27: `is_authorized_root(peer) == false` after disconnect (not just `has_direct_peer(peer) == false`).

### 3F.4 (this commit) — 10-node madsim convergence + close-out

- `tests/aem_production_convergence.rs` — 10-node ring under madsim asserts every node's AEM tick fires, frames flow ring-wide, and the L27 negatives (no decode failures, no spurious demerits/disconnects). Passes under `MADSIM_TEST_NUM=10 MADSIM_TEST_CHECK_DETERMINISM=1` (20 iterations, all deterministic).
- This ADR (`ADR-0067`).
- ROADMAP §4.3 "AEM-driven peer disconnect" OPEN row → LANDED.

## Known Limitations (deferred to v1 follow-ups)

These were called out honestly in the sub-batch commits + the ADR-0066 "Open follow-ups" section; tracked as ROADMAP §4.3 OPEN rows so they don't rot:

- **AEM reconciler diff extraction** (`ReconcilerStep::Done` carries no decoded diff). Production AEM exchanges frames, engine cycles complete, all counters bump, but `peer_table` is grown only by direct `PeerAdvertisement` reception today. The AEM channel provides zero convergence redundancy above the direct-PeerAd channel until diff extraction lands. The sim's `MembershipList` fallback is deliberately NOT ported per ADR-0066 §4.
- **Forwarding-priority deprioritisation of demerited peers** — 3F.3 bumps the demerit counter but does not influence forwarding decisions. Separate follow-up if/when operators ask.
- **Honored `fire_at_ms` jittered scheduling for `InitiateExpedited`** — 3F.2's dispatch collapses `fire_at_ms` to fire-now; baseline jitter via `NonceMaterial::aem_jitter_ms` is honored, but the expedited path's per-event jitter is not. ADR-0055 §6.3's 100–500 ms target is approximated rather than enforced.
- **Natural QUIC close events not yet wired into the cleanup path** — the synthetic-PeerDown-before-close ordering preserves correctness for future revisions that observe natural close events; today no such observer exists. The invariant is future-proofing.

None of these limitations affect 3F.4 close-out: the wire protocol is end-to-end, deterministic across madsim seeds, and the security-sensitive disconnect path is correct under both the observable sim-path test (`tests/aem_peer_disconnect.rs`) and the load-bearing code-level invariants documented in `ADR-0066 §3` + the `LOAD-BEARING-AEM-DISCONNECT-ORDERING` markers.

## Gate Disposition

| Gate | Result |
|------|--------|
| `cargo test -p prudent-mesh --test aem_tick_driver` (tokio + madsim) | ✅ Pass |
| `cargo test -p prudent-mesh --test aem_frame_dispatch` (tokio + madsim) | ✅ Pass |
| `cargo test -p prudent-mesh --test aem_peer_disconnect` (tokio + madsim) — 4 tests | ✅ Pass |
| `cargo test -p prudent-mesh --test aem_production_convergence` (madsim) | ✅ Pass |
| `RUSTFLAGS="--cfg madsim" MADSIM_TEST_NUM=10 MADSIM_TEST_CHECK_DETERMINISM=1 cargo test -p prudent-mesh --test aem_production_convergence` | ✅ Pass (10 seeds × determinism check = 20 deterministic iterations) |
| `cargo test -p prudent-mesh --features admission-trust,admission-bootstrap` (full suite) | ✅ Pass |
| `cargo build -p prudent-mesh --no-default-features` | ✅ Clean |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | ✅ Clean |
| `cargo fmt --all -- --check` | ✅ Clean |

## Lessons Applied (cross-cutting across 3F)

- **L4 (hybrid signatures)** — N/A at the AEM layer; AEM frames ride the existing hybrid-cert TLS channel and inherit per-connection authentication. No per-frame signing.
- **L7 (size caps)** — Body cap `MAX_FRAME_BODY_LEN = 64 KiB` shared with other frame types; per-algorithm caps live in the reconcilers per ADR-0055. Review-followup #2 added `debug_assert!` belt-and-braces at both AEM frame-send sites that the reconciler output fits — catches a future reconciler-cap drift before it silently exceeds the framing cap.
- **L11 (visible-not-silent)** — Every `AemOutput` variant has a dispatch arm. Five new counters this phase: `aem_ticks_elapsed_total` (3F.1), `aem_peer_demerited_total` / `aem_peer_disconnected_total` / `aem_disconnect_close_failed_total` (3F.3). The convergence-gap and `fire_at_ms`-approximation limits are documented in both source comments and ROADMAP rows — no silent regressions hidden behind a green CI badge.
- **L18 / L26 (determinism + caller-supplied non-determinism)** — `NonceMaterial::aem_jitter_ms` is the single L26 entry point for AEM tick + new-peer jitter, sourced through the same `mint_nonce` closure as the election epoch. No internal `getrandom` / `SystemTime`. Proven across 10 seeds × 2 iterations in `aem_production_convergence` under `MADSIM_TEST_CHECK_DETERMINISM=1`.
- **L24 (stop-and-report sub-batches)** — 3F.0 → 3F.4 each landed as its own commit; the post-merge review-followup (`2a6a26a`) landed before 3F.4 close-out. The review caught two real security findings (#5 disconnect-helper extraction, #6 two-lock race in `admit_quic_peer_with_vc`) that the inline implementation under L24 would have shipped to production undiscovered without the cadence.
- **L27 (negative invariants)** — Every AEM test asserts negative invariants alongside positives: `aem_pinsketch_decode_failed_total == 0` on the clean path, `aem_peer_demerited_total == 0` / `aem_peer_disconnected_total == 0` in the 10-node clean ring, `is_authorized_root(peer) == false` after `disconnect_peer` (not just `has_direct_peer(peer) == false`). The load-bearing `authorized_roots` assertion is what ADR-0061's `PeerDown` cleanup is in place to protect.
- **L28 (dedicated failure counters)** — Each failure mode gets its own counter: `aem_peer_demerited_total` ≠ `aem_peer_disconnected_total` ≠ `aem_disconnect_close_failed_total`. No counter does double duty; differentials supplemental tripwires only.

## What Phase 3F Does Not Do

Honest scope boundaries:

- **Does not achieve real membership convergence via PinSketch / Negentropy** — the reconcilers' `ReconcilerStep::Done` carries no decoded diff. Frames flow; memberships don't merge. Per ROADMAP §4.3 OPEN.
- **Does not implement forwarding-priority deprioritisation of demerited peers** — the engine signals demerits and the runner bumps the counter; influencing route selection is a separate follow-up.
- **Does not exercise the actual `quinn::Connection::close` path under test** — the sim has no QUIC connections, so `tests/aem_peer_disconnect.rs` validates the routing-state side (which is the security-sensitive piece) without the wire-side close. Real QUIC close coverage lands when the production deployment wires `admit_quic_peer_with_vc` against a live `PeerEndpoint`.
- **Does not auto-detect Rekor unreachability for transitive AEM-via-admission interactions** — AEM is unaware of the admission layer's disaster mode; the engine just sees peer-thumbprint inputs.
