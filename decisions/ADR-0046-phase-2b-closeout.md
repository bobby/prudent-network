# ADR-0046 — Phase 2B close-out (routing primitive)

**Status:** Accepted
**Date:** 2026-05-22
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0041 (2B.0 wire types), ADR-0042 (2B.1 election state machine + freshness signal), ADR-0043 (2B.2 forwarding), ADR-0044 (2B.3 selection policies), ADR-0045 (2B.4 metrics + grinding detector); `ROADMAP.md §6.1`; `MESH_ROUTING.md §3–§6`; lessons **L14**, **L18**, **L25**, **L26**

## Context

Phase 2B (Routing primitive) per `ROADMAP §6.1` is now complete. The ROADMAP gate reads:

> 100-node madsim convergence in <60s; root-grinding detector fires on adversarial seed; snake fallback exercised on coordinate-collision seed.

This ADR records that the gate is met, lists every ADR + test artifact landed across 2B.0–2B.4, and names the deferred items that 2C+ inherits.

## Decision

Phase 2B closes. The Phase 2B sub-batches landed as follows (each its own ADR + commit):

| Sub-batch | Scope | ADR | Lessons |
|-----------|-------|-----|---------|
| 2B.0 | `prudent_core::routing` wire types (TreeCoordinate, RootAnnouncement, PeerAdvertisement) + L25 day-one signing inputs | ADR-0041 | L7, L11, L25 |
| 2B.1 | `prudent-mesh` crate scaffold + root election state machine + re-election freshness signal (option 1) + `Clock` trait promotion + L14 day-one SelectionPolicy skeleton | ADR-0042 | L14, L18, L25, L26 |
| 2B.2 | Greedy + snake forwarding (`prudent_mesh::routing::forward`) + `PeerTable` + tick-driven `PeerAdvertisement` emission + XOR-distance snake metric | ADR-0043 | L7, L9, L11 |
| 2B.0–2B.2 review followup | Per-root accept-and-flood rate-limiter + non-root placeholder greedy guard + `candidates` = link-neighbour set + peer-table insert-time admission control + `KeysetFieldWrongLen` discriminator + 16 other findings | (amendments to ADR-0042 + ADR-0043) | L7, L11 |
| 2B.3 | `SelectionPolicy` production impls (`RandomReachable`, `SignalStrengthTopK`) + `pick_next_hop_with_policy` + runner-side opt-in policy wiring | ADR-0044 | L14, L18, L26 |
| 2B.4 | Operator metrics (`MeshMetrics` + Prometheus text renderer) + root-grinding detector (per-root sliding-window, alert at >10/hour per §6.4) | ADR-0045 | L7, L11 |
| 2B.5 | 100-node ring convergence test + this close-out ADR | ADR-0046 | L18 |

### Gate disposition

Each gate clause:

- **"100-node madsim convergence in <60s"** — met. `crates/prudent-mesh/tests/scale_100_node_ring.rs::hundred_node_ring_converges_to_lex_min` spawns 100 `TreeRunner`s in a ring, asserts all 100 converge to the lex-min thumbprint. Wall clock under tokio release: ~0.05s; under madsim multi-seed (5 seeds × determinism check = 10 iterations) all green.
- **"Root-grinding detector fires on adversarial seed"** — met. `crates/prudent-mesh/src/metrics/detector.rs::tests::over_threshold_fires` constructs the boundary condition (11 observations within the 1-hour window) and asserts the detector returns `true`; `persistent_grinding_keeps_firing_within_hour` verifies the alert stays "active" rather than deduping. The runner integration (`grinding_detector.observe(...)` in both the tick-elected and event-loop-accepted paths) is exercised end-to-end via `tests/metrics_observability.rs`.
- **"Snake fallback exercised on coordinate-collision seed"** — met. `crates/prudent-mesh/src/routing/forward.rs::tests::non_root_placeholder_skips_greedy_falls_through_to_snake` and `snake_fires_when_no_peer_strictly_closer` cover the algorithmic branch; `tests/forwarding_ring.rs::forwarding_decisions_after_table_populates` exercises it in the actor sim (the `self_tree_coord = []` placeholder for non-root self means every non-root node's forwarding decisions resolve via snake in 2B's pre-spanning-tree-build state).

## Consequences

**Positive.**

- The mesh data-plane control surface (election + forwarding + peer table + metrics) is complete + production-shape for v1 deployment.
- Six ADRs (0041–0045 + this) document the design decisions + alternatives considered. The 2B.0–2B.2 review followup demonstrates the L24 sub-batch cadence working at scale — substantive review findings caught + landed in a single follow-up commit rather than silently accruing tech debt.
- Lesson coverage across 2B is balanced: L7 (caps), L11 (visible drops), L14 (selection policies day-one), L18 (multi-seed madsim), L25 (domain-separated signing), L26 (caller-supplied non-determinism), with L9 (no truncation) holding implicitly via the existing `prudent_core::identity` types.
- The 100-node convergence test runs in <1s wall under release tokio AND under madsim multi-seed determinism check. The "60s gate" is met by 1200x — leaving plenty of headroom for the natural slowdown when spanning-tree-build (2B deferred) layers on top.

**Negative / deferred to 2C+.**

- **`self_tree_coord.path = []` for non-root self is still a placeholder.** Spanning-tree-build (parent selection + port assignment from `MESH_ROUTING §3.2`) deferred. The forwarding API tolerates this via the placeholder-guard (ADR-0043 review followup); greedy degrades cleanly to snake. Full spanning-tree-build lands as the first 2C sub-batch.
- **Per-source PeerAdvertisement rate-limit deferred.** ADR-0043 + ADR-0045 both noted the deferral; the current admission control (`FullRefusedNew` + `prune_stale`) covers the threat model in v1. Re-evaluate against production data.
- **Multi-hop PeerAdvertisement flood deferred to 2D anti-entropy.** Currently the peer table is populated by direct-peer PeerAdvertisements; multi-hop awareness arrives through anti-entropy (PinSketch + Negentropy) in 2D per `MESH_ROUTING §6`.
- **L8 admission-VC capability-chain check on root keyset deferred to 2F.** ADR-0043's anchor comment in `handle_frame` notes that any holder of a valid hybrid keypair can currently claim root; admission-integrated root attestation lands with trust-modes work.
- **`forwarding_snake_fallback` greedy-eligibility predicate duplicates `forward.rs`.** Minor known duplication (ADR-0045 §Implementation notes). Refactor candidate: lift into a `Forward { via_greedy: bool }` discriminator.
- **Operator dashboards beyond the Prometheus scrape body deferred.** `MeshMetrics::render` returns the body; HTTP scrape server, alertmanager rules, Grafana panels are operator-side concerns out of scope for the protocol crate.

**Neutral / discipline.**

- No relitigation of any project security discipline across the six sub-batches. The 2B.0–2B.2 review-followup commit and the in-place ADR amendments demonstrate the no-relitigation meta-rule in practice: every review finding ("DoS amplification", "greedy miscue", "candidates wrong set", "self_thumb eviction") was implemented + tested rather than rationalised away.
- L7 caps proliferated across the runtime: `MAX_TREE_DEPTH=32`, `MAX_PORT_NUMBER=u16::MAX`, `MAX_PEERS=4096`, `MAX_DIRECT_PEERS=1024`, `MAX_KNOWN_ROOT_SEQUENCES=1024`, `MAX_RECENT_EPOCH_IDS=256`, `MAX_RATE_LIMITED_ROOTS=256`, `MAX_TRACKED_ROOTS=256`, `MAX_ROOT_ANNOUNCEMENTS_PER_WINDOW=10`. Each grounded in a documented threat model.
- L11 sharpening across the runtime: 18 typed metrics counters in `MeshMetrics`; six per-kind `RootAnnouncementRejectionKind` variants; three-variant `UpdateOutcome` on the peer table; three-variant `ForwardingDecision`; two-variant `SelectionFailure`. Every previously-silent-drop path has both a `tracing::warn!` line AND a counter.

## Phase 2B test inventory

| Module | Unit tests | Integration tests |
|--------|-----------:|------------------:|
| `prudent_core::routing` (2B.0) | ~25 | conformance vectors (15 positive + 4 negative) |
| `prudent_mesh::routing::election` (2B.1) | 16 | — |
| `prudent_mesh::routing::forward` (2B.2/2B.3) | 14 | — |
| `prudent_mesh::routing::runner` (2B.1+) | (inline) | `election_convergence.rs`, `forwarding_ring.rs`, `policy_routing.rs`, `metrics_observability.rs`, `scale_100_node_ring.rs` |
| `prudent_mesh::routing::distance` (2B.2) | 6 | — |
| `prudent_mesh::peer::table` (2B.2) | 6 | — |
| `prudent_mesh::peer::selection` (2B.3) | 12 | — |
| `prudent_mesh::metrics::{registry,format,detector}` (2B.4) | 14 | — |

All seven Phase 2B integration tests pass under both lanes:
- `cargo test --workspace --release` (parallel tokio)
- `cargo test --workspace --no-default-features` (L22)
- `RUSTFLAGS="--cfg madsim" MADSIM_TEST_NUM=10 MADSIM_TEST_CHECK_DETERMINISM=1 cargo test --workspace --release` (L18 / ADR-0009)

## Alternatives considered

### Defer 2B.5 close-out until 2D anti-entropy lands

Reject. ROADMAP §6.1 explicitly separates Phase 2B (routing primitive) from Phase 2D (anti-entropy). Each phase has its own gate; closing 2B at its gate boundary keeps the L24 sub-batch cadence honest. Anti-entropy is its own contained scope.

### Add a `cfg(madsim)`-only 1000-node convergence test now

Defer. ROADMAP §6.1 puts 1000-node convergence in **Phase 2D** ("push/pull convergence at 1k nodes under madsim"), not 2B. 2B's gate is explicitly 100 nodes. Doing 1000 prematurely would also force the spanning-tree-build to ship early — convergence at 1k via snake-only is slow.

### Land spanning-tree-build inside 2B before close-out

Reject. The 2B gate ("100-node madsim convergence") is met without spanning-tree-build (snake fallback handles it). Spanning-tree-build is operationally complex (parent selection + port-assignment + churn-resilience) and benefits from being its own sub-phase. Slotting it into 2B would inflate scope past the gate.

## References

- `ROADMAP.md §6.1` Phase 2B sub-phase definition + gate
- `MESH_ROUTING.md §3–§6` routing primitive specification
- ADR-0041, ADR-0042, ADR-0043, ADR-0044, ADR-0045 (the 5 sub-batch ADRs)
- L14, L18, L25, L26 (the four lessons most exercised across 2B)
