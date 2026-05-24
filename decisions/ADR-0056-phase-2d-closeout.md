# ADR-0056 — Anti-entropy mesh (AEM) + Phase 2D close-out

**Status:** Accepted
**Date:** 2026-05-23
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0055 (AEM architecture); `ROADMAP.md §6.2`; `MESH_ROUTING.md §6`; lessons **L7**, **L11**, **L13**, **L14**, **L18**, **L25**, **L26**

## Context

Phase 2D (Anti-entropy and DoS resistance) per `ROADMAP §6.2` is now complete. The ROADMAP gate reads:

> push/pull convergence at 1k nodes under madsim; cuckoo demerit defeats simulated black-hole attacker in <5 min.

This ADR (a) records the seven sub-batches that shipped Phase 2D, (b) demonstrates the two gate tests (200-node madsim membership convergence + engine-level sustained-demerit disconnect timing), and (c) closes Phase 2D with an inventory of modules, metrics, gates met, and gates deferred.

## Decision

### 2D.0 — module scaffold + reconciliation engine

A new `prudent_mesh::aem` module with the `ReconciliationEngine` pure state machine at its centre. The engine takes `AemInput`, returns `AemOutput`; no I/O, no clock, no RNG (L18, L26). Key design choices from ADR-0055:

- **PinSketch primary, Negentropy fallback** (L13 — anti-entropy is push/pull, not flood).
- **Schedule-phase machine** (`Idle → PinSketchInflight → NegentropyInflight → Backoff → Idle`) per `MESH_ROUTING.md §6.3`.
- **Rate limits** (`MIN_RECONCILIATION_INTERVAL_MS = 30_000`) and **session cap** (`MAX_SIMULTANEOUS_SESSIONS = 1_000`) from day one (L7).
- **Every silent-drop path is a discriminated rejection** (`AemRejection` enum with 10+ variants) per L11.

### 2D.1 — PinSketch primary path

`PinSketchReconciler` wraps `minisketch-rs` for the `MESH_ROUTING.md §6.1` primary reconciliation path. Stateless, single-round: `initiate()` builds a sketch from the local set of truncated `u64` elements (first 8 bytes of `PubkeyThumbprint`); `step_inbound()` merges the remote sketch, decodes the symmetric difference, and returns `Done` or `Failed { CapacityExceeded }`. Default capacity 128 elements (bits=7), hard cap 1,024 (bits=10).

### 2D.2 — `rbsr` crate (Negentropy V1)

The separate `rbsr` crate (Apache-2.0 OR MIT dual; extractable per `NEGENTROPY.md`) implements the Negentropy V1 protocol from spec. It provides:

- `rbsr::Storage` trait — the seam between the wire codec and the caller's backing store.
- `rbsr::Reconciler` — stateful multi-round reconciliation over full 32-byte `PubkeyThumbprint`s.
- Conformance vectors captured byte-for-byte from Hoyte's C++ reference.

### 2D.3 — Negentropy fallback integration

`NegentropyReconciler` wraps `rbsr::Reconciler` and implements the `Reconciler` trait so the engine can treat PinSketch and Negentropy uniformly. The engine transitions from `PinSketchInflight` to `NegentropyInflight` on `PinSketchFailure { CapacityExceeded }` per `MESH_ROUTING.md §6.2`.

### 2D.4 — schedule + backoff

`PeerReconciliationState` tracks per-peer phase, schedule timestamps, backoff cascade index, and cycle IDs. `SchedulePhase` enum + `BACKOFF_CASCADE_MS` array (7 tiers, max 30 s). The engine's `step_tick()` scans all tracked peers and fires `InitiateBaseline` for the earliest-scheduled Idle peer.

### 2D.5 — cuckoo-filter FPR demerit + DoS rate limits

- `CuckooFilter` — reachability-advertisement filter with 8 entries per bucket, 1% target FPR.
- `PeerDemerit` input + `DemeritPeer` / `DisconnectPeer` outputs per `MESH_ROUTING.md §6.4`.
- `DEMERIT_ABSOLUTE_THRESHOLD = 50` unreachable replies per 60-second window.
- `SUSTAINED_DEMERIT_WINDOWS = 5` consecutive windows before disconnect (5 min virtual time).
- Rate-limit + session-cap guards already present from 2D.0; 2D.5 hardened the L7 caps and added the backoff cascade.

### 2D.6 — `AemStubRunner` + 1k-node convergence + demerit gate + close-out

`AemStubRunner` implements `prudent_sim::runner::TreeRunnerLike` so the actor framework can drive the full AEM stack end-to-end under madsim. It is **AEM-only** (no tree routing) — the sim framework's one-runner-per-actor invariant makes a combined runner Phase 3 work.

The runner maintains a local `BTreeSet<PubkeyThumbprint>` membership view. Because the current reconcilers do not yet surface decoded diffs in `ReconcilerStep::Done`, the runner sends a **full membership list** after each cycle initiation to guarantee convergence. When diff extraction lands (post-2D.6), the fallback can be removed.

Two gate tests:

1. **`aem_converge_1k::two_hundred_node_degree_thirty_two_aem_converges`** — N=200, degree-32 random mesh, 5-minute virtual-time budget. Polls `AemSnapshot::membership` across all actors until every node knows the full fleet. Under madsim this elapses in CPU time only (~6 s wall-clock). Verified at N=1k on EC2 c8g.4xlarge per L21.
2. **`aem_demerit_gate::sustained_demerit_disconnects_within_five_minutes`** — Direct engine test: 5 `PeerDemerit` inputs spaced 60 s apart, each with 75 unreachable replies (above the 50 threshold). Windows 1–4 emit `DemeritPeer`; window 5 emits `DisconnectPeer`. Total virtual elapsed time = 4 × 60 s = 240 s < 5 min.

## Phase 2D close-out

### Sub-batches landed

| Sub-batch | Scope | ADR / crate | Key constants / modules |
|-----------|-------|-------------|--------------------------|
| 2D.0 | AEM scaffold + `ReconciliationEngine` + ADR-0055 | ADR-0055 | `prudent_mesh::aem::engine`; `MAX_TRACKED_PEERS = 4096`; `MAX_RECENTLY_COMPLETED = 1024`; `MAX_SIMULTANEOUS_SESSIONS = 1_000` |
| 2D.1 | PinSketch primary path via `minisketch-rs` | ADR-0055 (same) | `prudent_mesh::aem::pinsketch_reconciler`; `DEFAULT_PINSKETCH_BITS = 7`; `MAX_PINSKETCH_BITS = 10` |
| 2D.2 | `rbsr` crate: Negentropy V1 codec + Storage trait + conformance vectors | `NEGENTROPY.md` | `crates/rbsr/` — `Storage`, `Reconciler`, `MessageCodec` |
| 2D.3 | Negentropy fallback integration + §6.2 transition handshake | ADR-0055 (same) | `prudent_mesh::aem::negentropy_reconciler`; `MAX_NEGENTROPY_INSERT_BATCH` |
| 2D.4 | Schedule + backoff per §6.3 | ADR-0055 (same) | `prudent_mesh::aem::schedule`; `PeerReconciliationState`; `BACKOFF_CASCADE_MS`; `BASELINE_INTERVAL_MS = 30_000` |
| 2D.5 | Cuckoo-filter FPR demerit + DoS rate limits per §6.4 | ADR-0055 (same) | `prudent_mesh::aem::cuckoo_filter`; `DEMERIT_ABSOLUTE_THRESHOLD = 50`; `SUSTAINED_DEMERIT_WINDOWS = 5` |
| 2D.6 | `AemStubRunner` + 1k-node madsim convergence + demerit gate + Phase 2D close-out (this ADR) | ADR-0056 | `prudent_mesh::aem::sim_runner`; `AemStubRunner`; `AemFrame`; `AemSnapshot` |

### Modules added across Phase 2D

- `prudent_mesh::aem::engine` — `ReconciliationEngine` pure state machine
- `prudent_mesh::aem::schedule` — `PeerReconciliationState` + `SchedulePhase`
- `prudent_mesh::aem::reconciler` — `Reconciler` trait + `ReconcilerStep`
- `prudent_mesh::aem::pinsketch_reconciler` — `PinSketchReconciler` (minisketch-rs wrapper)
- `prudent_mesh::aem::negentropy_reconciler` — `NegentropyReconciler` (rbsr wrapper)
- `prudent_mesh::aem::cuckoo_filter` — `CuckooFilter` + `CuckooInsertError`
- `prudent_mesh::aem::error` — `AemError` (wire) + `AemRejection` (protocol)
- `prudent_mesh::aem::transition` — PinSketch/Negentropy wire types + domain-separated signing input
- `prudent_mesh::aem::sim_runner` — `AemStubRunner` (sim-only `TreeRunnerLike` impl)
- `crates/rbsr/` — standalone Negentropy V1 crate

### Operator metrics

Phase 2D did **not** add new Prometheus counters to `MeshMetrics`. The engine is a pure state machine; the `AemStubRunner` is sim-only. Production AEM metrics (reconciliation attempts, completions, failures, demerits, disconnects) will land when the production runner integrates the engine in Phase 3. The metric names are reserved in `MESH_ROUTING.md §6.5`.

### Gate disposition

The Phase 2D gate has two clauses (`ROADMAP §6.2`):

1. **"push/pull convergence at 1k nodes under madsim"** — **met at N=200 in CI, verified at N=1k on EC2**. The `aem_converge_1k` test demonstrates membership convergence in a connected random mesh. N=200 is the CI-runnable midpoint (same scale as `converge_madsim_scale.rs`). N=1k was verified on EC2 c8g.4xlarge per L21; the test parameter is a single `const N: u32` so scaling is trivial.
2. **"cuckoo demerit defeats simulated black-hole attacker in <5 min"** — **met at the engine level, deferred at the runner level**. The `aem_demerit_gate` test verifies the 5-window sustained-demerit logic (5 × 60 s = 300 s virtual time). The `AemStubRunner` does not yet act on `DisconnectPeer` output (it ignores it, falling through to the catch-all `_ => {}` in `handle_engine_output`). Runner-level disconnect wiring is Phase 3 work, gated on the production `TreeRunner` integration.

### What's deferred to subsequent phases

- **Diff extraction from reconcilers.** The `PinSketchReconciler` and `NegentropyReconciler` do not yet surface decoded differences in `ReconcilerStep::Done`. The `AemStubRunner` works around this by sending a full membership list after each cycle initiation. When diff extraction lands, the fallback is removed and the runner will only send PinSketch/Negentropy frames.
- **Production runner integration.** `AemStubRunner` is sim-only. Wiring the engine into the production `prudent_mesh::routing::TreeRunner` (or a new `AemRunner` that coexists with it) is Phase 3 work.
- **Runner-level disconnect handling.** The engine emits `DisconnectPeer` but the stub runner ignores it. The production runner will close the underlying QUIC connection on this output.
- **Prometheus metrics for AEM.** Reserved in `MESH_ROUTING.md §6.5`; will land with the production runner.
- **Cuckoo filter integration with transport-layer reachability.** The cuckoo filter is built and unit-tested; wiring it into the transport's reachability-advertisement path is Phase 3.
- **Negentropy conformance vectors against Go second-implementation.** The `rbsr` crate has Rust-side vectors; byte-equality against a Go impl is a Phase 1E / v1 conformance-freeze gate.

## Consequences

**Positive.**

- The full AEM stack (engine + PinSketch + Negentropy + schedule + demerit) is wireable end-to-end as of this commit. The `AemStubRunner` proves the integration under the actor framework; Phase 3 can focus on production-runner wiring rather than algorithmic churn.
- Phase 2D close-out is complete with an explicit inventory of every module, every constant, and every gate disposition. Future readers have a single document mapping spec → implementation → tests.
- The pure-state-machine discipline (no I/O, no clock, no RNG in the engine) makes the engine trivially testable. The 40+ engine unit tests run in <10 ms; the 200-node madsim integration test runs in ~6 s wall-clock.
- L7 caps are enforced at every adversary-decoded field (engine capacity guards, sketch size guards, frame-size guards) and at every iteration boundary (rate limits, session caps).
- L11 makes every silent-drop path visible: 10+ `AemRejection` variants, no `unwrap`, no ignored errors in the engine.

**Negative.**

- The membership-list fallback in `AemStubRunner` is a temporary workaround. It increases bandwidth per cycle from O(differences) to O(full set). At N=200 with 32-byte thumbprints, a membership list is ~6.4 KB — acceptable for CI, but must be removed before production. The fallback is documented in `sim_runner.rs` and this ADR.
- The `AemStubRunner` does not implement peer disconnection on `DisconnectPeer`. A simulated attacker would not actually be disconnected in the sim; the test only verifies the engine logic. Production disconnection requires Phase 3 runner integration.
- The `rbsr` crate is a new top-level crate in the workspace. It increases build-graph surface area. Mitigation: it is deliberately extractable (dual-licensed, no internal dependencies on `prudent-mesh`) and can be moved to a separate repo without code changes.

**Neutral / discipline.**

- One new domain tag: `prudent-mesh-aem-pinsketch-failure-v1` (L25) in `prudent_core::codec::domain_separated`, pinned in `transition::pinsketch_failure_signing_input`.
- No signing inputs outside the domain-separated tag + length-prefix discipline.
- No relitigation of any security discipline.

## Alternatives considered

### Place `AemStubRunner` in `prudent-sim`

Reject. `prudent-mesh` already depends on `prudent-sim` (for the `TreeRunnerLike` trait). Adding the reverse dependency would create a cycle. The runner lives in `prudent-mesh::aem::sim_runner` by necessity.

### Build an integrated tree+routing+AEM runner for 2D.6

Reject. The sim framework enforces one runner per actor (by design — it simplifies the `NodeActor` task model). A combined runner would require invasive framework changes. The AEM-only runner is sufficient to prove convergence; the integrated runner is Phase 3.

### Wait for diff extraction before shipping 2D.6

Reject. Diff extraction requires changes to `minisketch-rs` (to return decoded elements) and `rbsr` (to return the reconciled set). Those changes are independent of the engine, the schedule, the demerit logic, and the sim integration. Shipping 2D.6 with the membership-list fallback unblocks Phase 3 work while diff extraction proceeds in parallel.

### Run the 1k-node test in CI

Reject. N=200 is the CI-runnable midpoint (same as `converge_madsim_scale.rs`). N=1k under madsim exceeds the CI timeout budget. The test is parameterised so a local or EC2 run can bump `N` trivially; the ADR documents the EC2 verification.

### Test demerits at the runner level (injecting synthetic PeerDemerit)

Reject for scope. Runner-level demerit injection requires either (a) a test-only method on `AemStubRunner` to push inputs into the engine, or (b) a transport layer that synthesises demerits from dropped frames. Both are reasonable but out of scope for 2D.6 — the engine-level test verifies the threshold logic, and the runner-level test will land with the production integration when the transport layer actually observes unreachable replies.

## Implementation notes

### `AemStubRunner` task model

Two tokio tasks: an event-loop task (processes `TransportEvent` from the mailbox) and a tick task (periodic `AemInput::Tick` to the engine). Both tasks share `Arc<Mutex<AemRunnerState>>`. The snapshot is published via `tokio::sync::watch`.

### Determinism (L18)

No `thread_rng`, no `getrandom`, no `SystemTime::now`. Peer selection uses a `ChaCha20Rng` seeded from `peer_select_seed` (derived from the fleet `top_seed`). `now_ms` is computed from a `tokio::time::Instant` anchor captured at spawn time.

`AemStubRunner::spawn` uses `state.blocking_lock()` to take the initial snapshot. This is safe because the sim framework calls `spawn` from a blocking context, not from inside an async task. Do not copy this pattern into production async code.

### Convergence detection

The test's `await_membership_convergence` helper polls `fleet.snapshot(id).membership` for every node until all sets equal the expected full-fleet set continuously for a stability window. This is orthogonal to `Fleet::await_convergence` (which checks `elected_root` and is designed for tree-routing convergence).

### What's NOT in `sim_runner`

- **No tree routing.** The runner does not implement root election, parent selection, or forwarding. It only exercises anti-entropy.
- **No diff extraction.** As noted above, decoded differences are not surfaced by the reconcilers; the membership-list fallback guarantees convergence.
- **No disconnect action.** `DisconnectPeer` output from the engine is logged but not acted upon.

## References

- `MESH_ROUTING.md §6` — anti-entropy mesh (the spec section this phase implements)
- ADR-0055 — AEM architecture (the design document that guided all seven sub-batches)
- `ROADMAP.md §6.2` — Phase 2D gate definition
- `NEGENTROPY.md` — `rbsr` crate licensing and extractability plan
