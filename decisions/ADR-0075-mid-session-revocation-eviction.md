# ADR-0075 — Mid-session revocation eviction (disconnect-sweep by revoked thumbprint)

**Status:** Superseded by ADR-0114 for the native daemon
**Date:** 2026-06-01
**Deciders:** Bobby Calderwood
**Related:** ADR-0059 (post-handshake VC presentation / admission gate), ADR-0060 (RevocationMutation flood), ADR-0061 (PeerDown VC re-verification), ADR-0066 (disconnect_peer ordering), ADR-0024 (RevocationPoller). Closes issue #11 (eviction loop wired + tested end-to-end at the daemon level; the production signal *source* is dormant pending real status polling — see Scope/Consequences); ADR-0074 deferred this.

## Context

A peer admitted to the `PeerTable` was **never evicted if its credential was revoked after the connection was established** (issue #11). The admission gate (`negotiate_vc`, ADR-0059) runs only at connection time — in `daemon/runtime.rs` it gates *before* register + `PeerUp`. The `RevocationMutation` flood (ADR-0060) propagates an *opaque* status-list mutation by `mutation_id` (well-tested by `revocation_propagation.rs`, 200–10k-node rings) but the runner floods by id and never parses *which* subject is revoked, so the flood alone cannot drive eviction. The verified VC is not retained past the gate. Net: revocation latency for an already-connected peer was unbounded — a real gap for a control plane whose headline property is partition-tolerant revocation.

## Decision

1. Add **`TreeRunner::disconnect_revoked(&self, revoked: &HashSet<PubkeyThumbprint>) -> usize`**: snapshot the currently-connected `direct_peers`, intersect with `revoked`, and `disconnect_peer` each match (returns the count evicted). Eviction is **keyed by `PubkeyThumbprint`** — the existing `PeerTable` / `direct_peers` key — so it needs **no retained VC and no parsing of the opaque flood body**. It reuses `disconnect_peer`'s load-bearing routing-cleanup-before-QUIC-close ordering (ADR-0066 §3), so a re-connecting attacker with the same thumbprint still hits ADR-0061's `PeerDown` VC re-verification.
2. The daemon runtime runs a **revocation-sweep task** subscribing to a revocation signal — a `tokio::sync::watch` of the current revoked-thumbprint set — and calls `disconnect_revoked` on each update. The signal's **source is a `RevocationPoller`** (ADR-0024), the same status-list-polling machinery the consumer agents already consume; the mesh daemon becomes another subscriber. This keeps the status-list logic in one place (the poller, already built + tested) and the data plane a pure consumer.
3. A dedicated `peer_revocation_evicted_total` counter (L11 / `feedback_dedicated_failure_counters`) records evictions distinctly from AEM-driven `disconnect_peer` calls.

**Scope (landed).** Both halves are now in: (a) the eviction *mechanism* — `TreeRunner::disconnect_revoked` + the `peer_revocation_evicted` counter, with a runner-level test; and (b) the *daemon wiring* — `AdmissionContext` carries a `revoked_rx` watch receiver, `run_runtime` wraps the runner in `Arc` and spawns a `revocation_sweep_loop` that calls `disconnect_revoked` on each signal change, and a daemon-level end-to-end test (`runtime_admission_e2e::revocation_signal_evicts_connected_peer`) connects two admission-gated daemons and proves eviction. The one piece still dormant is the production signal *source*: `run_daemon` holds the sender but nothing drives it yet, because production's verifier uses the empty status stub (`trust_anchors::build_trust_mode` — the daemon "admits nothing in production yet"). A `RevocationPoller` over a real status provider replaces that holder when status polling lands — the **same** gating as the admission gate itself, not specific to eviction.

## Why eviction-by-thumbprint (not re-verify-all or parse-the-flood)

The thumbprint is what the `PeerTable` is keyed by and what a `RevocationPoller` already surfaces in `AgentState::revoked_thumbprints`. So the moment "peer X is revoked" is known, eviction is a direct lookup — no VC re-verification pipeline, no status-cache application of the opaque mutation, and no dependency on the (separate, still-TODO) `RevocationMutation` inclusion-proof verification at the QUIC receive path.

## Consequences

**Positive.** Mid-session revocation now evicts connected peers; latency is bounded by the poller tick. Reuses `disconnect_peer` (ordering-safe) and the `RevocationPoller` (status logic). No new VC-retention state on the hot path.

**Negative / residual risk.** Eviction latency is the poller interval, not instantaneous on a flood — acceptable (revocations are rare; PROTOCOLS budget is a few/day). The `RevocationMutation` flood remains a *propagation* primitive whose inclusion-proof verification + status-cache application stay separately TODO; this ADR deliberately does **not** couple eviction to that unfinished path. If a future design wants flood-triggered (vs. poll-triggered) eviction, it builds on the same `disconnect_revoked` mechanism.

## Alternatives considered

- **Re-verify all connected peers' VCs on a revocation signal.** Rejected for this increment: requires retaining each peer's VC envelope+chain past the gate (new hot-path state) and a status-cache the signal updates, for no correctness gain over thumbprint-keyed eviction when the revoked set is already known.
- **Parse the opaque `RevocationMutation` body to extract the revoked subject + evict on flood receipt.** Rejected: couples eviction to opaque-body parsing and the TODO inclusion-proof verification; the flood is keyed by `mutation_id`, not subject, by design.
- **Periodic blind re-verification sweep (timer only).** Subsumed: the poller-driven signal is the trigger; a bare timer adds latency without the poller's delta.

## Implementation notes

- `TreeRunner::disconnect_revoked` in `crates/prudent-mesh/src/routing/runner.rs`; snapshot `direct_peers` under the state lock, release, then `disconnect_peer` each target (each re-locks — never hold the lock across it).
- Counter `peer_revocation_evicted` in `metrics/registry.rs` + `metrics/format.rs`.
- Test: `crates/prudent-mesh/tests/revocation_eviction.rs` — two `NodeActor<TreeRunner>` over the actor-sim transport (per `revocation_propagation.rs`), connect them, `disconnect_revoked({peer_b})` on A, assert B leaves A's peer set and the counter bumps. Closes issue #11's core.
- Daemon wiring (landed): `AdmissionContext::revoked_rx` (`watch::Receiver`); `run_runtime` `Arc`s the runner + spawns `revocation_sweep_loop` (aborted + joined at shutdown, then the runner Arc is dropped so F4 ordering holds); `run_daemon` creates the channel and parks the sender alive via a `revoked_tx.closed()` holder task. The sole remaining step — driving the sender from a `RevocationPoller` over a real status provider — is the same real-status infra the verifier needs.
- Daemon-level test: `runtime_admission_e2e::revocation_signal_evicts_connected_peer`.

## References

- Issue #11; ADR-0059/0060/0061/0066/0024.
- `feedback_dedicated_failure_counters` (L11/L28); `MESH_ROUTING §6.4`.
EOF
