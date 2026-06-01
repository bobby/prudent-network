# ADR-0074 — Cross-protocol substrate simulation (`prudent-interop` crate)

**Status:** Accepted
**Date:** 2026-05-31
**Deciders:** Bobby Calderwood
**Related:** ADR-0002 (sim-actor framework), ADR-0003 (crate consolidation — the "group by deployable artifact" baseline this adds a test-only member to), ADR-0009 (madsim multi-seed), ADR-0024 (agents + RevocationPoller), ADR-0059–ADR-0062 (mesh trust modes), ADR-0060 (RevocationMutation flood), ADR-0070 (sim→mesh dep arrow)

## Context

Prudent's stated value is concentrated in admission: a federated, partition-tolerant, PQ-aware control plane that binds heterogeneous data planes (Prudent Mesh, MeshCore, Yggdrasil, Tor v3) under one identity (L15). That thesis had **zero networked test coverage**. `multi_agent_demo.rs` projects one credential to four static config artifacts; no test exercised a *revocation* propagating to the consumer projections **and** into the Prudent Mesh revocation path from the **same** `AgentState` delta. The cross-protocol identity binding (L15) and the most-restrictive-constraint-last capability composition (L8) were unit-tested in isolation but never under a multi-protocol scenario.

The existing `prudent-sim` crate models a single data plane (Prudent Mesh) and depends on `prudent-mesh` (ADR-0070 flipped the dep arrow). Adding a dependency on `prudent-admission` to `prudent-sim` would couple every mesh-only sim build to the full admission feature surface. A `prudent-mesh/tests/` integration test cannot cleanly reuse simulation orchestration. So the cross-protocol harness gets its own home.

## Decision

1. Introduce a new workspace crate **`crates/prudent-interop/`** whose sole purpose is the cross-protocol substrate simulation. It is a **test-only crate — no production code or public API ships from it**; it depends on `prudent-core`, `prudent-admission` (all four `agent-*` features), and `prudent-mesh` (feature `admission-trust`). This is a deliberate, bounded deviation from ADR-0003's "group crates by deployable artifact": ADR-0003 governs *shipped* artifacts, and `prudent-interop` ships nothing (`publish = false`, zero production code) — so it doesn't dilute the deployable-artifact grouping, it just gives the cross-protocol harness a home that the existing `prudent-sim`/`prudent-mesh` members can't host without the coupling problems below.
2. The harness models the admission control plane as caller-authored `AgentState` snapshots (via `AgentState::new_synthetic`), **not** a live Rekor/transparency log. Cryptographic verification of credentials remains the responsibility of the unit and `*_e2e.rs` suites; this harness tests **propagation and fan-out**, not signature validity. This boundary is load-bearing: the harness is not a substitute for the admission-crypto e2e tests.
3. A single revocation delta (a thumbprint moved into `revoked_thumbprints`) is asserted to fan out, from the same delta, to: the **Nebula** removal marker, the **Yggdrasil** allowlist shrink, the **MeshCore** group-PSK re-rotation, the **Tor** `.auth` removal, **and** the Prudent Mesh `RevocationMutation` flood path (the revoked thumbprint round-trips the mutation wire form and deduplicates in the `RevocationCache`). Consumers project to a private `TempDir`; assertions are on each agent's in-memory `Output`, never by reading the filesystem back.
4. The harness obeys the L18/L26 determinism contract: caller-supplied `now_ms`, caller-seeded `ChaCha20Rng` for MeshCore, no `SystemTime`/`getrandom`/`OsRng`.

## Consequences

**Positive.** The project's core thesis becomes a per-PR-runnable, deterministic test (`revocation_fanout`). L15 (cross-protocol identity) and the consumer-projection contract gain end-to-end coverage. The reusable `SubstrateHarness` in `lib.rs` gives the deferred scenarios (below) a ready base.

**Negative / residual risk.** A new workspace member adds a CI lane and feature-matrix surface (L22 — the harness must build under `--all-features`). The harness tests *propagation*, not credential cryptography, so it is **not** a substitute for the `*_e2e.rs` suites; §Decision-2 records that boundary. Subprocess interop with real `yggdrasild`/MeshCore binaries stays out of scope (remains the `#[ignore]`-gated `*_e2e.rs` path) to keep the lane deterministic.

**Follow-up status.**
- **`gateway_node`** — *implemented* (`tests/gateway_node.rs`): a gateway member holding `mesh.peer + lora.member + service.client` is admitted to all three planes under one identity, asserting `hex_lower(thumbprint)` is the consistent cross-plane join key (L15), and that revoking it ejects it from every plane. Required exposing the per-member identifier lists on `ConsumerReactions`.
- **`disaster_consumers`** — *reframed, not implemented as a consumer-layer test.* The original framing ("all consumers fall back to the 30-day `CachedSnapshot`") was imprecise: the consumer agents have **no** disaster behavior — they project whatever `AgentState` the `RevocationPoller` serves (which, under Disaster Mode, is built from the cached snapshot). `CachedSnapshot` / `TrustMode::Disaster` is a **mesh trust-gate** concern, already covered by the Phase 3D `prudent-mesh` `disaster_mode.rs` tests (ADR-0062). There is no distinct consumer-layer disaster scenario to add; the data-plane-agnostic fallback lives one layer down.
- **Networked mesh `PeerTable` eviction** — *not testable in v1: the behaviour is unimplemented* (issue #11). Investigating this scenario surfaced that a peer revoked **after** connection is never evicted — the admission gate runs only at connection time (`daemon/runtime.rs:796`, before register + `PeerUp`), and the `RevocationMutation` flood propagates an *opaque* status-list mutation by `mutation_id` without ever identifying *which* connected peer to drop. The flood path is well-covered (`revocation_propagation.rs`, 200–10k-node rings) and the keystone here binds revocation to that wire path (`RevocationMutation` round-trip + `RevocationCache` dedup), but mid-session eviction needs a new runtime loop (RevocationPoller → disconnect sweep over `PeerTable`) and likely its own ADR. Tracked in issue #11; the daemon-harness test lands once the feature does.

## Alternatives considered

- **Feature-gated module inside `prudent-sim`.** Rejected: couples mesh-only sim builds to the admission feature surface; muddies the ADR-0070 dep arrow.
- **Integration test under `prudent-mesh/tests/`.** Rejected: cannot reuse simulation orchestration cleanly; would re-implement harness plumbing.
- **Drive real consumer binaries (subprocess).** Rejected for the deterministic lane (non-deterministic, needs external binaries); retained separately under existing `#[ignore]` e2e gates.

## Implementation notes

- Crate: `crates/prudent-interop/` (`publish = false`). `src/lib.rs` holds `member_view`, `agent_state`, `SubstrateHarness` (owns the four agents + their `TempDir`, `project()` returns `ConsumerReactions`), and `mesh_revocation_binds`.
- Keystone test: `tests/revocation_fanout.rs` — `one_revocation_fans_out_to_every_data_plane`.
- Reuse: `AgentState::new_synthetic` (`agents/common/mod.rs`), `MeshCoreAgent`/`YggdrasilAgent`/`TorAgent`/`NebulaAgent` `apply_state`, `trust::revocation::{RevocationMutation, RevocationCache, mutation_id_for}`.
- `rand_chacha` MUST track the workspace pin (0.10 → `rand_core` 0.10) so `ChaCha20Rng` satisfies the MeshCore agent's `Box<dyn rand_core::Rng + Send>` parameter.

## References

- CLAUDE.md — "Prudent's value is concentrated in admission, not routing."
- L8, L15, L18, L22, L26 (`ROADMAP §2`); `ADMISSION.md §10` (agent composability).
