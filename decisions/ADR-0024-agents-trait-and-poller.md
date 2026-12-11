# ADR-0024 — Agents module scaffold: trait + RevocationPoller (Phase 1C.0)

**Status:** Accepted; time/publication API superseded by ADR-0103 (other rules retained)
**Date:** 2026-05-19
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0003 (crate consolidation — agents as feature-gated modules under `prudent_admission::agents`, not separate crates), ADR-0010 (prudent-admission crate scaffold; the `pub mod agents { /* TODO */ }` stub block), ADR-0016 (verifier state machine — produces `VerifiedClaim`, the agent input contract); ADMISSION.md §10 (Consumer integration overview); lessons **L11** (discriminated errors), **L18** (madsim virtual-clock determinism), **L22** (per-feature CI matrix)

## Context

Phase 1B closed at commit `01e77f2` (sharpened domain-separation discipline + L25 ROADMAP lesson). The admission layer ships the verifier (Phase 1A) and the issuer surface (Phase 1B). Phase 1C now bridges admission-layer state into four downstream tools (Nebula CA, Yggdrasil allowlist, MeshCore PSK rotation, Tor v3 client auth) per ADMISSION.md §10.

Before any per-agent code lands, the cross-agent foundation needs three pieces:

1. A narrow trait that every agent implements — `Agent::apply_state(&self, &AgentState) -> Result<Self::Output, AgentError>`.
2. A polling primitive that consumes a `StatusBucketProvider`, detects revocations + expiry, and publishes state snapshots to subscribed agents.
3. A discriminated error surface — `AgentError` — that carries the cross-cutting failure variants every agent can hit.

This batch ships those three pieces and nothing else. No specific agent yet; the per-agent sub-batches (1C.1–1C.4) build on this scaffold.

## Decision

### 1. Trait shape: sync + simple

```rust
pub trait Agent: Send + Sync {
    type Output;
    fn apply_state(&self, state: &AgentState) -> Result<Self::Output, AgentError>;
}
```

Sync surface. Each agent's `apply_state` is a pure function from `AgentState` to per-agent `Output`. Agents that need async I/O (a future HTTP-driven Nebula CA, a Unix-socket Yggdrasil admin call) wrap the sync call at the caller layer.

**Why sync:** the Phase 1C default impl for every agent is file emission via `std::io::Write`-shaped traits. Tests use `Vec<u8>` buffers; production uses real `std::fs` paths. Both are sync. An async trait would force every test to drag in a runtime for no real-world benefit.

**`Output` is associated, not generic on the trait**: each agent picks its own — Nebula emits `Vec<EmittedCert>`, Yggdrasil emits `AllowlistFile`, MeshCore emits `Vec<EnvelopeArtifact>`, Tor emits `Vec<AuthorizedClientFile>`. Forcing a common output type would require dynamic dispatch every site daemon would have to unbox.

### 2. State snapshot shape: `Arc<Vec<MemberView>>` + revocation delta

`AgentState` carries:
- `members: Arc<Vec<MemberView>>` — every currently-active member (non-revoked, non-expired).
- `revoked_thumbprints: Arc<HashSet<PubkeyThumbprint>>` — members that were active in the previous snapshot but aren't now.
- `now_ms: u64` — wall-clock at snapshot time.
- `generation: u64` — monotonic counter for deduplication.

`MemberView` is a subset of `VerifiedClaim` — drops fields no agent needs (transparency proof, status list ref kept because the poller uses it, but the agent itself rarely consults it). Keeps the agent interface focused on per-tool projections.

The revocation delta is computed inside the poller (the only place that has both the previous and current active sets). Agents read it for per-tool removal artifacts: Yggdrasil drops the pubkey from `allowed-peers.json`, Tor deletes the `authorized_clients/<vc_id>.auth` file, MeshCore triggers a PSK rotation, Nebula emits a removal marker.

### 3. `RevocationPoller` design: one poller per Site daemon

`RevocationPoller` is `Clone + Send + Sync`, backed by `Arc<RevocationPollerInner>`. Multiple agents share one poller. The poller:

- Holds a registry of `MemberView`s keyed by thumbprint (HashMap; O(1) register/unregister).
- On each tick: groups members by bucket URL, fetches each unique bucket from the `StatusBucketProvider`, decompresses once, walks every member checking `is_revoked` against the decompressed bucket.
- Drops expired members (`now_ms > valid_until`).
- Builds the new active set + the revoked delta vs. the previous tick.
- Sends the snapshot through a `tokio::sync::watch` channel.

The watch channel is the right fit: it always carries the most recent value, late subscribers see it immediately without missing intermediate states, and `recv()` only fires when the value actually changes. Agents that fall behind (e.g., a slow Tor file emission) don't slow the poller down — they just see the latest state when they catch up.

### 4. Determinism (L18)

The poller uses `tokio::time::Interval` via the existing `prudent-admission` cfg-split: real `tokio::time` under `cfg(not(madsim))`, `madsim-tokio` under `cfg(madsim)`. The virtual clock drives ticks deterministically under multi-seed madsim runs. The poller itself has no internal randomness — no `getrandom`, no `thread_rng`. The `previous_active` HashSet and the `members` HashMap are populated only from caller input.

**`now_ms` is caller-supplied via a `Clock` trait** (`agents/common/clock.rs`). The first cut of this batch read `std::time::SystemTime::now()` from inside the `run()` loop; the post-batch review caught that madsim virtualizes `tokio::time` but NOT `std::time::SystemTime`, so a poll loop reading `SystemTime::now()` reads the host's real wall clock across seeded runs — silently breaking the determinism check (ADR-0009). The fix is the same shape as the `NonceMaterial` discipline (`feedback_no_internal_random`): non-deterministic inputs to library code are caller-supplied. Production passes `SystemClock`; tests + the madsim lane pass `FixedClock` (an `AtomicU64`-backed clock that test code drives via `set` / `advance`). The cross-lane `run_loop_reads_supplied_clock_not_wall_clock` integration test pins this — it spawns `run()`, advances `FixedClock` + virtual time together, and asserts emitted `AgentState::now_ms` tracks the `FixedClock`, not host wall time.

### 5. L7 caps + caller-iteration caps

- `MAX_MEMBERS_PER_STATE = 65_536` — caps `AgentState::members.len()`. Enforced at both `register_member` (so the failure surfaces eagerly at the caller) and at `tick()` (defence in depth). Sized for 50k-member federations with headroom.
- `MAX_ISSUERS_PER_POLLER = 256` — caps the distinct-issuer count `register_member` will accept. Pre-checked before insertion (avoiding the insert-then-rollback pattern that would otherwise be needed). Discriminated `AgentError::TooManyIssuers` per L11.

Both caps documented at module top per `feedback_per_field_l7` + `feedback_cap_caller_iteration`.

### 6. Error discipline (L11)

`AgentError` carries seven cross-cutting variants:
- `TooManyMembers { count, max }` / `TooManyIssuers { count, max }` — cap overflow.
- `UnsupportedCapability(Scope)` — a member referenced a scope the agent has no mapping for. Non-fatal by default; agents skip the member. Surfaces for operator visibility.
- `MemberMissingExpectedField(&'static str)` — defensive check inside per-agent projections.
- `EmitFailed { path, source }` — `std::io` failure during file emission.
- `UpstreamRejected(String)` — the upstream tool refused the artifact.
- `StatusFetch(#[from] StatusError)` / `StatusBitstring(#[from] StatusListBucketError)` — propagated from the poller layer.

Per-agent error variants land in the agent's own error enum and forward via `#[from]` into `AgentError` where appropriate.

## Consequences

**Positive:**
- Each per-agent sub-batch (1C.1–1C.4) is a small focused addition — module + trait impl + tests — with no shared-state coordination needed.
- The `RevocationPoller` is the single source of truth for "what's currently active." Agents don't re-implement bucket fetching or revocation tracking.
- The watch-channel pattern lets agents run independently — Nebula's CA submission doesn't block Yggdrasil's allowlist refresh.
- L18 determinism preserved: poller uses virtual-clock-driven `tokio::time::Interval`; no internal randomness.

**Negative / residual:**
- The sync trait means every per-agent async wrapper has to be written separately. Acceptable: the only realistic async-bearing agent today is Nebula (HTTP CA submission, deferred to Phase 1D), and the sync trait + async wrapper composes cleanly with `tokio::task::spawn_blocking` if needed.
- `MAX_MEMBERS_PER_STATE = 65_536` is a hard ceiling. Large federations may need to split per-issuer in a Phase 1D refinement (one poller per issuer, fan-in to a unified state).
- The poller's "register members from caller input" model means the caller is responsible for re-registering on VC rotation; the poller doesn't auto-re-verify. The federation testbed (1C.5) demonstrates the operator's verifier-then-register loop.

## Alternatives considered

### A. Async `Agent` trait

**Rejected.** Every Phase 1C agent emits files; that's sync. Async would force runtime dependencies into tests that don't need them. The Phase 1D follow-up (HTTP-driven Nebula CA) wraps the sync call externally — no protocol change.

### B. Per-agent `&Verifier` injection instead of a poller

**Rejected.** Each agent would then have to coordinate its own bucket fetches, its own revocation state, its own delta computation — four times. The poller centralises that work behind one clean `apply_state(&state)` boundary.

### C. Direct `Receiver<VerifiedClaim>` channel (no `MemberView` indirection)

**Rejected.** `VerifiedClaim` carries the full transparency proof + status list ref + chain outcome — far more than any agent reads. `MemberView` is the focused subset. Plus the poller needs to track the active set across multiple ticks, which means owning the data, which means a registered type with `Clone + Eq + Hash` — `MemberView` is `Eq + PartialEq` for that reason.

### D. Per-issuer poller fan-out

**Rejected for 1C.0.** Phase 1C ships one poller per Site daemon tracking all members across all recognised issuers. Per-issuer fan-out is a Phase 1D refinement IF the federation testbed (1C.5) shows the single-poller model bottlenecking. The `MAX_ISSUERS_PER_POLLER` cap is the early-warning signal.

## Implementation notes

- `crates/prudent-admission/src/agents/mod.rs` — top-level module surface + re-exports.
- `crates/prudent-admission/src/agents/common/mod.rs` — `Agent` trait, `AgentState`, `MemberView`, `AgentError`, L7 caps.
- `crates/prudent-admission/src/agents/common/clock.rs` — `Clock` trait, `SystemClock`, `FixedClock`.
- `crates/prudent-admission/src/agents/common/poller.rs` — `RevocationPoller`, `PollerConfig`, the tick/run loop (calls `clock.now_ms()` on each tick).
- `crates/prudent-admission/tests/agents_common.rs` — 8 e2e tests (poller round-trip, revocation delta, multi-issuer fan-out, MAX_ISSUERS_PER_POLLER overflow rejected, idempotent re-registration, monotonic generation, unregister returns bool, cross-lane `run()` reads supplied clock).
- `crates/prudent-admission/src/lib.rs` — replaced the empty `pub mod agents { /* TODO */ }` block with `pub mod agents;`.

## References

- `ADMISSION.md §10` — Consumer integration overview.
- `ROADMAP.md §5.1` Phase 1C row — the exit gate this scaffold supports.
- ADR-0003 — agents as feature-gated modules per the L22 / no-extra-crate decision.
- ADR-0016 — verifier produces `VerifiedClaim`, the data the `MemberView` projects from.
- `feedback_cap_caller_iteration` — `MAX_MEMBERS_PER_STATE` + `MAX_ISSUERS_PER_POLLER` discipline.
- `feedback_per_field_l7` — per-field caps documented at module top.
