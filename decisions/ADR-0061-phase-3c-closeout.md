# ADR-0061 — Phase 3C Close-out: Admission-Attested Root Election

**Status:** Accepted
**Date:** 2026-05-24
**Author:** Bobby Calderwood

## Context

Phase 3C adds Sybil resistance to root election. In V1 (lowest-thumbprint-wins), an adversary can grind cheap keypairs until it holds the lex-min thumbprint in the ring and claim root permanently. V2 gates root eligibility on admission credentials: only thumbprints in an operator-curated `authorized_roots` set may broadcast `RootAnnouncement` frames or be elected root by any peer.

This phase ships:
- `ElectionMode` enum (`V1LowestThumbprint` default, `V2AdmissionAttested`)
- `authorized_roots: HashSet<PubkeyThumbprint>` on `ElectionState` (L7-capped at 256)
- V2 acceptance check in `handle_root_announcement` (early rejection, before sequence/freshness work)
- V2 self-election guard in `handle_tick` (the critical convergence fix — see below)
- Three defence-in-depth V2 guards in the runner's announcement emission paths
- `PeerDown` cleanup: disconnected peer's thumbprint is removed from `authorized_roots`
- New `NotAuthorizedRoot` rejection kind with L11 counter
- 4 unit tests in `election.rs`; 2 integration tests in `admission_attested_root.rs`

## Critical Design Decision: `handle_tick` V2 Guard

The non-obvious bug that was caught during Phase 3C testing:

`handle_tick` speculatively installs self as current root when the freshness timer expires (`root_timed_out = true`). After installation it sets `last_root_announcement_at_ms = Some(now_ms)`, resetting the timer. In V2 mode, an unauthorized non-admin node timing out and self-electing causes the authorized admin's subsequent announcement to be rejected: `local_root_timed_out` is `false` (just reset) and admin is lex-MAX (fails `smaller_thumb` check), so the accept condition is never met → `WorseCandidate`.

Fix: before the self-election block in `handle_tick`, check V2 authorization. If self is not in `authorized_roots`, return `ElectionOutput::NoChange` immediately. This keeps the timer ticking (`last_root_announcement_at_ms` is not reset to `Some(now_ms)`) so that when the authorized admin broadcasts, `local_timed_out = true` and the announcement is accepted regardless of thumbprint ordering.

The regression guard lives in `election.rs`: `v2_tick_does_not_elect_unauthorized_self`.

## Gate Disposition

| Gate | Result |
|------|--------|
| `v1_sybil_wins_lex_min` — V1 5-node ring converges to lex-min | ✅ Pass |
| `v2_admin_wins_over_sybil` — lex-MAX admin wins in V2 over 4 Sybil nodes | ✅ Pass |
| `v2_rejects_unauthorized_root` unit test | ✅ Pass |
| `v2_accepts_authorized_root` unit test | ✅ Pass |
| `v2_tick_does_not_elect_unauthorized_self` unit test | ✅ Pass |
| `v2_authorized_roots_cap_enforced` unit test (L7) | ✅ Pass |
| Full `cargo test -p prudent-mesh` | ✅ 248 tests, 0 failures |

## Metric Added

`root_announcements_rejected_not_authorized` — incremented when a `RootAnnouncement` arrives in V2 mode from a thumbprint not in `authorized_roots`. Exposed in `/metrics` output as label `rejected_not_authorized` on the `root_announcement_rejections_total` family.

## Lessons Applied

- **L7**: `authorized_roots` capped at `MAX_AUTHORIZED_ROOTS = 256`; `add_authorized_root` returns an `AddAuthorizedRootOutcome` enum (`Inserted` / `AlreadyPresent` / `CapReached`) so the L7 cap-hit is visible to operators.
- **L11**: Two named counters — `NotAuthorizedRoot` for inbound-frame rejections under V2, and `authorized_roots_cap_dropped_total` for L7-cap drops on the insert side. No silent paths.
- **L27**: Negative invariant tested directly — the integration test asserts that lex-min (Sybil's best candidate) is NOT root on any node after V2 convergence.

## Review Follow-up (post-initial commit)

The Phase 3C close-out review surfaced five issues that this follow-up commit addresses:

1. **Bootstrap race for V2-from-start.** `RunnerConfig` now carries `election_mode: ElectionMode` and `initial_authorized_roots: Vec<PubkeyThumbprint>`. The runner applies both BEFORE the self-bootstrap task spawns, so a V2-configured node either knows itself to be authorized (and broadcasts at boot) or suppresses the bootstrap announcement entirely. Previously a V2 node could only be reached by calling `set_election_mode(V2)` after `start()` returned — racing the bootstrap task.

2. **Stale `current_root` on V1→V2 cutover.** `set_mode(V2)` now clears `current_root` + `last_root_announcement_at_ms` when the elected root is not in `authorized_roots`. Without this, a V1-installed Sybil root remained elected for up to `ROOT_TIMEOUT_MS` after cutover. To make the post-cutover state recoverable via tick (rather than requiring a fresh inbound announcement), `handle_tick` learned a new path: `(current_root=None, V2 mode, self authorized)` → `InitiateReElection`. Three new unit tests pin this — `set_mode_v2_clears_stale_current_root`, `v2_tick_initiates_re_election_after_cutover_when_self_authorized`, `v2_tick_does_not_initiate_after_cutover_when_self_unauthorized` — plus a V1-discipline guard `v1_tick_does_not_initiate_with_no_current_root` confirming V1 retains bootstrap-only initiation.

3. **L7 cap-drop visibility.** New `authorized_roots_cap_dropped_total` counter exposed in `/metrics`. `TreeRunner::add_authorized_root` and the bootstrap seed both bump it on `CapReached`.

4. **`ElectionMode` ergonomics.** `ElectionMode` is now `Copy`, and `ElectionMode::is_v2()` replaces the four reference-equality comparison sites in `runner.rs` + `election.rs`.

5. **PeerDown coupling assumption.** Code comment on the `PeerDown` handler in `runner.rs` documents the 1:1 mapping between authorized-root entries and direct VC-verified peers, and the conditions under which that mapping would need to be revisited (transitive admission trust).

6. **Integration-test fragility.** `await_convergence` in `admission_attested_root.rs` carries a comment calling out that the 20ms loop is coupled to the runner's `tick_interval`.

## What Phase 3C Does Not Do

- Does not auto-switch from V1 to V2. Explicit operator action (`set_election_mode`) required. Auto-switch risks a partition where V1 and V2 nodes elect different roots simultaneously (ADR plan §4 rationale preserved).
- Does not populate `authorized_roots` from VC handshakes automatically. Phase 3A/3B wired the VC presentation; Phase 3C adds the election gate. The runner must call `add_authorized_root` after a successful VC verification — the hook point exists but Phase 3A's `TofuOpen` mode leaves authorized_roots empty in tests. Phase 3D will close the loop for Disaster Mode; production wiring is a Phase 3E operator task.
- Does not persist `authorized_roots` across restarts; it is rebuilt from fresh VC handshakes on reconnect.
