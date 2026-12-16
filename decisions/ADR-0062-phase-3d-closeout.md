# ADR-0062 — Phase 3D Close-out: Disaster Mode Integrated Path

**Status:** Accepted
**Date:** 2026-05-25
**Author:** Bobby Calderwood


The copied snapshot bucket design below has been superseded by the local
status history path in [ADR-0147](ADR-0147-isolate-disaster-verification.md).

## Context

Phase 3D wires the admission layer's Disaster Mode into the mesh routing runner. During a partition (Rekor transparency log unreachable > 72 h), the operator enters Disaster Mode: the mesh verifier switches to a cached status-list + Rekor STH snapshot, new QUIC connections are accepted against a 30-day staleness window (instead of 24 h), and disaster-issued credentials (`DisasterAuthorization`, per `ADMISSION.md §8.4`) are accepted from the admission layer. On recovery, the runner triggers retroactive Rekor batch submission and resets the disaster-mode metric.

## What Phase 3D Ships

### `trust/disaster.rs` — full implementation

- `CachedStatusBucket` — `(url, StatusListBucket)` pair for snapshot storage.
- `CachedRekorSth` — `(log_id, tree_size, root_hash, timestamp_ms)` for snapshot storage.
- `CachedSnapshot` — `(captured_at_ms, status_buckets, rekor_sth)` with:
  - `is_valid_at(now_ms: u64) -> bool` — 30-day boundary check.
  - `age_ms(now_ms: u64) -> u64`.
  - `build_verifier(trusted_roots, log_id) -> Arc<Verifier>` — builds a disaster-mode `Verifier` with `MemorySTHCache` seeded from the snapshot and flipped to `disaster_mode = true`.
  - `MAX_CACHED_STATUS_BUCKETS = 256` (L7 cap for operator-supplied snapshots).
- `DisasterModeConfig` (feature-gated `admission-trust`) — carries the pre-built verifier, snapshot metadata, and an optional `Arc<dyn BatchSubmitter>` for retroactive ingestion.

### `routing/runner.rs` — disaster state machine

New `RunnerState` fields:
- `disaster_entered_at_ms: Option<u64>` — unconditional; tracks entry time.
- `disaster_batch_submitter: Option<Arc<dyn BatchSubmitter>>` — feature-gated; stored on `enter_disaster_mode_with_config`, fired on `exit_disaster_mode_with_batch`.

New `TreeRunner` methods:
- `is_disaster_mode_active() -> bool` — unconditional poll.
- `disaster_entered_at_ms() -> Option<u64>` — unconditional, for monitoring.
- `enter_disaster_mode(now_ms)` — unconditional; sets flag + metric.
- `exit_disaster_mode()` — unconditional; clears flag + metric (no batch submission).
- `enter_disaster_mode_with_config(config, now_ms)` — feature-gated; stores submitter.
- `exit_disaster_mode_with_batch(envelope)` — feature-gated; calls `submitter.submit(envelope)`, bumps `retroactive_ingestions_completed`, resets metric.

### `tests/disaster_mode.rs` — integration tests

4 non-ignored tests:
1. `cached_snapshot_validity_window` — 30-day boundary.
2. `cached_snapshot_builds_working_verifier` — verifier accepts valid VC at 25 days (past live 24-hour window).
3. `enter_exit_disaster_mode_metrics` — gauge + counter transitions.
4. `exit_with_batch_submits_retroactively` — full enter→issue→exit lifecycle; `InMemoryBatchSubmitter` receives batch.

1 ignored test (`seven_day_partition_and_24h_recovery`) — 3-node ring, 7-day simulated partition (FixedClock), disaster issuance, 24-hour recovery. Fast in practice (FixedClock, no real sleeps beyond actor warmup). Run with `-- --ignored`.

## Gate Disposition

| Gate | Result |
|------|--------|
| `cached_snapshot_validity_window` | ✅ Pass |
| `cached_snapshot_builds_working_verifier` | ✅ Pass |
| `enter_exit_disaster_mode_metrics` | ✅ Pass |
| `exit_with_batch_submits_retroactively` | ✅ Pass |
| `seven_day_partition_and_24h_recovery` | ✅ Pass (ignored, run with `--ignored`) |
| Full `cargo test -p prudent-mesh` | ✅ 248 tests + 4 ignored, 0 failures |

## Architecture Notes

### QUIC trust mode hook point

The runner holds routing state, not QUIC endpoint state. `enter_disaster_mode_with_config` stores the disaster-mode `Verifier` in the runner, but the QUIC `PeerEndpoint`'s `TrustMode` is owned by the QUIC transport layer. In production deployments, the operator must also update the QUIC endpoint's trust mode to `TrustMode::Disaster { verifier, cached_snapshot }` after calling the runner's `enter_disaster_mode_with_config`. This is documented in the method's doc-comment and is a Phase 3E integration task (out of scope for the mesh-layer 3D phase).

### Why unconditional + feature-gated variants?

The `is_disaster_mode_active()` / `enter_disaster_mode()` / `exit_disaster_mode()` variants require no `admission-trust` feature so operators can monitor and control the routing state machine without pulling the full admission crate. The feature-gated `_with_config` / `_with_batch` variants add the `BatchSubmitter` hook for production deployments that do retroactive Rekor ingestion.

### Retroactive ingestion on submitter error

`exit_disaster_mode_with_batch` does not retry on `BatchSubmitter` error — it logs the failure via the metric differential (counter not incrementing is the signal per L11). A production Rekor-backed submitter would queue the batch for retry externally; the mesh runner's role is to trigger the submission and clear the disaster state, not to manage retry policy.

## Lessons Applied

- **L7**: `MAX_CACHED_STATUS_BUCKETS = 256` on snapshot storage.
- **L11**: `disaster_mode_active` gauge and `retroactive_ingestions_completed` counter provide full observability; no silent state changes.
- **L26**: `now_ms` is always caller-supplied throughout the disaster state machine.
- **L27**: `cached_snapshot_validity_window` pins the 30-day boundary as a named invariant; `cached_snapshot_builds_working_verifier` confirms the disaster-mode verifier accepts VCs past the live 24-hour window.

## What Phase 3D Does Not Do

- Does not automatically switch the QUIC `PeerEndpoint`'s `TrustMode` — that's a Phase 3E production wiring task.
- Does not persist disaster credentials across runner restarts — the admission layer owns the `InMemoryDisasterLog` / external log.
- Does not implement retry logic for failed retroactive Rekor submissions — retry is the submitter's responsibility.
- Does not integrate with `RevocationMutation` flood path for disaster-issued credentials — these are admitted directly via `verify_disaster_issued`; their revocation, if needed, follows the standard `RevocationMutation` channel (Phase 3B).
