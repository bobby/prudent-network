# ADR-0063 — Phase 3E Close-out: QUIC Trust-Mode Swap Wiring

**Status:** Accepted
**Date:** 2026-05-25
**Author:** Bobby Calderwood

## Context

ADR-0062 (Phase 3D) shipped the runner-side Disaster Mode state machine and explicitly deferred the QUIC `PeerEndpoint`'s `TrustMode` switch as a Phase 3E production wiring task. The runner held disaster bookkeeping; the QUIC endpoint kept a static, by-value `TrustMode` captured at `bind()` time. An operator who called `runner.enter_disaster_mode_with_config(...)` flipped the `disaster_mode_active` gauge but the QUIC handshakes still ran against the live `AdmissionGated` verifier — the disaster verifier supplied in the config never reached the wire.

Phase 3E closes the hook: a runner-initiated enter / exit cycle now atomically swaps the live `TrustMode` on the attached endpoint, the post-handshake `vc_negotiate` path dispatches against the swapped mode on the next call, and pre-disaster mode restoration on exit returns the endpoint to exactly the `TrustMode` it was in before (typically `AdmissionGated { live_verifier, .. }`) rather than to a default.

## What Phase 3E Ships

### `quic/endpoint.rs` — swappable trust-mode cell

- New `pub type TrustModeHandle = Arc<arc_swap::ArcSwap<TrustMode>>` — the shared cell type, owned by the endpoint and clonable to runners.
- `PeerEndpoint::trust_mode_handle()` — borrow the handle (returns `Arc<ArcSwap<TrustMode>>`); the runner stores it inside `RunnerState`.
- `PeerEndpoint::trust_mode()` — now returns `Arc<TrustMode>` via `.load_full()` (was `&TrustMode`); lock-free per-call snapshot.
- `PeerEndpoint::set_trust_mode(new)` — atomic publish via `ArcSwap::store`. In-flight TLS handshakes that already loaded the prior mode complete against it; the swap takes effect on the next load.
- `arc-swap = "1.7"` added as a direct dep (lock-free RCU cell, no transitive bloat).

### `tls/verifier.rs` — shared handle

- `HybridCertVerifier` now holds `crate::quic::endpoint::TrustModeHandle` instead of an owned `TrustMode`. The TLS verifier loads the current mode per call (`self.mode.load()`); a runner-initiated swap reaches the TLS path on the next handshake without re-binding.
- `HybridCertVerifier::new(gid, handle)` is the production constructor; tests use the new `HybridCertVerifier::with_owned_mode(gid, TrustMode::TofuOpen)` convenience.

### `quic/transport.rs` — `vc_negotiate` reloads per call

- `PeerConnection::vc_negotiate` snapshots the trust mode once per call via `self.endpoint.trust_mode()`. A concurrent swap takes effect on the next invocation; an in-flight negotiation completes against the mode it loaded, keeping the symmetric two-message protocol self-consistent on both sides.

### `routing/runner.rs` — disaster swap integration

- `RunnerState` gains two feature-gated fields:
  - `endpoint_trust_mode: Option<TrustModeHandle>` — populated by `attach_endpoint_trust_mode`.
  - `pre_disaster_trust_mode: Option<TrustMode>` — captured on `enter_disaster_mode_with_config`, consumed on `exit_disaster_mode_with_batch` / `exit_disaster_mode`.
- New `TreeRunner` methods (`admission-trust`-gated):
  - `attach_endpoint_trust_mode(Option<TrustModeHandle>)` — production attachment surface (and detach via `None`).
  - `endpoint_trust_mode_snapshot()` — operator + test introspection.
- `enter_disaster_mode_with_config`:
  - If a handle is attached, captures the prior mode and publishes `TrustMode::Disaster { verifier: config.verifier, cached_snapshot: config.cached_snapshot.clone() }` to the cell; bumps `endpoint_trust_mode_set_to_disaster_total`.
  - If no handle is attached, bumps `endpoint_trust_mode_switch_skipped_total` (L11 — make the no-endpoint path visible).
- `exit_disaster_mode_with_batch` and the unconditional `exit_disaster_mode`:
  - If a handle and a captured prior mode are both present, restore the prior mode and bump `endpoint_trust_mode_restored_total`.
  - If a handle is present but no prior mode was captured (operator attached late), the endpoint is deliberately left as-is — a captured-free restore would risk demoting a live `AdmissionGated` to a default. Operators detect this via `(set_to_disaster - restored) > 0`.
  - If no handle is attached at exit, bump `endpoint_trust_mode_switch_skipped_total`.

### `metrics/registry.rs` + `metrics/format.rs` — three new counters

- `endpoint_trust_mode_set_to_disaster_total` — runner published a `TrustMode::Disaster` to the endpoint.
- `endpoint_trust_mode_restored_total` — runner restored the pre-disaster mode.
- `endpoint_trust_mode_switch_skipped_total` — enter / exit ran without an attached handle (L11 — visible vs. silent).
- The diff `(set_to_disaster - restored) > 0` is the operator's tripwire for "endpoint went into Disaster Mode and never came back out".

### `tests/disaster_mode_endpoint_swap.rs` — integration tests

5 non-ignored tests, all passing under `cargo test -p prudent-mesh --features admission-trust`:

1. `runner_enter_disaster_mode_swaps_endpoint_trust_mode` — happy path; verifier `Arc::ptr_eq` against the supplied disaster verifier post-enter and against the pre-disaster live verifier post-exit; counters track exactly.
2. `runner_enter_disaster_mode_with_no_handle_bumps_skipped` — L11 visible "skipped" path; `skipped_total == 2` on enter + exit, state machine still resets correctly.
3. `unconditional_exit_after_enter_with_config_restores_endpoint` — cross-variant correctness: `exit_disaster_mode` (no batch) still restores an endpoint swapped by `enter_disaster_mode_with_config`.
4. `vc_negotiate_picks_up_disaster_verifier_after_swap` — real QUIC handshake against two live endpoints; the post-swap `vc_negotiate` dispatches against the disaster verifier (pointer identity check on the loaded `TrustMode::Disaster.verifier`).
5. `late_attach_does_not_overwrite_foreign_endpoint_mode` — L27 negative: attaching a handle *after* `enter_disaster_mode_with_config` and then exiting does NOT clobber the endpoint with a captured-free restore.

Gated `cfg(all(not(madsim), feature = "admission-trust"))` (same as `vc_handshake.rs`) because `aws_lc_rs` / `quinn` use syscalls madsim does not intercept.

## Gate Disposition

| Gate | Result |
|------|--------|
| `runner_enter_disaster_mode_swaps_endpoint_trust_mode` | ✅ Pass |
| `runner_enter_disaster_mode_with_no_handle_bumps_skipped` | ✅ Pass |
| `unconditional_exit_after_enter_with_config_restores_endpoint` | ✅ Pass |
| `vc_negotiate_picks_up_disaster_verifier_after_swap` | ✅ Pass |
| `late_attach_does_not_overwrite_foreign_endpoint_mode` | ✅ Pass |
| Full `cargo test -p prudent-mesh --features admission-trust` | ✅ 214 unit + 25+ integration, 0 failures |
| `cargo build -p prudent-mesh --no-default-features` | ✅ Clean |
| `cargo clippy -p prudent-mesh --features admission-trust --tests -- -D warnings` | ✅ Clean |
| `RUSTFLAGS="--cfg madsim" cargo test -p prudent-mesh --features admission-trust --test disaster_mode` | ✅ 10 passed (3D tests still green under madsim) |

## Architecture Notes

### Why `Arc<ArcSwap<TrustMode>>` instead of `Arc<RwLock<TrustMode>>`?

`vc_negotiate` is on the post-handshake hot path; every inbound QUIC connection loads the mode once. `ArcSwap` is a lock-free RCU-style cell: reads are a single atomic load + Arc clone, writes (rare — only on disaster enter / exit) atomically swap a new `Arc<TrustMode>` into the cell. `RwLock` would serialise reads behind a futex on contention; on a handshake storm the contention could matter.

### Why the cell is owned by the endpoint, not the runner

`TrustMode` is consumed by two paths: the TLS-layer `HybridCertVerifier` (per handshake) and the post-handshake `PeerConnection::vc_negotiate` (per connection). Both live in the QUIC layer. The runner is a *publisher* of the disaster swap; the QUIC layer is the *subscriber*. Owning the cell in `PeerEndpoint` keeps the wiring simple: the runner gets a handle, publishes via `ArcSwap::store`, and the QUIC layer reads via `load`/`load_full`. The runner doesn't need to track which endpoints exist; the endpoint doesn't need to know which runner (if any) controls it.

### Late-attach safety

If an operator calls `attach_endpoint_trust_mode` *after* `enter_disaster_mode_with_config`, the runner has no captured prior mode for the endpoint. On exit, restoring "to default" (e.g., `TofuOpen`) would silently demote a live `AdmissionGated` configuration. The runner declines the restore; the operator detects via `(set_to_disaster_total - restored_total) > 0`. Documented + tested by `late_attach_does_not_overwrite_foreign_endpoint_mode`.

### Why no metric for "handle attached but no prior captured"

A counter for "exit found a handle but no prior mode" would create a third axis (`{handle, prior}` ∈ `{present, absent}`²). Two are useful (`set_to_disaster`, `restored`); the third (`skipped` — neither handle attached) flags misconfiguration; the fourth ("handle attached, no prior") is observable via the imbalance and would just duplicate signal. Per the project's L11 discipline — "make silent failures visible," not "emit every possible state transition."

### Cross-feature behavior

When `admission-trust` is disabled, `RunnerState`'s endpoint-swap fields are `#[cfg]`-gated out, `attach_endpoint_trust_mode` doesn't exist, and the metrics counters are still present (struct-level — `MeshMetrics` doesn't condition on features) but stay at 0. The `no-default-features` lane is verified clean.

## Lessons Applied

- **L11**: the no-handle-attached path is a *visible* counter, not silent. The captured-free restore declines + leaves operator visibility on the imbalance.
- **L18 / L26**: `now_ms` remains caller-supplied throughout. `ArcSwap` is deterministic across madsim seeds (the cell is purely atomic-pointer machinery; no internal randomness).
- **L27**: the test suite asserts negative invariants — `skipped_total == 0` on the happy path, `restored_total == 0` on the late-attach decline, `set_to_disaster - restored` arithmetic preserves the operator tripwire.

## What Phase 3E Does Not Do

- Does not change the per-VC verifier behavior under Disaster Mode (already shipped in 3D's `cached_snapshot_builds_working_verifier`).
- Does not multiplex one runner across multiple endpoints. `attach_endpoint_trust_mode` is single-handle; an operator running multiple `PeerEndpoint`s per runner would need explicit per-endpoint runners or a Phase-4 multiplex layer.
- Does not persist disaster state across runner restarts. The handle is in-memory only; a restarted runner that wants to resume Disaster Mode must re-call `enter_disaster_mode_with_config` after re-attaching.
- Does not auto-detect Rekor unreachability. The operator decides when to call `enter_disaster_mode_with_config` (per `ADMISSION.md §14`'s 72-h threshold).
