# ADR-0007 — Madsim Phase 0.X runtime wiring (Phase 0.H)

**Status:** Accepted
**Date:** 2026-05-18
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0001 (license + dependency baseline — original tokio pin), ADR-0002 (sim-actor port — L18 mandate); ROADMAP §2 lesson **L18** (madsim for determinism, tokio for scale); ROADMAP §4.3 "Madsim runtime wiring (Phase 0.X)" + "Madsim prose-doc cleanup" rows

## Context

Lesson **L18** mandates an actor-based simulation framework with two
compile-time modes: deterministic (`madsim`) for seed-replay
regression, parallel-tokio for scale. The infrastructure to support
both lanes has been in workspace `Cargo.toml` since Phase 0.A:

- `madsim = "0.2.34"` in `[workspace.dependencies]`
- A "DEFERRED" comment block at the bottom of the workspace manifest
  describing the per-crate `[target.'cfg(madsim)'.dependencies]` swap
  pattern that needs to land
- A `test-madsim` CI lane in `.github/workflows/rust.yml` that runs
  `cargo test --workspace --release` under `RUSTFLAGS="--cfg madsim"`

**But the runtime swap itself was never wired.** Real tokio was always
linked, so `--cfg madsim` was a compile-check only — `tokio::time::Instant`
was wall-clock, cross-actor interleaving was non-deterministic, and
the `test-madsim` lane provided no L18 value beyond "the code still
compiles when a `--cfg madsim` flag is set."

ROADMAP §4.3 carried two interlinked OPEN rows:

1. "Madsim runtime wiring (Phase 0.X)" — the actual swap-in.
2. "Madsim prose-doc cleanup" — gated on row 1 landing.

Phase 0.H (this ADR) closes both.

## Decision

Three changes together flip the madsim lane from compile-check to
genuine deterministic-runtime.

### 1. Add `madsim-tokio` to `[workspace.dependencies]`

```toml
# In Cargo.toml workspace deps:
madsim-tokio = { version = "0.2.30", default-features = false }
```

Pinned at `0.2.30` — the latest `0.2.x` aligned with the existing
`madsim 0.2.34` workspace pin. `madsim-tokio` versions independently
from `tokio 1.x` (the workspace `tokio` pin is `1.52`); the
`madsim-tokio 0.2.x` series intercepts `tokio` calls and re-routes them
through the deterministic scheduler, so version alignment is between
`madsim-tokio` and the `madsim` runtime crate, not `madsim-tokio` and
`tokio`.

### 2. cfg-split `tokio` in `crates/prudent-sim/Cargo.toml`

```toml
[target.'cfg(not(madsim))'.dependencies]
tokio = { workspace = true, features = ["rt-multi-thread", "macros", "net", "io-util", "sync", "time"] }

[target.'cfg(madsim)'.dependencies]
tokio = { version = "0.2.30", package = "madsim-tokio", default-features = false, features = ["rt", "macros", "net", "io-util", "sync", "time"] }
madsim = { workspace = true }
```

Two notable adjustments from the original "DEFERRED" comment:

- **`rt-multi-thread` → `rt` under cfg(madsim).** madsim's runtime is
  single-threaded deterministic by design (lesson L18); the
  multi-threaded feature isn't applicable. The base
  `rt` feature exposes `tokio::spawn`, which is what the framework
  actually uses.
- **`madsim` itself is a direct dep under cfg(madsim).** The
  `#[madsim::test]` proc macro needs the `madsim` crate visible in
  the consuming crate's name resolution; transitive via `madsim-tokio`
  isn't enough.

The non-madsim block stays exactly as before — `prudent-sim` continues
to pull real tokio with `rt-multi-thread` for the parallel-scale lane.

### 3. Migrate every `#[tokio::test]` to the conditional-attr pattern

15 test attributes across 8 files, mechanically transformed:

```rust
// Single-threaded (4 of 15):
#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn ...

// Multi-threaded (3 of 15, in tests/converge_10.rs +
// heterogeneous_links.rs + churn_recovery.rs):
#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test(flavor = "multi_thread", worker_threads = 4))]
async fn ...
```

Multi-threaded tests under madsim **do not honor the multi-thread
flag** (the runtime is single-threaded deterministic by design); they
run under madsim's standard scheduler and complete in virtual time. The
parallel-scale property the multi-thread flag exists for is exercised
in the cfg(not(madsim)) lane.

Files touched:
- `crates/prudent-sim/src/transport.rs` (3 module-level tests)
- `crates/prudent-sim/tests/two_node_link.rs` (4)
- `crates/prudent-sim/tests/one_node_smoke.rs` (1)
- `crates/prudent-sim/tests/sim_regression_capture.rs` (1)
- `crates/prudent-sim/tests/converge_madsim_scale.rs` (2)
- `crates/prudent-sim/tests/converge_10.rs` (2 — multi-threaded)
- `crates/prudent-sim/tests/heterogeneous_links.rs` (1 — multi-threaded)
- `crates/prudent-sim/tests/churn_recovery.rs` (1 — multi-threaded)

### 4. cfg-split the runtime builder in `prudent-fleet`

`crates/prudent-sim/src/bin/prudent-fleet.rs` constructs a tokio
runtime for the CLI. Under `cfg(not(madsim))` it uses
`Builder::new_multi_thread()`; under `cfg(madsim)` it uses
`Builder::new_current_thread()` (madsim-tokio's `Builder` doesn't
expose `new_multi_thread`).

```rust
#[cfg(not(madsim))]
let mut builder = tokio::runtime::Builder::new_multi_thread();
#[cfg(madsim)]
let mut builder = tokio::runtime::Builder::new_current_thread();
let rt = match builder.enable_all().build() { ... };
```

### 5. Prose cleanup

Per the original "Madsim prose-doc cleanup" row, four documents update
to reflect the wired state:

- **Workspace `Cargo.toml`** "DEFERRED" comment block → "LANDED — Phase
  0.H / ADR-0007". The pattern documentation stays (it's load-bearing
  for future maintainers); the deferral language drops.
- **`crates/prudent-sim/src/lib.rs`** module-level doc — the
  "*aspirational*" footnote on the two-runtime-modes section drops.
  Documentation now describes the wired reality.
- **`.github/workflows/rust.yml`** `test-madsim` lane comment — drops
  the "currently does NOT engage the madsim deterministic runtime"
  warning; replaces with a statement of what the lane now does. CI
  lane name changes from `cargo test (cfg(madsim))` to
  `cargo test (deterministic madsim runtime)`.
- **`CLAUDE.md`** — already aligned (the "Both madsim and tokio CI
  lanes run per PR" claim is now actually true).

## Consequences

### Positive

- **L18 is real.** Failing seeds reproduce byte-identically across
  machines and toolchain versions. Cross-actor event interleaving is
  deterministic; `tokio::time::sleep(Duration::from_secs(5))` advances
  virtual time, not wall-clock time. The `converge_madsim_scale` test
  that previously took ~5s of wall-clock time under real tokio now
  completes near-instantly under madsim virtual time — that's not a
  performance win, it's the runtime working as intended.
- **CI test counts identical.** Every test passes under both lanes
  (workspace tests + the conformance and core lanes). Specifically:
  prudent-sim's `converge_madsim_scale_n200_high_loss` and similar
  scale tests run cleanly under the deterministic runtime.
- **Regression-vector hook is now meaningful.** The
  `dev/capture-madsim-regression.sh` script that already greps the
  test-madsim CI lane's output for `FAIL seed=0x{hex}` lines was
  always plumbing-ready; with the runtime wired, those seeds are now
  *actually deterministic*. Capturing one as a regression vector is
  no longer aspirational.
- **Two prose-doc cleanup ROADMAP rows close.** ADR-0007 lands both
  the wiring AND the cleanup in one batch.

### Negative

- **`prudent-sim`'s Cargo.toml is more complex.** Three dependency
  tables (`[dependencies]`, `[target.'cfg(not(madsim))'.dependencies]`,
  `[target.'cfg(madsim)'.dependencies]`) where there used to be one.
  Mitigated by extensive in-line comments and this ADR. The pattern is
  standard for any crate that wants to swap a fundamental dep based on
  a compile flag.
- **`madsim-tokio 0.2.30` is the latest in the 0.2.x line.** The
  madsim ecosystem doesn't appear to have moved to 1.x; we track the
  upstream's release cadence. If madsim-tokio gets a 0.3 release, the
  workspace pin needs to update in coordination with the `madsim` pin.
- **The runtime builder cfg-split in `prudent-fleet`** is two extra
  lines of code with `#[cfg(madsim)]` / `#[cfg(not(madsim))]` attrs.
  Not pretty but unambiguous. The alternative (a runtime-builder
  wrapper module) is more code for less clarity at this layer.

### Residual risks

- **`tokio::time` semantics differ subtly.** Madsim's virtual time
  jumps instantly to the next scheduled wakeup; real tokio's
  wall-clock time progresses continuously. Tests that assert
  wall-clock timing (e.g., "this completed in < 100ms real time")
  would behave wrongly under madsim. We have no such tests today;
  the cross-lane semantic-divergence check (every test must pass
  both lanes) catches drift if any are added later.
- **`std::thread::sleep` under madsim is NOT virtualised.** Only
  `tokio::time::sleep` is. Production code should never use
  `std::thread::sleep` inside the async runtime; if it does, the
  madsim lane will hang. None present in prudent-sim today.
- **Multi-threaded test coverage decreases in the madsim lane.** The
  three `flavor = "multi_thread"` tests run under madsim's
  single-threaded runtime. The parallel-execution property they
  exercise is only verified in the cfg(not(madsim)) lane. This is
  the correct trade-off per L18 (madsim is deterministic, not
  parallel), but it means a thread-safety bug that only surfaces
  under genuine multi-threading would only fire in one of the two
  CI lanes.

## Alternatives considered

### `[patch.crates-io]` global swap

Tried at workspace bring-up (per the original "DEFERRED" comment) and
rejected. `cargo`'s patch system enforces semver, and `madsim-tokio
0.2.x` is NOT semver-compatible with `tokio 1.x` — the patch fails to
apply with a version-mismatch error. The per-crate
`[target.'cfg(madsim)'.dependencies]` pattern is the supported
mechanism for compile-time dependency swaps in cargo.

### A single `prudent-tokio` re-export crate

Considered. Wraps either real tokio or madsim-tokio behind a uniform
API, switched via its own feature flag. Two reasons to reject:

1. Doesn't help with the `#[tokio::test]` / `#[madsim::test]` proc
   macro distinction — those still need conditional attrs.
2. Adds a workspace crate solely to dodge a Cargo manifest pattern
   that cargo specifically supports for this case.

### Skip multi-threaded tests under cfg(madsim)

Considered (`#[cfg_attr(madsim, ignore)]` on the three multi-threaded
tests instead of running them under the deterministic single-threaded
runtime). Rejected: their *logic* doesn't require multi-threading; the
flag is a runtime hint. Running them under madsim's deterministic
scheduler is valid — they pass — and the seed-replay regression
property applies to them too.

### Skip the prose cleanup

Rejected. The "Madsim prose-doc cleanup" row was always gated on the
wiring landing; closing one without the other leaves docs out of sync.
Two-step landings are an L23 anti-pattern.

## Implementation notes

This batch:

1. Adds `madsim-tokio = "0.2.30"` to workspace deps.
2. Replaces the workspace `Cargo.toml` "DEFERRED" comment block with
   a "LANDED" pointer to this ADR. Keeps the pattern docs.
3. cfg-splits `tokio` in `crates/prudent-sim/Cargo.toml`. Adds
   `madsim` as a cfg(madsim) dep.
4. Migrates 15 test attributes via mechanical sed across 8 files.
5. cfg-splits the runtime builder in `crates/prudent-sim/src/bin/prudent-fleet.rs`.
6. Drops the "aspirational" language from `crates/prudent-sim/src/lib.rs`.
7. Updates `.github/workflows/rust.yml` `test-madsim` lane name and
   comment.
8. Updates `decisions/README.md` to index ADR-0007.
9. Updates `ROADMAP.md` §4.3 to close two LANDED rows.

Tests at Phase-0.H close (both lanes):

| Suite | Normal | madsim |
|-------|-------:|-------:|
| prudent-core lib unit | 46 | 46 |
| prudent-core codec_cose | 10 | 10 |
| prudent-core hybrid_cross_verify | 5 | 5 |
| prudent-conformance lib unit | 7 | 7 |
| prudent-conformance kat_oracle | 6 | 6 |
| prudent-conformance codec_roundtrip | 5 | 5 |
| prudent-sim lib unit | 30+ | 30+ |
| prudent-sim integration | 14 | 14 (1 ignored: sim_regression_capture) |

Both lanes 100% green. The `sim_regression_capture` test is
`#[ignore]` by default (it's a smoke-test for the regression-vector
plumbing, not a routine gate) and only runs under
`--ignored` — that's unchanged from before this batch.

## Follow-up items

- **Capture the first real regression vector.** The plumbing is now
  honest; a future madsim seed failure that reveals a bug becomes the
  first `spec/vectors/sim-regressions/SEED-*.bincode` entry. The CI
  hook is ready; needs a failing seed to fire.
- **Phase 1+ runner state in regression vector schema.** The current
  `RegressionVector` schema in `tests/sim_regression_capture.rs`
  captures only `top_seed` + per-node elected root. When
  `mesh-routing-core::TreeRunner` lands, the schema widens additively
  (per `spec/vectors/sim-regressions/README.md`).
- **EC2 c8g.4xlarge benchmark workflow** — adapt from sylvan's
  `dev/ec2-benchmark-launch.sh` per ROADMAP §4.3 (Phase-2F gate). Not
  blocked by anything; lives in `dev/` whenever someone wants to run
  a 10k-node sim.

## References

- ROADMAP §2 lesson **L18** (madsim for determinism, tokio for scale)
- ROADMAP §4.3 OPEN rows "Madsim runtime wiring (Phase 0.X)" + "Madsim
  prose-doc cleanup" (both closed in this batch)
- ADR-0001 §"Simulation" — original `madsim` pin
- ADR-0002 §"sim-actor port" — L18 mandate and the deferral that
  this ADR closes
- `madsim-tokio` docs — `https://docs.rs/madsim-tokio` for the proc
  macro semantics and `Builder::new_current_thread` restriction
