# ADR-0009 — Madsim multi-seed test coverage (Phase 0.J)

**Status:** Accepted
**Date:** 2026-05-18
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0007 (madsim runtime wiring — preceded this batch); ROADMAP §2 lesson **L18** (madsim for determinism + seed-driven regression vectors); ADR-0002 §"Madsim runtime decision" (deferred to Phase 0.X / now Phase 0.H)

## Context

ADR-0007 wired the madsim deterministic runtime end-to-end: real
tokio under `cfg(not(madsim))`, madsim-tokio under `cfg(madsim)`,
conditional-attr pattern on every async test. CI ran the
`test-madsim` lane and every test passed.

But the lane was running each test at **exactly one runtime seed** —
the default `MADSIM_TEST_SEED = unix-epoch-seconds`. That gave us:

- ✓ Determinism *within* a single seed (the runtime IS deterministic
  per ADR-0007).
- ✗ **Coverage across seeds.** A test that happens to pass at the
  one seed CI picked could be silently flaky under different
  cross-actor interleavings. Bugs that depend on a specific message
  ordering — exactly the class of race-condition L18 wanted to catch
  — were invisible.
- ✗ **Reproducibility across CI runs.** The default seed shifts with
  wall-clock time, so the same code could pass one CI run and fail
  the next without anything changing.

`madsim-macros 0.2.12` documents three environment variables for
exactly this gap:

- `MADSIM_TEST_SEED` — base seed for the runtime scheduler
- `MADSIM_TEST_NUM` — number of iterations; seed increments by 1 each
- `MADSIM_TEST_CHECK_DETERMINISM` — repeats each iteration at the
  same seed; panics if any non-determinism is detected

No test code change is needed — the macro reads env vars at runtime.

## Decision

The `test-madsim` CI lane sets three env vars:

```yaml
env:
  RUSTFLAGS: "--cfg madsim"
  MADSIM_TEST_SEED: "1"
  MADSIM_TEST_NUM: "10"
  MADSIM_TEST_CHECK_DETERMINISM: "1"
```

**Effective coverage per test:** 10 different runtime seeds (1, 2,
…, 10) × 2 (determinism-self-check) = **20 iterations**. Total
wall-clock cost for the workspace: ~5 seconds locally, since madsim's
virtual time makes the heavy convergence tests near-instant.

**`MADSIM_TEST_SEED=1` is fixed** so the seed sequence is identical
across CI runs. A test that passes once passes every time at the
same code state; if the code changes and a previously-passing seed
fails, the failure is reproducible.

**`MADSIM_TEST_CHECK_DETERMINISM=1` is the safety net.** It re-runs
each iteration with the same seed and panics if any cross-run
difference is detected. Any non-determinism we accidentally introduce
(e.g., a `HashMap` iteration leak, a wall-clock `Instant` slipping
through) fires the check immediately rather than masquerading as
flakiness.

## Consequences

### Positive

- **Interleaving-dependent bugs surface.** Each test exercises 10
  distinct cross-actor message orderings instead of 1. The
  failure-mode L18 was designed to catch (a race-condition that
  happens at a specific schedule) is now actually catchable.
- **Reproducibility across CI runs.** Fixed seed sequence means "did
  this fail in CI?" has a deterministic answer.
- **Determinism self-check catches accidents.** If anyone slips a
  `std::time::Instant`, `HashMap` iteration, or `tokio::spawn`
  without seed propagation into the framework, the check fires before
  the bug becomes a Heisenbug for a contributor to chase.
- **Trivial wall-clock cost.** Virtual time keeps the 20× iteration
  count cheap; total madsim-lane runtime grew from ~3s to ~5s on
  this hardware.
- **Zero code change.** Pure CI env-var update. The conditional-attr
  pattern from ADR-0007 stays unchanged.

### Negative

- **10 seeds is arbitrary.** It's enough to surface obvious
  schedule-dependent bugs but won't catch rare ones that need 1000+
  iterations to manifest. The env var is the dial; raising
  `MADSIM_TEST_NUM` in CI is a one-line change if 10 stops catching
  enough.
- **Determinism check doubles every run.** If a test legitimately
  has nondeterminism the check can't tolerate (none today, but
  conceivable for future tests that exercise external entropy), it
  will fire spuriously. Mitigated by the fact that L18 wants
  determinism — a test that genuinely needs nondeterminism shouldn't
  be in this lane.
- **Seed 1 isn't special.** A different fixed seed would also work;
  the choice is arbitrary. Captured here so future archaeology
  doesn't waste cycles on "why 1, not 42." Answer: it's the
  smallest, the easiest to type, and unimportant.

### Residual risks

- **The capture script greps `FAIL seed=0x<64-hex>` from test
  output.** Those are the test-level `top_seed` values (e.g., `[0xDE; 32]`),
  not the madsim runtime seed. Under multi-seed runs, when iteration
  N of M fails, the captured seed identifies the test's fleet seed,
  not the madsim runtime seed. For most cases the test fleet seed
  is what regression-pinning wants. When we ever need to capture the
  madsim runtime seed too, the script extends; not a blocker today.
- **Madsim's per-test seed-sequence presentation isn't great.** The
  default output prints `[Seed 1]` / `[Seed 2]` etc. between
  iterations but doesn't tag every line. A specific failing iteration
  needs `MADSIM_TEST_NUM=1 MADSIM_TEST_SEED=<that-seed>` to reproduce
  locally. Captured here for future contributors who hit this.

## Alternatives considered

### Macro-arg `seeds(...)` instead of env vars

Considered. Some madsim ecosystems use `#[madsim::test(seeds(1, 2, 3))]`
on the test itself. `madsim-macros 0.2.12` doesn't support that
syntax — only env vars. If we upgrade madsim later and the macro
gains a `seeds(...)` arg, the env-var approach still works (the env
vars take precedence) and we can rotate test-by-test for granular
control.

### Higher seed count (100 or 1000)

Considered. Trade-off: more coverage vs. CI time + log noise. 10 is
a starting point with clear room to grow; the env var makes raising
it one CI-config commit away.

### Variable seed per CI run (use date or git SHA)

Considered. Trade-off: rotating coverage finds bugs faster (each PR
exercises different seeds) vs. reproducibility (a fail in PR #42
may not reproduce in PR #43). Rejected the rotating approach — when
a test fails in CI, "go reproduce it" should be trivial. Fixed seed
is the operationally cleaner choice; rotating coverage is what
"raise `MADSIM_TEST_NUM`" is for.

### Skip the determinism check

Considered. Saves the 2× factor. Rejected — the check is the gold
standard for "your test is truly deterministic under madsim"; cost
is trivial relative to the protection.

## Implementation notes

This batch:

1. **`.github/workflows/rust.yml`** — three env vars on the
   `test-madsim` job; the lane name updates to include "multi-seed".
2. **`CLAUDE.md` §"Testing strategy summary"** — updates the
   Determinism row to reflect the new env vars.
3. **`CLAUDE.md` §"Design Discipline" / "L18 testing"** — note about
   the determinism-check safety net.
4. **`decisions/ADR-0009-madsim-multi-seed-coverage.md`** — this file.
5. **`decisions/README.md`** — index ADR-0009.

No source code changes. The `test-madsim` CI lane runtime grows from
~3s to ~5s locally; CI runner cycle time impact is similar.

Local verification:

```bash
RUSTFLAGS="--cfg madsim" \
  MADSIM_TEST_SEED=1 MADSIM_TEST_NUM=10 MADSIM_TEST_CHECK_DETERMINISM=1 \
  cargo test --workspace --release
# 17 test groups pass × 20 iterations each = 340 effective test runs, ~5s total
```

## Follow-up items

- **Raise `MADSIM_TEST_NUM` if 10 seeds stops catching enough.** Tune
  is a CI-config edit.
- **`MADSIM_TEST_TIME_LIMIT`** — add a virtual-time cap so any test
  that diverges (runaway scheduling, livelock under a specific seed)
  fails fast rather than hanging the lane. Captured as a Phase-1
  follow-up; not urgent today since the existing tests have
  finite-time semantics.
- **Capture the madsim runtime seed alongside the test fleet seed**
  when a multi-seed iteration fails. The
  `dev/capture-madsim-regression.sh` script greps `FAIL seed=0x<hex>`
  (the test-level top_seed); a future revision can also capture the
  `[Seed N]` line from madsim's output to identify which
  cross-actor interleaving was active when the test failed.

## References

- ROADMAP §2 lesson **L18** — madsim for determinism, tokio for scale
- ADR-0007 §"4. cfg-split the runtime builder in `prudent-fleet`" —
  preceded this batch; established the wired runtime
- `madsim-macros 0.2.12` source — `MADSIM_TEST_SEED`,
  `MADSIM_TEST_NUM`, `MADSIM_TEST_CHECK_DETERMINISM` env-var docs
  in the `test` proc-macro doc comment
- `dev/capture-madsim-regression.sh` — the failing-seed capture
  script that operates on test-level top_seed values today
