# `spec/vectors/sim-regressions/`

Per ADR-0002 §5 and lesson **L18**: failing madsim seeds become
deterministic regression vectors at
`spec/vectors/sim-regressions/SEED-{hex}.bincode`.

## What lives here

Two shapes share this directory: the Phase 0.C plumbing artefacts and
the per-seed bincode regression vectors. The first pinned fixture and its
replay notes are in [cached-role-barrier.md](cached-role-barrier.md).

### Phase 0.C plumbing artefacts (today)

* `output.log` — the full text test-output blob from the failing CI
  run, captured verbatim. One file per run; overwritten on a fresh
  failure. **Plain text**, not bincode — extension is `.log` so no
  downstream tool tries to deserialize it as a `RegressionVector`.
* `seeds.txt` — newline-separated lowercase-hex list of every distinct
  `FAIL seed=0x<hex>` marker the run produced.

Both files are uploaded as a `sim-regressions-{run_id}` CI artefact. A
follow-up PR can commit either of them here if the failing seed is
worth pinning.

### Per-seed bincode vectors

```
SEED-{64-hex-chars}.bincode
```

The 32-byte `top_seed` from the failing test, lowercase-hex-encoded,
no `0x` prefix. Payload is a bincode-serialised `RegressionVector` —
see `crates/prudent-sim/tests/sim_regression_capture.rs` for the canonical
schema:

```rust
struct RegressionVector {
    top_seed: [u8; 32],
    elected_roots: Vec<([u8; 32], Option<[u8; 32]>)>,
}
```

The schema widens additively as Phase 1+ runner state, counters, and
topology snapshots come into scope. Adding fields with `#[serde(default)]`
is fine; reordering or removing fields invalidates every committed
vector — never do that without a phase-numbered ADR.

The cutover from the Phase 0.C plumbing to the per-seed bincode shape
happens when a real failing seed is first captured and we know which
columns of post-failure state matter.

## How vectors get here

### From CI (the normal path)

The `test-madsim` lane of `.github/workflows/rust.yml` runs
`dev/capture-madsim-regression.sh` on test failure. The script
inspects test output for lines of the shape

```
FAIL seed=0x{hex} {... other fields ...}
```

(emitted by every madsim test that wraps `await_convergence` in
`unwrap_or_else` — see `crates/prudent-sim/tests/converge_madsim_scale.rs`
and `tests/heterogeneous_links.rs`), then writes:

- `output.log` — the full test-output blob, captured once.
- `seeds.txt` — distinct lowercase-hex seed list.

Both are uploaded as the `sim-regressions-{run_id}` CI artefact. A
follow-up PR may commit either of them here if the seed is worth
pinning long-term.

### From a local repro

If a developer hits a flaky madsim test:

1. Re-run with `RUSTFLAGS="--cfg madsim" cargo test -p prudent-sim`
   to reproduce. The seed is printed on the `FAIL seed=0x...` line.
2. Build a one-off binary that constructs the failing fleet at the
   same seed and writes a `RegressionVector` to
   `spec/vectors/sim-regressions/SEED-{hex}.bincode`.
3. Commit the file alongside the test that pins the seed.

The `sim_regression_capture` test in
`crates/prudent-sim/tests/sim_regression_capture.rs` is the worked
example of step 2 — it serialises a `RegressionVector` via bincode
and verifies the round-trip. Run it explicitly with:

```bash
RUSTFLAGS="--cfg madsim" cargo test -p prudent-sim \
    --test sim_regression_capture -- --ignored
```

## What this directory does NOT contain

- Cross-crate vector blobs (those live next to the relevant crate).
- Test fixtures unrelated to madsim failures.
- Anything bigger than a single bincode-encoded seed payload — if a
  vector grows past a few KB, the failure is wrong-shaped and should
  be re-thought before being committed.

## L19 cross-reference

Per ADR-0002 §6 and lesson L19, every vector under here MUST be a
single canonical allocation. Do not split one logical regression
across multiple `SEED-*.bincode` files keyed on different per-actor
indices — that is the per-fixture-parallel-index trap. One seed = one
file = one vector.
