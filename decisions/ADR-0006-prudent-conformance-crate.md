# ADR-0006 — `prudent-conformance` crate (Phase 0.G)

**Oracle amendment:** ADR-0092 replaces the PQClean conformance dependencies
with pinned libcrux dev-dependencies. The remaining decisions here stand.

**Status:** Accepted
**Date:** 2026-05-18
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0001 (license + dependency baseline), ADR-0003 (crate consolidation), ADR-0004 (crypto primitives + hybrid), ADR-0005 (codec); ROADMAP §2 lessons **L5** (locked byte-exact vectors), **L6** (enumerated cases — all of them), **L11** (silent failures visible), **L18** (deterministic regression vectors); ADR-0003 §"Implementation notes" — original conformance-crate scoping

## Context

Three coupled facts make this the right moment for the conformance
crate to land:

1. **Phase 0.F produced the first cross-implementation byte-equality
   inputs.** Ten locked vectors under `spec/vectors/cose/{positive,
   negative}/` per ADR-0005. The `prudent-core` integration test
   (`crates/prudent-core/tests/codec_cose.rs`) loads them and asserts
   per-vector behaviour from inside the crate that produced them. A
   *byte-equality* assertion — the one L5 + L6 actually want — needs
   to run from outside that crate, ideally from a place that can also
   accommodate the future Go reference implementation.
2. **ADR-0004's `pqcrypto-*` dev-deps in `prudent-core` were always
   temporary.** ADR-0004 §"KAT-oracle strategy" was explicit: the
   PQClean FFI oracles activated in `prudent-core` dev-deps as a
   Phase-0.E expedient; the migration target was the
   `prudent-conformance` crate when it landed. Phase 0.G is when that
   bill comes due.
3. **The cross-language harness needs a single home.** `reference-
   impl-go/` (per ROADMAP §3, §4.1) is the second implementation; the
   byte-equality property — "Rust output equals Go output for the
   same input" — fundamentally cannot live in a crate that only
   compiles Rust. The conformance crate hosts the test infrastructure
   that both sides of the language boundary feed into.

## Decision

Phase 0.G ships a new workspace crate `prudent-conformance` with
three modules, three sets of integration tests, and the migration of
the Phase-0.E KAT test + its `pqcrypto-*` deps.

### 1. Crate scaffold

```
crates/prudent-conformance/
├── Cargo.toml
├── src/
│   ├── lib.rs                — module root + re-exports
│   ├── loader.rs             — `workspace_root()`, `vector_root()`,
│                                `load_vector(path) -> Result<Vec<u8>, LoaderError>`
│   ├── vectors.rs            — `pub const` paths to every locked
│                                vector under `spec/vectors/`
│   └── harness.rs            — `assert_bytes_eq`, `assert_roundtrip`
└── tests/
    ├── kat_oracle.rs         — ported from prudent-core (6 tests)
    └── codec_roundtrip.rs    — new: 5 codec vectors × {round-trip + dCBOR canonicality}
```

The crate is a `[lib]` so its loader + harness modules are unit-
testable; the actual L5/L6 gates run as integration tests in
`tests/`. There is no binary; nothing in production code depends on
this crate (it's a dev/test artifact in the same sense that
`prudent-sim` is a dev/test artifact).

### 2. Loader pattern: workspace-root-relative paths

`loader::workspace_root()` resolves via `CARGO_MANIFEST_DIR + ../..`
— `CARGO_MANIFEST_DIR` is the conformance crate's manifest path, two
levels deep from the workspace. `load_vector(relative)` then reads
from `workspace_root().join("spec/vectors").join(relative)`. This
matches the layout the future Go workspace will use: a Go test in
`reference-impl-go/codec-cose/codec_test.go` would resolve its
workspace root via `runtime.Caller(0)` + the same `../..` walk and
read the same `spec/vectors/cose/positive/hybrid44-empty-payload.cbor`
file.

The loader does **not** memoise or cache file contents — vectors are
small, and per-test file reads keep the load semantics obvious (a
test that changes a vector on disk and re-runs gets the new bytes
immediately, no stale cache).

### 3. Vector path constants in `vectors.rs`

Tests refer to `vectors::COSE_POSITIVE_HYBRID44_EMPTY` rather than a
path string. Two reasons:

- **Single grep-point if a vector ever moves.** If
  `spec/vectors/cose/positive/hybrid44-empty-payload.cbor` becomes
  `spec/vectors/cose/v1/positive/hybrid44-empty-payload.cbor`, one
  constant changes; no test file changes.
- **`COSE_POSITIVE_ALL: &[&str]`** — array of every positive vector,
  for proptest-style "every vector must round-trip" iteration once
  conformance gains property-test surface.

### 4. Harness helpers

Two assertion-style functions:

- **`assert_bytes_eq(left, right, context)`** — byte-equality with a
  first-divergence diff in the panic message. Used by every byte-
  equality test (kat oracle, codec round-trip).
- **`assert_roundtrip(bytes, decode, encode, context)`** — generic
  encode→decode→re-encode round-trip helper that takes the codec
  closures so it composes with any wire type. The codec tests use it.

These are deliberately tiny. The harness's value is uniformity
(every test produces the same kind of failure message), not feature
breadth.

### 5. The `kat_oracle` test migration

`crates/prudent-core/tests/kat_conformance.rs` →
`crates/prudent-conformance/tests/kat_oracle.rs`. Content unchanged
except:

- The `#![cfg(feature = "crypto")]` gate drops (prudent-conformance
  has no `crypto` feature; it pulls `prudent-core` with the feature
  on unconditionally).
- The header comment notes the migration (originally Phase 0.E, now
  hosted in the L5 home).

The 6 tests (3× RFC 8032 §7.1 TEST 1, 2× ML-DSA-44 byte interop in
both directions, 1× ML-KEM-768 byte interop) move byte-for-byte.

### 6. The new `codec_roundtrip` test set

5 tests, one per positive COSE vector from Phase 0.F. Each:

1. Loads the vector via `prudent_conformance::load_vector(name)`.
2. Decodes via `prudent_core::codec::cose::HybridEnvelope{44,65}::decode`.
3. Re-encodes via `HybridEnvelope::encode`.
4. Asserts byte-equality via `prudent_conformance::harness::assert_bytes_eq`.
5. Runs the dCBOR canonicality oracle: `prudent_core::codec::cbor::roundtrip_check(bytes)`.

Step 5 is the key Phase-0.G addition. ADR-0005 §"Negative
consequences" called out that `coset` (which uses `ciborium`) is not
guaranteed to produce dCBOR-canonical bytes for arbitrary inputs; the
Phase-0.F locked vectors happen to be canonical for our inputs, but
there was no automated check. Phase 0.G adds the check via
`dcbor::CBOR::try_from_data(bytes).to_cbor_data() == bytes` — if any
coset-emitted envelope diverges from canonical dCBOR, the round-trip
fails and we know to revisit the encoder strategy.

### 7. Dev-deps migration

From `prudent-core` `[dev-dependencies]`:

```toml
# Removed (ADR-0006):
pqcrypto-mldsa  = { workspace = true }
pqcrypto-mlkem  = { workspace = true }
pqcrypto-traits = { workspace = true }
```

…to `prudent-conformance` `[dependencies]` (they're regular deps
here; the kat_oracle test uses them as oracles):

```toml
pqcrypto-mldsa  = { workspace = true }
pqcrypto-mlkem  = { workspace = true }
pqcrypto-traits = { workspace = true }
```

Plus `prudent-conformance` `[dev-dependencies]` gain
`ed25519-dalek`, `ml-dsa`, `ml-kem` since the kat_oracle test
constructs those typed values directly for byte-interop probes.

`prudent-core`'s `[dev-dependencies]` shrinks from 4 lines to 1
(`hex`).

### 8. No Go workspace in this batch

`reference-impl-go/` does not exist yet. The conformance crate
scaffolds for it (workspace-root-relative paths, language-agnostic
vector layout) but does not block on it. The Go workspace lands in a
later batch tracked under `ROADMAP §10` (two-implementation byte-
equality gate); this ADR establishes the Rust-side contract.

## Consequences

### Positive

- **`prudent-core` is leaner.** Three workspace dev-deps removed;
  the KAT oracle test (which had no business in the algorithm-and-
  types layer) lives in the right place now.
- **The L5/L6 enforcement crate exists.** Future credential, status-
  list, and credential-revocation vectors (Phase 1A onward) plug
  into the same loader + harness without inventing new infrastructure.
- **dCBOR canonicality is now a gate.** The
  coset-encodes-via-ciborium concern from ADR-0005 has a concrete
  defence-in-depth check; if encoder output ever drifts, the test
  fires before any cross-language harness can compare bytes.
- **Cross-language ready.** When `reference-impl-go/` lands, the
  loader path contract (`workspace_root/spec/vectors/...`) is
  already in place. A Go test reading `hybrid44-empty-payload.cbor`
  reads the same bytes the Rust test does, by construction.
- **Test count up.** prudent-conformance: 7 lib unit (loader +
  harness) + 6 kat_oracle + 5 codec_roundtrip = 18. Workspace total
  92 → 105 (with the kat_oracle 6 tests moving — they don't double-
  count).

### Negative

- **Two crates now compile when prudent-core changes wire formats.**
  Before this batch, `cargo test --workspace` rebuilt
  `prudent-core` only; now it also rebuilds `prudent-conformance`
  on every change. Acceptable — the conformance crate compiles
  cheaply (no PQ-crate keygen unless tests are run).
- **`prudent-conformance` is workspace-internal.** It's a `[lib]`
  but not published to crates.io and has no production consumers
  in the workspace. A reviewer might wonder why it's a library at
  all; the answer is that the loader/harness modules are themselves
  unit-tested, which requires a lib target. This is a standard
  pattern (Rust's `test-strategy`, `rstest`, etc. all do the same).
- **The workspace-root path resolver assumes `cargo` runs from the
  workspace.** A consumer that copies `prudent-conformance` into a
  different layout and runs `cargo test` from a non-workspace
  context would see the loader fail. Mitigated by the fact that
  the crate is explicitly workspace-internal (no `[package]
  publish = true` would ever be honest for this crate).

### Residual risks

- **Path-resolver fragility on Windows + symlink edge cases.** The
  `CARGO_MANIFEST_DIR + ../..` walk works on every common platform
  but UNC paths or junction-heavy layouts on Windows might surprise
  it. Not in scope to fix now; if a contributor hits it, file an
  issue and we adopt a more defensive resolver.
- **Vector layout could fragment.** If credential vectors land in
  `spec/vectors/credentials/...` without updating
  `prudent-conformance/src/vectors.rs`, tests will pass path-strings
  in place of named constants. Mitigation: the convention is captured
  here and in `spec/vectors/cose/README.md`; review enforces it.

## Alternatives considered

### Keep `pqcrypto-*` in prudent-core dev-deps indefinitely

Rejected. ADR-0004 explicitly captured the migration target; deferring
indefinitely defeats the discipline of "this is a temporary expedient,
tracked." Plus it grows the dev-dep blast radius of `prudent-core`,
which the no_std migration in Phase 0.I would like to leave alone.

### Make prudent-conformance a binary crate

Rejected. The loader + harness modules are themselves logic worth
unit-testing (path resolution, byte-diff formatting); a `[lib]` target
makes that natural. The integration tests under `tests/` are the
actual L5/L6 gates; the library is the foundation they sit on.

### Use a single `tests/conformance.rs` integration test in the
### workspace root

Rejected (briefly considered). Cargo doesn't have a notion of
workspace-level integration tests outside of crates. Putting
everything in `prudent-core/tests/` keeps the dev-dep load on
prudent-core; that's what we're trying to avoid.

### Move vectors out of `spec/vectors/` into the crate

Rejected. The CDDL + vectors are normative spec artifacts (lesson
L1); they live under `spec/` so they can be cited by other workspaces
(the future Go workspace, downstream consumers, anyone who wants to
parse prudent wire formats independently). Moving them to a crate
turns them into Rust-specific artifacts.

## Implementation notes

This batch:

1. **Creates `crates/prudent-conformance/`** with the four source
   files (`Cargo.toml`, `src/{lib,loader,vectors,harness}.rs`).
2. **Adds the crate to workspace members** in the root `Cargo.toml`.
3. **Moves** `crates/prudent-core/tests/kat_conformance.rs` →
   `crates/prudent-conformance/tests/kat_oracle.rs` via `git mv`.
   Updates the file header to note the migration. Drops the
   feature gate.
4. **Adds** `crates/prudent-conformance/tests/codec_roundtrip.rs`
   (new — 5 tests).
5. **Removes** the `pqcrypto-*` dev-deps from
   `crates/prudent-core/Cargo.toml`. Adds a comment pointing at
   ADR-0006 for archaeology.
6. **Updates** `decisions/README.md` to index ADR-0006.
7. **Updates** `ROADMAP.md` §4.3 to close the prudent-conformance
   row and the `pqcrypto-*` migration row as LANDED.

### Tests at Phase-0.G close

| Crate | Suite | Tests |
|-------|-------|-------|
| prudent-core | lib unit | 46 (codec + crypto + identity) |
| prudent-core | codec_cose integration | 10 |
| prudent-core | hybrid_cross_verify | 5 |
| prudent-conformance | lib unit (loader + harness) | 7 |
| prudent-conformance | kat_oracle | 6 (moved from prudent-core) |
| prudent-conformance | codec_roundtrip | 5 |
| prudent-sim | (unchanged) | 30+ |

prudent-core dropped from 67 to 61 (the 6 kat tests moved out).
prudent-conformance gained 18. Workspace total: 92 → 110 (counting
the conformance lib-unit tests that didn't exist before).

## Follow-up items

- **`reference-impl-go/` workspace creation** — tracked separately;
  when it lands, the Go-side equivalents of `kat_oracle` and
  `codec_roundtrip` consume the same vectors via the same paths.
- **Proptest-style property tests** — `vectors::COSE_POSITIVE_ALL`
  enables a single `#[test]` that iterates over every positive
  vector and asserts the round-trip + canonicality property. A
  follow-up batch can collapse the per-vector tests once the array
  proves stable.
- **CDDL validation lane in CI** — `cddl validate spec/cddl/core/
  cose.cddl spec/vectors/cose/positive/*.cbor` against the `cddl`
  CLI (`cargo install cddl`). The ADR-0005 follow-up; lives in the
  conformance crate naturally but needs a CI workflow change.

## References

- ROADMAP §2 lessons **L5**, **L6**, **L11**, **L18**
- ROADMAP §3 — Crate layout
- ROADMAP §4.1 — Phase 0 conformance harness deliverable
- ROADMAP §9 — Testing strategy summary
- ROADMAP §10 — Two-implementation byte-equality gate
- ADR-0003 §"Implementation notes" — original prudent-conformance scoping
- ADR-0004 §"KAT-oracle strategy: activate `pqcrypto-*` in
  `prudent-core` dev-deps now" — the migration target this ADR
  hits
- ADR-0005 §"Negative consequences" — coset canonicality concern
  that `codec_roundtrip` addresses
