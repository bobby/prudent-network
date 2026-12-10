# ADR-0010 — `prudent-admission` crate scaffold (Phase 1A.0)

**Dependency follow-up:** ADR-0093 updates Dalek/C2SP dependencies and classical
PKCS#8 verification. Prior scan results below remain historical evidence.

**Status:** Accepted
**Date:** 2026-05-18
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0003 (crate consolidation — promised this crate); ROADMAP §3 (planned crate layout) + §5.1 (Phase 1A deliverables); ADR-0007 (madsim cfg-split pattern reused here); ADR-0009 (multi-seed coverage)

**Dependency amendment (2026-12-10):** [ADR-0089](ADR-0089-dependency-audit-remediation.md)
removes unused dependencies and updates the retained security baseline.

## Context

ADR-0003 §"Decision" specified six Rust crates as the workspace layout:
`prudent-core`, `prudent-admission`, `prudent-mesh`, `prudent-sim`,
`prudent-conformance`, and `rbsr`. Phase 0 landed four of them
(`prudent-core`, `prudent-conformance`, `prudent-sim` plus the
embedded `rbsr` scaffold).

**`prudent-admission` was planned but never scaffolded.** Phase 1A
per `ROADMAP §5.1` puts five modules inside it (verifier, transparency,
did_resolver, plus stubs for issuer + agents + disaster). None of
those can land until the crate itself exists.

Phase 1A.0 is the prerequisite sub-batch: create the crate with empty
module stubs, add the workspace dep pins it will consume across
sub-batches 1A.3 / 1A.4 / 1A.5, ensure all CI lanes stay green, and
prove the cfg-split pattern from ADR-0007 generalises to a second
crate that needs both real tokio and madsim-tokio.

## Decision

Create `crates/prudent-admission/` with the directory shape ADR-0003
§"Decision" originally specified.

### 1. Module skeleton

```
crates/prudent-admission/
├── Cargo.toml
└── src/
    └── lib.rs
```

Six placeholder `pub mod`s under `src/lib.rs`:

- `did_resolver` — to be filled by 1A.3 / ADR-0013
- `transparency` — to be filled by 1A.4 / ADR-0014
- `verifier` — to be filled by 1A.5 / ADR-0015
- `disaster` — wire-type stub for Phase 1B (verifier in 1A.5 needs to
  recognise disaster-issued credentials and honour the 30d extended
  cache window)
- `issuer` — Phase 1B
- `agents` — Phase 1C, each feature-gated

Every placeholder is currently empty with a `TODO` comment naming the
sub-batch / ADR that fills it. The crate compiles immediately; zero
tests at this point.

### 2. Workspace dep additions

Eight new pins land at the workspace level so 1A.3 / 1A.4 can consume
them without needing manifest changes per sub-batch:

```toml
# H. Phase 1A admission-layer deps (ADR-0010)
reqwest         = { version = "0.13", default-features = false, features = ["rustls"] }
sigstore-rekor  = { version = "0.7.0", default-features = false, features = ["rustls"] }
sigstore-merkle = { version = "0.7.0" }
tlog_tiles      = { version = "0.2.0" }
signed_note     = { version = "0.2.0" }
url             = { version = "2", default-features = false }
flate2          = { version = "1", default-features = false, features = ["rust_backend"] }
lru             = { version = "0.12", default-features = false }
```

`did-web 0.5.0` + `ssi 0.16.0` already exist from ADR-0001.

**Version-pinning notes:**

- **`reqwest` is `0.13`, not `0.12`**, because the planned `0.12`
  pin in the Phase 1A plan conflicts with `sigstore-rekor 0.7.0`'s
  own `reqwest = "0.13"` dependency. Probe via the cargo manifest
  inside `~/.cargo/registry/src/.../sigstore-rekor-0.7.0/Cargo.toml`
  confirmed the conflict before pinning.
- **`reqwest` feature is `rustls`, not `rustls-tls`**. The
  `rustls-tls` name is from `reqwest 0.12`; `0.13` renamed it to
  `rustls`. Caught at first `cargo build` with a "feature does not
  exist" error.
- **`sigstore-rekor` `rustls` feature** opts into rustls TLS via
  `reqwest/rustls`, matching the workspace's pre-pinned `rustls 0.23.40`
  trust stack from ADR-0001.
- **`lru = 0.12`** is the older but more stable line. The latest `0.18`
  has the same API surface but tighter MSRV; 0.12 suffices for our
  TTL-cache use cases in 1A.3 and 1A.4.

### 3. `prudent-admission` `Cargo.toml`

```toml
[package]
name         = "prudent-admission"
version      = "0.1.0"
rust-version = "1.89"
license      = "Apache-2.0"

[features]
default = []
# Phase 1C consumer-agent feature flags (placeholders; modules empty until 1C lands).
agent-nebula     = []
agent-yggdrasil  = []
agent-meshcore   = []
agent-tor        = []

[dependencies]
prudent-core    = { path = "../prudent-core", features = ["crypto"] }
thiserror       = { workspace = true }
did-web         = { workspace = true }
flate2          = { workspace = true }
lru             = { workspace = true }
reqwest         = { workspace = true }
sigstore-merkle = { workspace = true }
sigstore-rekor  = { workspace = true }
signed_note     = { workspace = true }
ssi             = { workspace = true }
tlog_tiles      = { workspace = true }
url             = { workspace = true }

[target.'cfg(not(madsim))'.dependencies]
tokio = { workspace = true, features = ["rt-multi-thread", "macros", "net", "io-util", "sync", "time"] }

[target.'cfg(madsim)'.dependencies]
tokio  = { version = "0.2.30", package = "madsim-tokio", default-features = false, features = ["rt", "macros", "net", "io-util", "sync", "time"] }
madsim = { workspace = true }
```

The `[target.'cfg(...)'.dependencies]` blocks mirror the ADR-0007
pattern verbatim — `prudent-admission` joins `prudent-sim` as the
second workspace crate that swaps tokio for madsim-tokio under
`cfg(madsim)`. The multi-seed coverage (ADR-0009) automatically
applies to every async test that lands in 1A.3 → 1A.5; 20 iterations
per test under the deterministic runtime.

### 4. Workspace members

`Cargo.toml` (workspace root) gains `crates/prudent-admission` in
`[workspace.members]`, kept alphabetical:

```toml
members = [
    "crates/prudent-admission",
    "crates/prudent-conformance",
    "crates/prudent-core",
    "crates/prudent-sim",
]
```

## Consequences

### Positive

- **Phase 1A modules have a home.** Sub-batches 1A.1 → 1A.5 can now
  put modules into either `prudent-core` (credentials, status_list)
  or `prudent-admission` (did_resolver, transparency, verifier)
  without further crate scaffolding.
- **The cfg-split pattern generalises.** ADR-0007 established it
  for `prudent-sim`; this batch confirms it composes cleanly for a
  second crate. The same `[target.'cfg(madsim)'.dependencies]` shape
  + `[target.'cfg(not(madsim))'.dependencies]` shape, plus the
  `madsim = { workspace = true }` direct dep so `#[madsim::test]`
  resolves.
- **CI matrix sweep passes immediately.** All seven lanes green
  on a no-functionality crate; the manifest-only work doesn't break
  anything.
- **Workspace test count grows from 17 to 19** (the crate's empty
  lib test + an empty doctest group both count as test result lines
  in `cargo test --workspace`). No new actual tests.

### Negative

- **8 new workspace dep pins** widen the dependency-graph audit
  surface. Each is Apache-2.0 / MIT compatible per the ADR-0001
  audit boundary, but more deps means more `cargo-deny` work + more
  potential supply-chain surface. The five sigstore / C2SP crates
  (`sigstore-rekor`, `sigstore-merkle`, `tlog_tiles`, `signed_note`,
  plus their transitives) are the bulk; all are Sigstore-org
  maintained (prefix-dev + Cloudflare). `reqwest` + `flate2` + `url`
  are universally-used; `lru` is small + audited.
- **Compile time grows.** First-build of `prudent-admission` pulls
  in the full sigstore + reqwest + rustls stack (~40s incremental
  on fresh cache). Subsequent builds are fast; only PRs that touch
  prudent-admission deps trigger full rebuild.
- **`reqwest 0.13` → `rustls 0.23.40`** ties the workspace's TLS
  stack to a specific rustls version. ADR-0001 already pinned
  rustls 0.23.40 for QUIC; the alignment is fortunate, not lucky.

### Residual risks

- **`sigstore-rekor 0.7.0` is a young crate.** The prefix-dev fork
  is maintained but the 0.7.x line is recent. Phase 1A.4 will
  shake out any issues; if blocking, fall back to a hand-rolled
  submission client using just `tlog_tiles` + `signed_note` +
  raw `reqwest`. Captured as a Phase 1A.4 follow-up risk.
- **`tlog_tiles 0.2.0` is no_std + alloc.** Good for the future
  embedded path (ADR-0008) but the tile-fetching layer we'll build
  in 1A.4 is necessarily `std` (it does HTTP). The
  `prudent-admission` crate is `std`-only by design.

## Alternatives considered

### Don't scaffold; let 1A.1 create the crate as a side effect

Rejected. 1A.1 lands in `prudent-core` (credentials + capability),
not `prudent-admission`. The first sub-batch that puts code in
`prudent-admission` is 1A.3 (did_resolver). Carrying the crate
scaffold inside 1A.3 conflates "set up the crate" with "ship
did_resolver" — two unrelated work items in one commit. Better to
land an empty crate first as its own reviewable unit.

### Pin `reqwest 0.12` and depend on `sigstore-rekor 0.6.x`

Rejected. The 0.6.x line predates the Rekor v2 API surface;
sigstore-rekor 0.7.0 is what implements the v2 endpoints we need
per REKOR_V2.md. `reqwest 0.13` is the alignment we need to pay.

### Use `native-tls` instead of `rustls`

Rejected. ADR-0001 pinned `rustls 0.23.40` workspace-wide for QUIC;
mixing `native-tls` for the admission HTTP client would add a
second TLS implementation to the link line. `rustls` is consistent
+ memory-safe Rust.

### Wait to add the workspace dep pins until each sub-batch needs them

Rejected. Pinning all 1A deps upfront in 1A.0 means 1A.1 → 1A.5
can land without manifest changes at the workspace level. The
review burden of "which deps are in 1A?" is concentrated in one
ADR (this one) rather than spread across five.

## Implementation notes

This batch:

1. **`Cargo.toml` (workspace)** — add `crates/prudent-admission` to
   members; add 8 new pins under §"H. Phase 1A admission-layer deps".
2. **`crates/prudent-admission/Cargo.toml`** — new file; consumes
   the workspace pins above; cfg-split tokio per ADR-0007.
3. **`crates/prudent-admission/src/lib.rs`** — new file; 6 `pub mod`
   placeholders with TODO comments naming the sub-batch / ADR.
4. **`decisions/ADR-0010-prudent-admission-crate-scaffold.md`** —
   this file.
5. **`decisions/README.md`** — index ADR-0010.

All seven CI lanes green at this commit:

- `cargo test --workspace` — 19 test groups (17 previously + 2 from
  the new crate's empty lib + doctest)
- `cargo check --workspace --no-default-features`
- `cargo check -p prudent-core --no-default-features --features crypto`
  (the no_std embedded gate from ADR-0008)
- `RUSTFLAGS="--cfg madsim" MADSIM_TEST_SEED=1 MADSIM_TEST_NUM=10
  MADSIM_TEST_CHECK_DETERMINISM=1 cargo test --workspace --release`
  (the multi-seed lane from ADR-0009)
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- `cargo fmt --all -- --check`
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features`

## Follow-up items

- **`cargo deny check`** — verify the 8 new workspace deps + their
  transitives pass `deny.toml`'s license / advisory rules. Captured
  as a small immediate follow-up; should be run before 1A.3 lands.
- **`prudent-mesh` crate scaffold** — Phase 2's analogous prerequisite.
  Same shape as this batch, but the dep additions will differ
  (quinn + minisketch-rs + rbsr instead of sigstore + reqwest).

## References

- ROADMAP §3 — planned crate layout (prudent-admission as Phase 1
  control plane)
- ROADMAP §5.1 — Phase 1A modules + verification gate
- ADR-0003 §"Decision" — crate consolidation; this crate's role
- ADR-0007 — cfg-split tokio pattern reused here
- ADR-0009 — multi-seed coverage that auto-applies to admission tests
- REKOR_V2.md §2-4 — composition of `sigstore-rekor` + `tlog_tiles` +
  `signed_note` that drove the dep pin choices
