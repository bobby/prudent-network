# ADR-0008 — `prudent-core` `no_std + alloc` migration (Phase 0.I)

**Status:** Accepted
**Date:** 2026-05-18
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0001 (license + dependency baseline), ADR-0003 (crate consolidation — promised this migration in §"Negative consequences"), ADR-0005 (codec — landed dcbor + coset), ADR-0007 (madsim — preceding sub-batch); ROADMAP §2 lesson **L22** (`--no-default-features` lane); ROADMAP §4.3 "prudent-core no_std + alloc migration" row

## Context

ADR-0003 §"Negative consequences" promised the no_std + alloc
migration as a Phase-0 follow-up:

> **`prudent-core` cannot start as `no_std + alloc`.** The existing
> `identity` crate and the workspace pins use `std` features today
> [...]. The `no_std + alloc` target stays the design intent for
> embedded consumers (LoRa gateways via MeshCore) but is captured as
> a Phase-0 follow-up rather than gating this consolidation.

The migration is the last open Phase-0 follow-up. With 0.F (codec),
0.G (conformance), 0.H (madsim wiring) landed, `prudent-core` is
ready to make the embedded build target reachable.

## Decision

Phase 0.I makes `cargo check -p prudent-core --no-default-features --features crypto`
compile — the embedded build path. The default build behaviour is
unchanged: identical std behaviour, identical test counts, all CI
lanes green.

### 1. Feature graph

```toml
[features]
default = ["crypto", "std"]
std = [
    "dcbor/std",
    "coset/std",
    "ed25519-dalek?/std",
    "rand_core?/std",
    "rand_chacha?/std",
    "thiserror/std",
]
crypto = [
    "dep:ed25519-dalek",
    "dep:ml-dsa",
    "dep:x25519-dalek",
    "dep:ml-kem",
    "dep:rand_chacha",
    "dep:rand_core",
]
```

`std` is default-on so existing downstream consumers keep std
behaviour. Embedded opts out with `--no-default-features --features
crypto`. `crypto` stays orthogonal to `std` (the four PQ keygen
crates already work `no_std + alloc`).

### 2. `dcbor` feature-graph quirk

`dcbor 0.25.2` requires **one of** `std` or `no_std` to be active —
not "additive vs. opt-out". Resolution: prudent-core activates
`dcbor/no_std` unconditionally as the base; the `std` feature
additively layers `dcbor/std` on top. dcbor accepts both
simultaneously; std-gated paths win precedence.

```toml
dcbor = { workspace = true, features = ["no_std"] }
```

### 3. Crate-level no_std gate

`crates/prudent-core/src/lib.rs`:

```rust
#![cfg_attr(not(feature = "std"), no_std)]
extern crate alloc;
```

### 4. Explicit `alloc::*` imports in six source files

Under no_std, `Vec` and `String` aren't in core's prelude. Every
source file using them adds:

```rust
use alloc::vec::Vec;
use alloc::string::{String, ToString};
use alloc::format;
use alloc::vec;   // for the macro
```

Same source compiles in both modes (std re-exports alloc types).

Files touched: `codec/cbor.rs`, `codec/cose.rs`, `crypto/hybrid.rs`,
`crypto/primitives.rs`, `identity/keyset.rs`, `identity/thumbprint.rs`.

### 5. `std::error::Error` impl gated

`identity/thumbprint.rs`:

```rust
#[cfg(feature = "std")]
impl std::error::Error for ThumbprintError {}
```

thiserror 2.x handles the codec / crypto error enums automatically
via its own internal `std`-feature gate.

### 6. `codec::cose` gated behind `crypto`

`codec::cose` wraps `crypto::hybrid::HybridSignature44/65`; with
`crypto` off, those types don't exist. Module declaration is
feature-gated. `codec::cbor` stays unconditional — parser-only
consumers still get dCBOR decode/encode.

### 7. New CI lane step

`test-no-default-features` gains:

```yaml
- name: cargo check (prudent-core no_std + alloc + crypto)
  run: cargo check -p prudent-core --no-default-features --features crypto
```

### 8. CI msrv lane bump 1.85 → 1.89

Catch-up from Phase 0.F's `rust-toolchain.toml` bump (the CI msrv
lane was still pinned to 1.85.0).

## Consequences

### Positive

- **Embedded target reachable.** Embedded consumers can pull
  `prudent-core` with crypto but without std.
- **CI guards drift.** New `cargo check` step fires per PR.
- **Default behaviour unchanged.** All workspace tests 100% green
  under both lanes.
- **Last Phase-0 follow-up closed.** All eight ROADMAP §4.3 rows
  are now LANDED.

### Negative

- **`dcbor/no_std` always on, even under std.** Forced by upstream
  feature-graph quirk; behaviour identical, just visible in the
  feature graph.
- **Explicit alloc imports in 6 files.** Mechanical noise; convention
  documented here.
- **`codec::cose` requires `crypto`.** Parser-only consumers can't
  structurally decode COSE_Sign without crypto. No concrete use
  case for that mode today.

### Residual risks

- **Tests still use std.** `#[cfg(test)]` modules use `std::` freely.
  `cargo check` is the embedded gate, not `cargo test`.
- **`dcbor 0.26+` could break the dual-feature trick.** Track
  upstream.
- **`coset 0.4.2` no_std posture is implicit.** Builds under our
  no_std lane today but doesn't advertise no_std. Track for upstream
  changes.

## Alternatives considered

### Defer no_std to Phase 1

Rejected. Leaves the last Phase-0 row open; ADR-0003 promised it.

### Use `core::error::Error` (1.81+)

Rejected for this batch. thiserror 2.x handles most enums correctly;
the one manual impl is cleanest with a cfg gate. Could rotate later.

### Separate `std` / `alloc-only` orthogonal features

Rejected. Cargo doesn't support mutually-exclusive features;
"default-on `std`, explicit opt-out" is the standard pattern.

### Don't gate `codec::cose` behind `crypto`

Rejected. cose envelopes wrap hybrid sigs; without crypto the cose
types are meaningless and unbuildable.

## Implementation notes

This batch:

1. Workspace `Cargo.toml`: drop `std` from base pins on dcbor, coset,
   ed25519-dalek, rand_core.
2. `crates/prudent-core/Cargo.toml`: `default = ["crypto", "std"]`;
   add `std` feature with conditional dep activations;
   `dcbor = { ..., features = ["no_std"] }`.
3. `crates/prudent-core/src/lib.rs`: cfg_attr + `extern crate alloc`.
4. 6 source files: explicit `use alloc::*` imports.
5. `crates/prudent-core/src/identity/thumbprint.rs`: gate Error impl.
6. `crates/prudent-core/src/codec/mod.rs`: gate `pub mod cose`.
7. `.github/workflows/rust.yml`: new no_std + alloc + crypto check
   step; msrv lane bump 1.85→1.89.
8. `decisions/ADR-0008-prudent-core-no-std-migration.md` (this file).
9. `decisions/README.md`: index ADR-0008.
10. `ROADMAP.md` §4.3: close no_std row as LANDED.

Tests at Phase-0.I close are identical to Phase-0.H — the migration
is a feature-graph + cfg restructure, not a code change. All
workspace tests + both CI lanes green. The new CI gate is a
`cargo check`, not a test run (no_std targets don't have a way to
*run* tests without a target runner).

## Follow-up items

- **`coset` no_std posture audit** — track upstream.
- **`core::error::Error` migration** — Phase 1+ could rotate the
  ThumbprintError impl to a thiserror-derive shape.
- **Embedded reference deployment** — Phase 1B/1C lands a documented
  LoRa-gateway-via-MeshCore consumer of the no_std build path.

## References

- ROADMAP §2 lesson **L22** — `--no-default-features` lane
- ROADMAP §4.3 — "prudent-core no_std + alloc migration" OPEN row
  (closed in this batch)
- ADR-0001 §"Dependency baseline" — original workspace pins
- ADR-0003 §"Negative consequences" — original promise of this
  migration
- `dcbor 0.25.2` Cargo.toml `[features]` — the `std`/`no_std`
  duality that drives the dual-activation trick
- CLAUDE.md "What Prudent does not do" — LoRa gateways via MeshCore
  as the embedded motivator
