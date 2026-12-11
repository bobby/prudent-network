# ADR-0001 — License and Dependency Baseline

**Dependency follow-up:** ADR-0093 updates Dalek/C2SP dependencies and classical
PKCS#8 verification. Prior scan results below remain historical evidence.

**Oracle amendment:** ADR-0092 replaces the PQClean conformance dependencies
with pinned libcrux dev-dependencies. The remaining decisions here stand.

**Status:** Accepted
**Date:** 2026-05-17
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** none (first ADR; establishes the convention)

**Dependency amendment (2026-12-10):** [ADR-0089](ADR-0089-dependency-audit-remediation.md)
removes unused dependencies and updates the retained security baseline.

## Context

Phase 0 implementation cannot begin without two foundational decisions:

1. **Project license.** Every published crate, vendored dependency, and downstream contribution must be license-compatible. The Rust ecosystem norm is Apache-2.0 OR MIT dual; the IETF/standards-engineering tone of Prudent's audience suggests Apache-2.0 single is also defensible. Either choice forecloses GPL/LGPL/AGPL dependencies.

2. **Dependency baseline.** Six months of downstream work hangs on which crates we pin. The crate-maturity survey in `DEPENDENCIES.md` (2026-05-17) enumerated 22 green-light pins and five at-risk dependencies that require explicit handling: Rekor v2 client (gap is narrower than first scoped — see refinement note below), `ml-dsa` 0.1.0 (brand-new), `minisketch-rs` (stale Rust wrapper around an active C library), W3C VC-CWT per RFC 9596 (no usable crate), and OID4VCI Pre-Authorized Code Flow (the existing `oid4vci` crate is abandoned).

**Refinement (same-day, 2026-05-17):** the Rekor v2 scoping in `REKOR_V2.md` found that two Rust crates already ship the v2 submission types (prefix-dev `sigstore-rekor` 0.7.0) and the C2SP tile/checkpoint primitives (Cloudflare `tlog_tiles` 0.2.0 + `signed_note` 0.2.0). The gap is the **read-and-verify composition** (tile fetching, proof reconstruction, STH cache). Effort revised from 4 → 6.4 person-weeks; strategy stays at "standalone Prudent crate" but reframed from "hand-roll from scratch" to "compose existing primitives + build the missing layer." The crate name updates from `sigstore-rekor-v2` to `rekor-tiles-rs`.

These decisions are bundled into one ADR because the license choice constrains the dependency-pin choices (Apache-2.0-compatible-only filter), and both decisions must land before the workspace `Cargo.toml` can be authored.

This ADR also establishes the `decisions/` directory and the ADR-numbering convention (see `decisions/README.md`).

## Decision

### License: Apache-2.0

Prudent ships under **Apache License 2.0**, single-license (not dual with MIT). Rationale:

- Apache-2.0's explicit patent-grant clause matters for hybrid-signature constructions, ML-DSA/ML-KEM wrappers, and cross-protocol identity-binding schemes — areas where downstream consumers benefit from the grant
- Single-license is operationally simpler than dual; the matrix of "which files are under which license" disappears
- Apache-2.0 is the de facto IETF/standards-track license; matches the audience
- Trademark protection clause (Section 6) aligns with the BRAND.md Prudent-mark posture

Crate-level exceptions are permitted for **upstream-contribution candidates** that must match the maintainer's preferred license — see "Upstream contributions" below.

Files: `LICENSE` (Apache-2.0 official text) and `NOTICE` (Evident Systems 2026 copyright per Apache convention) at the repo root.

### Dependency baseline: pin `DEPENDENCIES.md §4` verbatim

The workspace `[workspace.dependencies]` block from `DEPENDENCIES.md §4` is normative. Key pins:

- **CBOR/COSE:** `dcbor` 0.25.2 + `coset` 0.4.2 (both Apache-2.0)
- **Classical crypto:** `ed25519-dalek` 2.2.0, `x25519-dalek` 2.0.1, `sha2` 0.11.0, `hkdf` 0.13.0, `chacha20poly1305` 0.10.1 — all with `zeroize` feature enabled at workspace pin (L10)
- **Post-quantum:** `ml-dsa` `=0.1.0` (exact pin, see at-risk handling), `ml-kem` 0.3.2
- **Transport:** `quinn` 0.11.9 + `rustls` 0.23.40 (X25519MLKEM768 group already in default, since 0.23.27)
- **Simulation:** `madsim` 0.2.34, wired via `[patch.crates-io]` under `cfg(madsim)` (L18)
- **MSRV:** Rust **1.85** (pinned by `tokio` 1.52 + `quinn` 0.11.9 + `dcbor` Rust-2024 edition requirements)

### Handling of five at-risk dependencies

| Dependency | Handling | Owner | Where it lives |
|------------|----------|-------|---------------|
| Rekor v2 read-and-verify | **Compose `sigstore-rekor` + `tlog_tiles` + `signed_note`; build the missing layer as standalone `rekor-tiles-rs` crate**; coordinate with `sigstore-rs` for absorption at Phase-1A exit | `crates/transparency/` initially; extract to `rekor-tiles-rs` | See `REKOR_V2.md` |
| `ml-dsa` 0.1.0 | Pin `=0.1.0` exact; conformance crate runs **KAT-parity oracle** against `pqcrypto-mldsa` 0.1.2 on every CI | `crates/crypto-primitives/` | Re-evaluate when 0.2.x publishes |
| `minisketch-rs` | **Vendor + pin to a specific git rev** of upstream `minisketch` C library; pin Rust wrapper to 0.1.9 | `crates/mesh-routing-aem/` | Re-evaluate quarterly |
| W3C VC-CWT (RFC 9596) | **Hand-roll on top of `coset` + `dcbor`**; ~1–2 person-weeks | `crates/credentials/` | Compose, do not pull in `ssi` for this slice |
| OID4VCI Pre-Auth flow | **Hand-roll the Pre-Authorized Code Flow subset**; ~3 person-weeks | `crates/oid4vci/` | Full OID4VCI surface deferred to v1.5 |

### Two standalone upstream-contribution commitments

The crate-maturity survey identified two areas where Prudent's work is best published as standalone Apache-2.0 crates with the explicit goal of upstream adoption:

1. **`rbsr` crate** — Rust Negentropy/RBSR implementation built from spec to Prudent's discipline. License: Apache-2.0 OR MIT dual (attribution to Doug Hoyte's TS/C++ reference). Built inside `crates/rbsr/` and extracted to a standalone repository at Phase-2D exit. Full scoping in `NEGENTROPY.md`.

2. **`rekor-tiles-rs` crate** — Rust Rekor v2 (tile-based transparency log) read-and-verify client, composing prefix-dev's `sigstore-rekor` (for submission types) and Cloudflare's `tlog_tiles` + `signed_note` (for C2SP primitives) and adding the missing tile-fetching, proof-reconstruction, and STH-cache layer required by `ADMISSION §3.4`. License: Apache-2.0 (matches sigstore + Cloudflare upstreams). Outreach posture per `REKOR_V2.md`: publish-first with RFC-style pre-notification to `sigstore/rekor-tiles/discussions` at week 0, cordial coordination issue to `prefix-dev/sigstore-rust` at week 4, PR to `sigstore-rs` proposing absorption at Phase-1A exit.

Both crates may be MIT-dual-licensed if upstream maintainer preference requires it; this is the only license-exception path permitted by this ADR.

### MSRV and toolchain

- `rust-version = "1.85"` declared at workspace root
- `rust-toolchain.toml` pins the workspace toolchain to `1.85`
- The MSRV CI lane (`rust.yml` job `msrv`) gates against this version
- MSRV moves only by ADR amendment; never silently

### License-audit posture

Every transitive dependency is audited at workspace-update time via `cargo deny check` configured to allow only:

- Apache-2.0
- MIT
- BSD-2-Clause, BSD-3-Clause, BSD-2-Clause-Patent
- ISC
- Unicode-DFS-2016 (for `unicode-ident` and similar)

GPL/LGPL/AGPL surface is a hard fail. CI configuration lives in `deny.toml` (Phase 0 deliverable).

## Consequences

### Positive

- Workspace `Cargo.toml` can be authored immediately with no remaining license uncertainty
- The Apache-2.0 patent-grant clause is a defensible posture against future hybrid-cryptography patent claims (the actual claim landscape is uncertain but the grant is cheap insurance)
- Pinning to specific versions makes CI reproducible; lockfile churn becomes a security signal, not noise
- Two upstream-contribution candidates (`rbsr`, `rekor-tiles-rs`) give Prudent durable ecosystem presence beyond its own deployment
- MSRV pin to 1.85 is conservative against future Rust-edition churn

### Negative

- Apache-2.0 single (no MIT dual) excludes Prudent's primary workspace from re-license to MIT — a downstream consumer wanting MIT must either negotiate or use the upstream-contribution crates (which may be MIT-dual)
- Pinning `ml-dsa` to `=0.1.0` exact means we cannot pick up patches without an ADR amendment; the KAT-parity oracle is the safety net
- Hand-rolling five at-risk dependencies costs ~10 engineering weeks total in Phase 1A/1B/2D that we cannot avoid; the alternative (waiting for upstream maturity) is unbounded
- Vendoring `minisketch-rs` increases our maintenance surface; rotation cadence is quarterly

### Residual risks

- `ml-dsa` 0.1.0 is brand-new and may have undiscovered KAT failures; the conformance oracle catches divergence but not joint defects against `pqcrypto-mldsa`
- `sigstore-rs` v0.13.0 is stable but its v1 Rekor client is not our long-term target; v2 client work may invalidate parts of the v1 dependency we don't yet use
- A future GPL contamination of a transitive dependency would require an emergency cargo-deny audit and possible fork

## Alternatives considered

### License alternatives

- **Apache-2.0 OR MIT dual** — Rust ecosystem default. Rejected because (a) single-license is operationally simpler, (b) the patent grant is more clearly enforced in single Apache-2.0, (c) IETF standards-track work tends single-Apache. Will reconsider if a downstream consumer with a binding MIT requirement appears
- **BSD-3-Clause** — common in cryptographic libraries. Rejected because Apache-2.0's patent grant is strictly broader; BSD-3-Clause's lack of explicit patent grant is a weakness for novel-cryptography-adjacent work
- **MPL-2.0** — weaker copyleft. Rejected because file-level copyleft creates ambiguity in workspace-builds and we have no copyleft motivation
- **GPL-3.0 / AGPL-3.0** — rejected outright; Prudent's value lies in maximally-permissive composition with downstream consumers (Nebula, Yggdrasil, MeshCore, Tor) whose licenses would conflict

### Dependency-baseline alternatives

- **Use `pqcrypto-dilithium` instead of `ml-dsa`** — would eliminate the 0.1.0 brand-new risk, but `ml-dsa` is RustCrypto-canonical and the longer-term direction. Decision: pin `ml-dsa` with `pqcrypto-mldsa` as conformance oracle, not as runtime dependency
- **Use `ssi` for VC-CWT** — would save the 1–2 week hand-roll, but `ssi` is a 100k+ line crate pulling in JSON-LD/JWS/JWE machinery we don't need. Decision: compose `coset` + `dcbor` for this slice; pull `ssi` only for the DID resolver if its `did-web` support is mature
- **Wait for `sigstore-rs` to add Rekor v2** — calendar-unbounded. Decision: build the missing read-and-verify layer ourselves, composing prefix-dev and Cloudflare's existing primitives, and contribute upstream

## Implementation notes

- `LICENSE` and `NOTICE` files are in place at the repo root
- `DEPENDENCIES.md §4` carries the normative `[workspace.dependencies]` block; copy verbatim into `Cargo.toml` at workspace creation
- `.github/workflows/security.yml` already references `cargo deny check`; `deny.toml` is a Phase 0 follow-up before the first crate publishes
- The conformance oracle for `ml-dsa` vs `pqcrypto-mldsa` is a Phase 0 deliverable in `crates/conformance/`
- Quarterly re-survey of `DEPENDENCIES.md` is owned by whoever rotates the workspace lockfile

## References

- `DEPENDENCIES.md` — crate-by-crate survey driving the pin choices
- `NEGENTROPY.md` — scoping for the `rbsr` upstream-contribution crate
- `REKOR_V2.md` — scoping for the `rekor-tiles-rs` upstream-contribution crate
- `ROADMAP.md` §2.2 — lessons L10 (zeroize), L22 (no-default-features), L23 (ADR pattern)
- `BRAND.md` — Apache-2.0's trademark posture matches the Prudent-mark clearance
- Apache License, Version 2.0 — `LICENSE` file at repo root
