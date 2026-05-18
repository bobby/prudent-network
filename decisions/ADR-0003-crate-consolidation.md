# ADR-0003 — Crate Consolidation: Six Crates Grouped by Deployable Artifact

**Status:** Accepted
**Date:** 2026-05-18
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0001 (license + dependency baseline), ADR-0002 (sim-actor port); ROADMAP §3, §4; CLAUDE.md "Planned crate layout"; lessons L15, L18, L22, L23

## Context

The planned crate layout in `ROADMAP §3` enumerated **25 crates** — one per protocol concern (codec-cbor, codec-cose, crypto-primitives, crypto-hybrid, identity, address, credentials, status-list, transparency, disaster, did-resolver, oid4vci, admission-core, four admission consumer agents, five mesh-routing sub-crates, sim-actor, conformance, plus the Go sibling workspace). That layout is sylvan-shaped: sylvan grew crate boundaries during exploratory work where each subsystem was a distinct integration risk, and the prudent ROADMAP inherited that shape one-to-one.

In prudent the operational picture is different. We have **two deployable artifacts** (`prudent-admissiond` and a mesh node), **one no-I/O algorithm-and-wire-types layer** that both consume, and **two pieces of test infrastructure** (sim, conformance). Treating each protocol concern as a publishable crate has measurable costs:

- **Workspace churn.** Twenty-five `Cargo.toml` files, twenty-five `lib.rs` boilerplate stubs, twenty-five sets of lints/features/dev-deps to keep coherent.
- **Cross-crate API surface.** Each crate has to publish types that the next crate over consumes, even when the consumer is "the next layer up in the same binary." `pub use` chains and re-exports proliferate.
- **Semver overhead.** Every crate is a version-cadence cell. A bug fix in `codec-cose` requires a coordinated bump across `credentials`, `transparency`, `admission-core`, and four consumer agents.
- **Feature-unification surprise (L22).** More crates means more places where a single dependency's features unify across the workspace in ways that mask `--no-default-features` regressions.
- **Cognitive load.** "Which crate owns this?" is a constant question when there are 25 of them and the boundaries are protocol-concern fine-grained rather than deployment-coarse-grained.

The trade we lose with fewer crates is **granular per-concern versioning** and **per-concern reusability outside prudent**. For both: the spec freezes at v1 and the byte-equality conformance gate (`ADMISSION.md §12.3`, `MESH_ROUTING.md §10.3`) makes breaking changes loud anyway; and the unit of reuse outside prudent is "the wire-format-and-algorithm core" or "the mesh runtime" — not "the cuckoo-filter demerit policy submodule."

Two crates already exist (`crates/identity/`, `crates/sim-actor/`). The consolidation needs to absorb them without losing the L15 cross-binding contract that `crates/identity/` exists to protect, and without breaking the sim-actor port's ADR-0002 contract.

## Decision

**Prudent ships six Rust crates** plus the sibling Go workspace:

| Crate | std-ness | Role | Modules |
|-------|----------|------|---------|
| `prudent-core` | `std` today, `no_std + alloc` target (§Consequences) | Algorithms + wire types + identity; no I/O | `codec::{cbor, cose}`, `crypto::{primitives, hybrid}`, `identity`, `address`, `credentials`, `status_list`, `capability` |
| `prudent-admission` | `std` | Control-plane runtime + consumer agents | `verifier`, `issuer::oid4vci`, `transparency`, `disaster`, `did_resolver`, `agents::{nebula, yggdrasil, meshcore, tor}` (feature-gated) |
| `prudent-mesh` | `std` | Data-plane runtime | `routing`, `quic`, `aem`, `bootstrap`, `trust` |
| `prudent-sim` | `std` | Actor sim framework (madsim/tokio dual-mode, L18) | unchanged from existing `sim-actor` module shape |
| `prudent-conformance` | `std` | Vector loader + byte-equality harness | `loader`, `harness`, `vectors` |
| `rbsr` | `no_std + alloc` target | Negentropy (Apache-2.0 OR MIT; extractable per `NEGENTROPY.md`) | per its own design |

Plus `reference-impl-go/` as the sibling Go workspace (unchanged).

### Grouping rationale

- **`prudent-core`** groups everything that is **pure functions and types** with no I/O, no async, and no transport. That is precisely the set of artifacts whose cross-protocol identity binding is load-bearing (L15): the four-pubkey concatenation order, the `pubkey_thumbprint`, the IPv6 IID HKDF derivation, the VC subject identifier, and the COSE-Sign hybrid envelope discipline (L4). Keeping these in one crate makes drift between admission and mesh on any of those bindings a compile-time impossibility rather than a coordination problem across separately versioned crates.
- **`prudent-admission`** is the control plane as a single deployable artifact. The consumer agents (Nebula, Yggdrasil, MeshCore, Tor) are **feature-gated modules**, not separate crates: a Nebula-only deployment compiles only the Nebula agent code. This matches the operational reality that the agent surface is "drivers behind a common verifier+issuer" rather than independent libraries.
- **`prudent-mesh`** is the data plane as a single deployable artifact. Routing, QUIC transport, anti-entropy, bootstrap, and the TOFU/admission-integrated trust modes are tightly coupled — the natural unit of reuse is the whole runtime, not its parts.
- **`prudent-sim`** stays separate because of its compile-time `cfg(madsim)` surface and because it is a dev-dep across the family (it cannot live inside `prudent-mesh` without dragging its tooling into runtime builds).
- **`prudent-conformance`** stays separate so the harness can depend on both `prudent-core` and the Go implementation's outputs without circularity, and so the locked vector set lives next to its loader rather than scattered.
- **`rbsr`** stays separate by deliberate plan: it is Apache-2.0 OR MIT dual-licensed (vs. the rest of prudent at Apache-2.0 single per ADR-0001), and per `NEGENTROPY.md` will be extracted to its own repository at Phase-2D exit. Isolating it now matches the eventual extraction.

### Feature-flag posture

- `prudent-core`: `default = ["crypto"]`. The `crypto` feature toggles `ml-dsa`/`ml-kem`/`ed25519-dalek`/`x25519-dalek` (heavy PQ deps). Parser-only consumers and embedded targets that only need to validate wire formats can disable. The `--no-default-features` CI lane (L22) stays green.
- `prudent-admission`: `default = []`. Features `agent-nebula`, `agent-yggdrasil`, `agent-meshcore`, `agent-tor` opt in to specific drivers. The `prudent-admissiond` binary in this crate turns on whichever agents the deployment needs.
- `prudent-mesh`: `default = []` for the library; the `prudent-meshd` binary enables what it needs.
- `prudent-sim`: keeps existing `cli` feature for the `prudent-fleet` binary.

### Migration of existing crates

The two crates already in `crates/` are absorbed as follows:

| Existing | Becomes | Mechanism |
|----------|---------|-----------|
| `crates/identity/` (`prudent-identity`) | `crates/prudent-core/` (`prudent-core`), `identity` module | Directory rename + module re-nesting (`src/{derive,keyset,thumbprint}.rs` → `src/identity/{derive,keyset,thumbprint}.rs`); intra-crate `crate::*` paths updated to `super::*` within the module; crate-level `pub use` retains the same identity surface at `prudent_core::*` |
| `crates/sim-actor/` (`prudent-sim-actor`) | `crates/prudent-sim/` (`prudent-sim`) | Directory rename + package rename; library name `prudent_sim_actor` → `prudent_sim`; binary `prudent-fleet` unchanged; the `prudent-identity` dep becomes `prudent-core` with the `crypto` feature on |

ADR-0002's contract for the sim-actor port survives: this consolidation moves the crate boundary, not the code-level decisions it captured. ADR-0002 stays Accepted; its file-by-file inventory still applies inside `crates/prudent-sim/`.

## Consequences

### Positive

- **Crate count: 25 → 6.** Each crate has one obvious deployable identity (algorithm core, control plane, data plane) or one obvious operational role (sim, conformance, extractable rbsr).
- **L15 cross-binding contract enforced by module structure, not coordination.** Identity, addressing, credentials, and COSE envelopes all live in the same crate. Reordering the four-pubkey concatenation order or changing the HKDF salt would require editing files in one directory, not across four separately versioned crates.
- **Consumer agents stop being separate crates.** A Nebula-only deployment is one `cargo build --features agent-nebula` away, not a coordinated dependency set.
- **Fewer `Cargo.toml` files to keep coherent.** Workspace-level pins (DEPENDENCIES.md §4) flow through six manifests instead of twenty-five.
- **Test layout collapses naturally.** Integration tests that span codec + crypto + identity become single-crate integration tests instead of cross-crate workspace tests, and round-trip through the production API (L12) becomes the obvious shape.

### Negative

- **`prudent-core` cannot start as `no_std + alloc`.** The existing `identity` crate and the workspace pins use `std` features today (`sha2` with `std`, `dcbor` with `std`, etc.). The `no_std + alloc` target stays the design intent for embedded consumers (LoRa gateways via MeshCore) but is captured as a Phase-0 follow-up rather than gating this consolidation. The module structure does not foreclose the migration.
- **Granular per-concern semver is lost.** A consumer that wants only `address` derivation pulls all of `prudent-core` and inherits its semver cadence. For prudent's intended audience (deployers, not library-consumers) this is acceptable; for true embedded reuse the per-module API surface can still be carved out later if a real downstream need emerges.
- **Larger compile units mean slower per-crate compile cycles.** Mitigation: the `crypto` feature gate on `prudent-core` lets developers working on wire-format-only code skip the PQ deps during iteration.
- **Refactor cost.** Two crates plus the workspace `Cargo.toml`, plus CLAUDE.md §"Planned crate layout", plus ROADMAP §3 and §4.3, plus ADR-0002's path references — all touch this change. Captured below in Implementation notes.

### Residual risks

- **Feature unification under `--no-default-features` (L22).** With consumer agents as features rather than crates, the CI matrix must include `--no-default-features` and at least one minimal-features build per crate to catch agent-side regressions. This is already in scope per L22; the consolidation makes it more important.
- **`prudent-core` becomes a wide blast radius.** A regression in any wire-format type can affect every downstream user. Mitigation: locked byte-exact vectors per module (L5), and the two-implementation byte-equality gate (L6) catching divergence early. This is the same posture as before; the consolidation does not weaken it.
- **`rbsr` separation must be enforced.** It is tempting to fold rbsr into `prudent-mesh` once the conformance vectors green. Don't — the Apache-2.0 OR MIT dual license and the extraction plan in `NEGENTROPY.md` need the boundary preserved.

## Alternatives considered

### One mega-crate (`prudent`)

Rejected. Loses the `no_std + alloc` migration path for the algorithm core; loses the dev-dep boundary for sim and conformance; conflates the rbsr license boundary; makes the `prudent-admissiond` and mesh-node binaries indistinguishable at the dependency-graph level.

### The original 25-crate layout

Rejected as the prompt of this ADR. The cost-benefit tilts against fine-grained crates given prudent's deployment model.

### Eight crates (split `prudent-core` into `prudent-codec`, `prudent-crypto`, and `prudent-types`)

Rejected. The split would force the L15 cross-binding contract (identity ↔ addressing ↔ credentials ↔ COSE envelope) to span three crates, exactly the failure mode this ADR is designed to prevent. Feature flags within `prudent-core` (the `crypto` flag) cover the same parser-only-consumer use case more cheaply.

### Keep agents as separate crates inside the consolidation

Rejected. The four admission consumer agents are drivers behind a common verifier+issuer; they share the same identity surface, the same credential cache, and the same status-list discipline. Separate crates would mean each agent re-exports the same `prudent-admission-core` API. Modules with a feature flag per backend match the operational reality and let `prudent-admissiond` ship as one binary.

## Implementation notes

This ADR is being landed alongside the refactor itself, not before it. The refactor touches:

1. **ADR-0003 (this file)** — written and added to `decisions/README.md` index.
2. **`crates/identity/` → `crates/prudent-core/`.** Directory rename; existing `src/{derive,keyset,thumbprint}.rs` moves under `src/identity/`. The crate root `lib.rs` declares `pub mod identity;` and re-exports `KeySetBytes`, `PubkeyThumbprint`, etc. at the crate root for source-compatibility with consumers (specifically `prudent-sim`). The `derive-keys` feature renames to `crypto` (broader scope; eventual home of all crypto primitives) and stays default-on. Future modules (`codec`, `address`, `credentials`, `status_list`, `capability`) are stubs awaiting Phase-0.E onward.
3. **`crates/sim-actor/` → `crates/prudent-sim/`.** Directory rename, package rename to `prudent-sim`, library name to `prudent_sim`, binary `prudent-fleet` unchanged. Dep `prudent-identity` becomes `prudent-core` with `features = ["crypto"]`.
4. **Workspace `Cargo.toml`.** Members list updated to `crates/prudent-core` + `crates/prudent-sim`.
5. **CLAUDE.md.** §"Planned crate layout" rewritten to the six-crate table; §"Tech Stack (planned)" cross-references updated; the `crates/` tree at the top updated.
6. **ROADMAP.md.** §3 rewritten to the new layout (with the same module-level deliverables enumerated as Phase-0 gates); §4.1 deliverables relabeled from crates to modules; §4.3 follow-up table updated (the "Pre-Phase-1 `crypto-primitives` crate" row becomes a `prudent-core::crypto` module milestone).
7. **ADR-0002 path references.** ADR-0002 references `crates/sim-actor/` extensively; those references are preserved in the ADR (it is historical) but a paragraph at the top notes that the crate path is now `crates/prudent-sim/`. ADR-0002's status stays Accepted.

The refactor preserves all current test surface: every `cargo test` invocation that was green before is green after, with the import path `prudent_identity::*` replaced by `prudent_core::*` and `prudent_sim_actor::*` by `prudent_sim::*`.

Follow-up items spawned by this ADR (added to ROADMAP §4.3):

- **`prudent-core` no_std + alloc migration.** Re-pin `sha2`, `dcbor`, `coset`, `zeroize`, `hkdf` with `default-features = false`; gate the `std`-requiring surface (file-backed vectors, error trait impls) behind a `std` feature; verify the `crypto` PQ deps compile under `no_std + alloc`. Target: Phase 0 close.
- **`prudent-conformance` crate creation.** Currently nothing to consolidate into it; the harness lands during Phase 0 alongside the codec module.
- **CI matrix expansion.** Add `--no-default-features` builds per crate to the existing `test-stable` and `test-madsim` lanes (L22). Specifically test `prudent-core --no-default-features` (parser-only build) and `prudent-admission` with each agent feature individually.

## References

- ROADMAP §2 lessons **L4** (hybrid envelope discipline), **L15** (cross-protocol identity binding), **L18** (sim runtime modes), **L22** (`--no-default-features` lane), **L23** (ADR-per-decision)
- ROADMAP §3 (planned crate layout — superseded by this ADR)
- CLAUDE.md "Planned crate layout" (updated by this ADR)
- `NEGENTROPY.md` (rbsr extraction plan justifying the separate crate)
- `BRAND.md` (the `prudent-` prefix convention for the crate family)
- ADR-0001 §"License" (Apache-2.0 single — drives the rbsr dual-license exception note)
- ADR-0002 (sim-actor port — survives this consolidation unchanged in substance)
