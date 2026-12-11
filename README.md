# Prudent

Federated, partition-tolerant, post-quantum-aware admission control for sovereign mesh networks — the credential layer no existing tool ships. Composes with [Nebula](https://github.com/slackhq/nebula), [Yggdrasil](https://yggdrasil-network.github.io/), [MeshCore](https://meshcore.dev/), and [Tor v3](https://www.torproject.org/) rather than replacing them.

**Status:** Phase 0 implementation. Design specs at v0.2. Not yet production. See [`ROADMAP.md §4.3`](ROADMAP.md#43-phase-0-follow-up-items-discovered-during-landing) for open follow-up items — these are also the best entry points for first contributions.

## What this is

Prudent is three documents and a set of Rust crates that together address one specific gap in the sovereign-mesh ecosystem: **federated admission and revocation across organisational boundaries, with disaster-mode liveness under partition, designed for the post-quantum cryptographic horizon**. The data-plane work composes with existing overlays rather than replacing them.

- **[Prudent Admission](ADMISSION.md)** (v0.2) — the federated, PQ-aware admission and key-rotation control plane. Issues Prudent-profile membership credentials over standard COSE, manages revocation via W3C Bitstring Status List 2025 with partition-tolerant Re-Affirmation Credentials, anchors mis-issuance detection in Sigstore Rekor v2, and supports Disaster Mode local-quorum emergency issuance with retroactive transparency-log reconciliation. Each Site is a [W3C DID](https://www.w3.org/TR/did-1.1/); federation is by mutual Cross-Site Trust Credentials with no global root. This is the genuinely novel artefact in the design.

- **[Prudent Mesh](MESH_ROUTING.md)** (v0.2) — a single-tier IP overlay mesh routing protocol that exercises Prudent Admission end-to-end. Yggdrasil-class tree routing with snake fallback. PinSketch + Negentropy anti-entropy for membership reconciliation. QUIC with TLS 1.3, hybrid X25519 + ML-KEM-768 key exchange, mutual ML-DSA-44 live authentication and Ed25519 + ML-DSA-44 identity delegation. RFC 4193 ULA addressing with key-derived interface IDs.

- **[Prudent Protocols](PROTOCOLS.md)** (v0.2) — the shared algorithm registry and phasing roadmap both specs reference. Establishes the load-bearing cross-protocol identity binding: one hybrid keypair set per member (Ed25519 + ML-DSA-44 + X25519 + ML-KEM-768), with `pubkey_thumbprint = SHA-256` over the canonical four-pubkey concatenation feeding both the admission VC subject and the mesh-routing IPv6 interface ID. A verifier holding a member's VC can derive the expected IPv6 address; the converse is true at TLS handshake time.

## Why this exists

There are good sovereign-mesh tools. [Headscale](https://github.com/juanfont/headscale) needs an online controller. [Nebula](https://github.com/slackhq/nebula)'s CA is per-deployment but cannot federate. [SCION](https://scion-architecture.net/)'s TRC is federated but AS-scale and heavyweight. [libp2p](https://libp2p.io/)'s PSK is symmetric. None of these solve **disaster-mode admission across federated organisations with PQ-aware credentials**. Prudent does.

The data-plane novelty is more modest: Prudent Mesh is "Yggdrasil-with-conformance-discipline" — production-validated primitives composed into one stack, with locked byte-exact test vectors and a two-implementation gate before any version freezes. The genuine novelty is concentrated in the admission and revocation layer; the routing layer is the validating reference data plane.

## Architecture

```
                ┌──────────────────────────┐
                │   Prudent Admission      │  control plane
                │   (federated CA + VCs +  │  — credentials, revocation,
                │    Disaster Mode +       │    partition tolerance,
                │    transparency log)     │    governance
                └────────────┬─────────────┘
                             │ consumed by
                             ▼
   ┌─────────────────────────────────────────────────────────┐
   │ Consumers (one admission-agent per data-plane tool):    │
   │   Nebula CA  •  Yggdrasil  •  MeshCore  •  Tor v3       │
   │                     - and -                             │
   │   Prudent Mesh    (the reference data plane)            │
   └─────────────────────────────────────────────────────────┘
                             │
                             ▼
                ┌──────────────────────────┐
                │   Prudent Mesh           │  data plane
                │   (tree routing +        │  — single-tier IP overlay,
                │    QUIC hybrid +         │    Yggdrasil-class
                │    PinSketch/Negentropy) │
                └──────────────────────────┘
```

## Documents

| Document | Purpose |
|----------|---------|
| [`ADMISSION.md`](ADMISSION.md) | Prudent Admission specification (v0.2) |
| [`MESH_ROUTING.md`](MESH_ROUTING.md) | Prudent Mesh specification (v0.2) |
| [`PROTOCOLS.md`](PROTOCOLS.md) | Shared crypto registry and cross-protocol identity binding (v0.2) |
| [`ROADMAP.md`](ROADMAP.md) | Implementation plan with 24 lessons learned and Phase 0 follow-up tracking |
| [`THREAT_MODEL.md`](THREAT_MODEL.md) | Joint threat model covering integrated-system seams |
| [`DEPENDENCIES.md`](DEPENDENCIES.md) | Workspace dependency pin survey |
| [`NEGENTROPY.md`](NEGENTROPY.md) | Scoping for the `rbsr` upstream-contribution crate |
| [`REKOR_V2.md`](REKOR_V2.md) | Scoping for the `rekor-tiles-rs` upstream-contribution crate |
| [`BRAND.md`](BRAND.md) | Trademark and namespace clearance for the "Prudent" name |
| [`CLAUDE.md`](CLAUDE.md) | Contributor orientation: design discipline, document map, the 24 lessons, the relationship to prior implementations |
| [`decisions/`](decisions/) | Architecture Decision Records (`ADR-NNNN.md`) |
| [`research/`](research/) | 38 reference items (RFCs, IETF drafts, FIPS standards, academic papers, W3C / OIDF / Sigstore specs). Each subdirectory has a `NOTES.md` keyed to the spec section that cites it. |

## Current state

Two Phase 0 crates have landed end-to-end (consolidated per [ADR-0003](decisions/ADR-0003-crate-consolidation.md)):

- **`crates/prudent-sim`** (formerly `crates/sim-actor`) — actor-based simulation framework. One tokio task per simulated node, each running real production code (currently a `StubTreeRunner`; real `mesh-routing-core::TreeRunner` slots in at Phase 1) against a `VirtualTransport` trait. Generic over `R: TreeRunnerLike`, so the framework survives the eventual real-runner landing without changes to actor / aggregator / fleet / transport / peer. Multi-node convergence verified to N=200 mesh-degree-32. 40 tests across unit + integration.

- **`crates/prudent-core`** (formerly `crates/identity`) — the no-I/O algorithms-and-wire-types layer. Today exposes the `identity` module (typed `KeySet` + `PubkeyThumbprint` primitives); future modules (`codec`, `crypto`, `address`, `credentials`, `status_list`, `capability`) sit alongside it. The locked all-zero-stand-ins thumbprint vector `0x8ce8ba8e726ee892…` is pinned as a `pub const` with an external Python witness in [`crates/prudent-core/tests/witness_check.md`](crates/prudent-core/tests/witness_check.md) per the cross-language conformance discipline. 15 tests with all-features.

Plus the foundation: workspace `Cargo.toml` with the normative dependency pinset, `rust-toolchain.toml` at 1.85, `deny.toml` for cargo-deny Apache-2.0-compatible-only licence enforcement, and `.github/workflows/` carrying five workflows (Rust build/test with five lanes, CDDL schema validation, Rust ↔ Go conformance harness skeleton, security audit, plus a PR template).

The next Phase 0 module is `prudent_core::crypto`, which will close [follow-up item #1](ROADMAP.md#43-phase-0-follow-up-items-discovered-during-landing) (secret-bundle return type for `prudent_core::identity::derive_keyset_from_seed`).

## Build and test

```bash
# All gates that CI runs.
cargo build --workspace --release
cargo test --workspace
cargo test --workspace --no-default-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features

# Deterministic-simulation compile-check (runtime wiring is Phase 0.X work).
RUSTFLAGS="--cfg madsim" cargo check -p prudent-sim

# Single-crate test runs.
cargo test -p prudent-core --all-features
cargo test -p prudent-sim
```

[`.github/workflows/rust.yml`](.github/workflows/rust.yml) is the canonical CI surface. Five lanes: tokio test, madsim compile-check, no-default-features, MSRV check (Rust 1.85), and doc build with `-D warnings`.

## Contributing

This is an early-stage open-source project. The most useful entry points are the five OPEN items in [`ROADMAP.md §4.3`](ROADMAP.md#43-phase-0-follow-up-items-discovered-during-landing) — each is bounded, well-scoped, and gates a downstream phase. Two of the items (`rbsr` Negentropy port and `rekor-tiles-rs` Rekor v2 client) are also tracked as standalone upstream-contribution candidates with their own scoping docs.

Before opening a PR, read [`CLAUDE.md §"Design Discipline"`](CLAUDE.md#design-discipline--load-bearing-rules) — the 24 lessons (L1–L24) name the load-bearing rules. The [PR template](.github/PULL_REQUEST_TEMPLATE.md) asks you to cite the relevant `L#` when load-bearing behaviour changes.

ADR conventions are in [`decisions/README.md`](decisions/README.md): one ADR per non-obvious decision, append-only numbering, status transitions documented.

## Provenance

Prudent grew out of two prior design passes (codenames *sylvan* and *Reticulum v2*) that explored the same problem space at smaller scope. Those projects surfaced the 24 lessons distilled in [`ROADMAP.md §2`](ROADMAP.md#2-lessons-learned-from-prior-work). Sylvan is the *lesson source*, not the *code source*: a portion of `crates/prudent-sim` ports patterns proven at the 1k-node convergence regime in sylvan's Phase 5.3 work; all wire-format and protocol surface starts fresh against Prudent's specs.

## License

Apache License 2.0, single (not dual). The choice reflects the explicit patent-grant clause around hybrid-signature constructions, the IETF / standards-track audience the project targets, and the trademark posture documented in [`BRAND.md`](BRAND.md). See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE) for the canonical text and copyright. Per-crate exceptions are permitted only for upstream-contribution candidates whose host maintainer requires a different licence; see [`decisions/ADR-0001-license-and-dependency-baseline.md`](decisions/ADR-0001-license-and-dependency-baseline.md).
