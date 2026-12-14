# Prudent

Federated, partition-tolerant, post-quantum-aware admission control for sovereign mesh networks. Composes with [Nebula](https://github.com/slackhq/nebula), [Yggdrasil](https://yggdrasil-network.github.io/), [MeshCore](https://meshcore.dev/), and [Tor v3](https://www.torproject.org/) rather than replacing them.

**Status:** Pre-release. The workspace includes admission libraries, the
native mesh and L2 daemons, experimental consumer adapters, and an
independent Go conformance peer for selected artifacts. The approved
Nebula and SimpleX pilot has synthetic lab evidence. Physical deployment
and independent review remain open. See [readiness and evidence](docs/readiness.md)
for current results and reproduction commands.

## What this is

Prudent is three documents and a set of Rust crates that together address one specific gap in the sovereign-mesh ecosystem: **federated admission and revocation across organisational boundaries, with a design for bounded operation during partitions and migration to post-quantum cryptography**. The data-plane work composes with existing overlays rather than replacing them.

- **[Prudent Admission](ADMISSION.md)** (v0.2) — the federated, PQ-aware admission and key-rotation control plane. Issues Prudent-profile membership credentials over standard COSE, manages revocation using a Prudent profile of compressed status bitstrings and supports bounded Re-Affirmation Credentials, anchors mis-issuance detection in Sigstore Rekor v2, and supports Disaster Mode local-quorum emergency issuance with retroactive transparency-log reconciliation. Each Site is a [W3C DID](https://www.w3.org/TR/did-1.1/); federation is by mutual Cross-Site Trust Credentials with no global root. This is the genuinely novel artefact in the design.

- **[Prudent Mesh](MESH_ROUTING.md)** (v0.2) — a single-tier IP overlay mesh routing protocol that exercises Prudent Admission end-to-end. Yggdrasil-class tree routing with snake fallback. PinSketch + Negentropy anti-entropy for membership reconciliation. QUIC with TLS 1.3, hybrid X25519 + ML-KEM-768 key exchange, mutual ML-DSA-44 live authentication and Ed25519 + ML-DSA-44 identity delegation. RFC 4193 ULA addressing with key-derived interface IDs. Forwarded traffic is visible at native mesh relays after link decryption.

- **[Prudent Protocols](PROTOCOLS.md)** (v0.2) — the shared algorithm registry and phasing roadmap. Each member has one four-key identity (Ed25519, ML-DSA-44, X25519 and ML-KEM-768). SHA-256 over the canonical public-key tuple identifies the admission credential subject and the mesh-routing peer. Address derivation uses HKDF over the same tuple and the configured network GID. A verifier can check the resulting IPv6 address against the member identity authenticated by the credential and TLS handshake.

## Why this exists

Communities can use existing overlays for transport while requiring their own
membership attestations, revocation and federation policies. Prudent Admission
provides those controls. The approved messaging pilot uses self-managed Nebula
with self-hosted SimpleX and a plain-LAN control. Prudent Mesh remains a reference
data plane and a lab comparison. [Pilot scope](decisions/ADR-0085-trusted-community-pilot-scope.md)

Applications that need private conversations must protect content end to end
and authenticate the people or devices participating in those conversations.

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
| [`ROADMAP.md`](ROADMAP.md) | Implementation plan, lessons learned, and release gates |
| [`docs/readiness.md`](docs/readiness.md) | Current capabilities, reproducible checks, and remaining pilot evidence |
| [`THREAT_MODEL.md`](THREAT_MODEL.md) | Joint threat model covering integrated-system seams |
| [`DEPENDENCIES.md`](DEPENDENCIES.md) | Workspace dependency pin survey |
| [`NEGENTROPY.md`](NEGENTROPY.md) | Scoping for the `rbsr` upstream-contribution crate |
| [`REKOR_V2.md`](REKOR_V2.md) | Scoping for the `rekor-tiles-rs` upstream-contribution crate |
| [`BRAND.md`](BRAND.md) | Trademark and namespace clearance for the "Prudent" name |
| [`decisions/`](decisions/) | Architecture Decision Records (`ADR-NNNN.md`) |
| [`research/`](research/) | 38 reference items (RFCs, IETF drafts, FIPS standards, academic papers, W3C / OIDF / Sigstore specs). Each subdirectory has a `NOTES.md` keyed to the spec section that cites it. |

## Workspace

| Component | Role |
| --- | --- |
| [`prudent-core`](crates/prudent-core/) | Shared wire types, identity, addressing and cryptographic primitives |
| [`prudent-admission`](crates/prudent-admission/) | Verification, issuance, federation, revocation and feature-gated consumer adapters |
| [`prudent-mesh`](crates/prudent-mesh/) | Native routing, QUIC transport, discovery and the `prudent-meshd` daemon |
| [`prudent-l2`](crates/prudent-l2/) | Payload protection over an existing L2 substrate and the `prudent-l2d` daemon |
| [`prudent-sim`](crates/prudent-sim/), [`prudent-interop`](crates/prudent-interop/) | Simulation and integration test infrastructure |
| [`prudent-conformance`](crates/prudent-conformance/), [`reference-impl-go`](crates/reference-impl-go/) | Locked vectors, implementation comparisons and format oracles |
| [`rbsr`](crates/rbsr/), [`minisketch`](crates/minisketch/) | Negentropy and PinSketch reconciliation |

## Build and test

The workspace pins Rust 1.89. These commands exercise the main local Rust
checks. See the [workflow index](.github/workflows/README.md) for the full
CI matrix, including its feature-specific builds and independent format checks.

```sh
cargo test --workspace --all-features
cargo test --workspace --no-default-features
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
RUSTFLAGS="--cfg madsim" MADSIM_TEST_SEED=1 MADSIM_TEST_NUM=10 MADSIM_TEST_CHECK_DETERMINISM=1 bash dev/run-madsim-tests.sh
(cd crates/reference-impl-go && go test ./... -count=1 -race)
```

## Contributing

Use [Milestone 1](https://github.com/bobby/prudent-network/milestone/1) to pick
an open task. Read [ROADMAP §2](ROADMAP.md#2-lessons-learned-from-prior-work)
for the design discipline and cite the relevant lessons when changing
load-bearing behavior. Record design decisions in
[`decisions/`](decisions/README.md).

## Provenance

Prudent grew out of two prior design passes (codenames *sylvan* and *Reticulum v2*) that explored the same problem space at smaller scope. Those projects surfaced the 24 lessons distilled in [`ROADMAP.md §2`](ROADMAP.md#2-lessons-learned-from-prior-work). Sylvan is the *lesson source*, not the *code source*: a portion of `crates/prudent-sim` ports patterns proven at the 1k-node convergence regime in sylvan's Phase 5.3 work; all wire-format and protocol surface starts fresh against Prudent's specs.

## License

Apache License 2.0, single (not dual). The choice reflects the explicit patent-grant clause around hybrid-signature constructions, the IETF / standards-track audience the project targets, and the trademark posture documented in [`BRAND.md`](BRAND.md). See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE) for the canonical text and copyright. Per-crate exceptions are permitted only for upstream-contribution candidates whose host maintainer requires a different licence; see [`decisions/ADR-0001-license-and-dependency-baseline.md`](decisions/ADR-0001-license-and-dependency-baseline.md).
