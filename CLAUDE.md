# CLAUDE.md — Prudent

## Project Overview

**Prudent is two composable open-source protocols** for sovereign, partition-tolerant, post-quantum-aware networking, packaged as a single implementation effort:

1. **Prudent Admission** — a federated, PQ-aware admission and key-rotation control plane. Issues credentials that downstream consumers (Nebula CA, Yggdrasil peering allowlists, MeshCore/Reticulum group keys, Tor v3 onion client auth) use to admit, authenticate, and revoke members across organisational boundaries. This is the genuinely novel artifact — no existing tool ships federated PQ-aware admission with disaster tolerance.
2. **Prudent Mesh** — a single-tier IP overlay mesh routing protocol (Yggdrasil-class) that exercises Prudent Admission end-to-end. Production-validated primitives only: tree routing + snake fallback, PinSketch + Negentropy anti-entropy, QUIC + TLS 1.3 hybrid handshake, RFC 4193 ULA addressing.

A third document, **Prudent Protocols**, is the shared cryptographic algorithm registry and phasing roadmap that both specs reference. A fourth, **ROADMAP.md**, is the implementation plan (29 lessons learned + crate layout + phased delivery + research index).

The project name and branding were chosen via the clearance analysis in `BRAND.md`. The crate family ships as `prudent-*`; GitHub org is `@prudent` (pending claim); primary domain is `prudent.rs`.

## Status

**Implementation underway — Phases 0–3 complete.** As of 2026-05-29, Phases 0 through 3 have landed, including Phase 3F (AEM production integration) and the `prudent-meshd` daemon track (3-D.0 → 3-D.3c, ADR-0072). Real code lives under `crates/`: `prudent-core`, `prudent-sim`, `prudent-mesh` (incl. the `prudent-meshd` daemon binary), `prudent-admission`, `prudent-conformance`, plus the `rbsr` (Negentropy) and `minisketch` (PinSketch) anti-entropy crates. CDDL schemas live under `spec/cddl/`, conformance vectors under `spec/vectors/`. `cargo build` / `cargo test` work today and the `Rust` CI workflow is green on `main`. Phase 4 (scale validation + v2) is gated per `ROADMAP §8` and not yet started. The four design documents remain the normative source of truth (v0.2).

**Still outstanding:** the full Go credential implementation and every-vector two-implementation byte-equality gate required for v1 freeze. `crates/reference-impl-go` currently provides only independent COSE conformance (ADR-0090).

The companion **sylvan** project (`../sylvan/`) is the prior-art implementation whose Phase 1–5.3 work surfaced the lessons distilled in `ROADMAP §2`. Sylvan is **the source of lessons**, not the source of code: do not copy sylvan code into prudent without re-deriving it against the prudent specs. (Cross-binding identity, addressing semantics, and the strict-subset CBOR discipline differ in non-obvious ways between the two projects.)

**RAC current API (ADR-0100):** `MembershipEvidence` feeds one shared full verifier
pipeline. `authenticate_member` returns private `AuthenticatedMembership` liveness
basis, while `verify` additionally requires an application capability. `RacServer`
requires its own single-root verifier and full evidence at request/proof; there
is no raw member-key registry or optional liveness source. Request/challenge/RAC
bind the full member-envelope digest; compact proofs bind all challenge fields.
Original/current signed authority ceilings, including status expiry, bound issuance. `verify_rac` returns
`VerifiedRac`, never an application grant. ADR-0101 requires issuer/reference/current
time on status fetches, signed <=24-hour bucket intervals and bounded in-process
monotonic publication/revocation history. ADR-0102 makes `StatusHistory` explicit:
`in_memory(pins)` is volatile; optional `durable-status` enables separate
`initialize(path, id)` / `open_existing(path, id, pins)`. Seeded mesh daemon
provisioning requires existing configured durable history, shared by its gate and
poller; no automatic reset/fallback. See `docs/status-history.md`. Normal restart
and process-crash recovery retain known revocations; whole-store restore anchors,
key migration, trusted-time uncertainty and
complete outage admission remain #63/#80. Disaster mode does not silently extend signed bucket expiry.

**Authorization time API (ADR-0103):** `VerifierInput.time`, membership/RAC
verification and issuance, direct poll ticks and mesh VC negotiation require
`DecisionTime` from an explicit injected `Clock`. `FixedClock::decision()` is
for explicit fixtures; production supplies its live clock. Returned private
validity exposes `check_time()` / the earliest consumed authority deadline.
Resample after source/storage I/O, worker queueing and peer-result exchange;
reject regression and exact expiry before publication. Checkpoint lookup returns
its captured deadline and rejects future/overflowing observation windows.
RAC stores recheck time inside atomic redemption. Poll publication serializes
generation/time/set accounting and retains the latest state without receivers.
These checks do not supply authenticated time/uncertainty or session renewal.

**Capability Delta revocation (ADR-0105):** the signed Delta claim requires its
own `status_list_ref`. The verifier checks it through the same bound/fresh/history
status boundary as VC/TC/Group evidence before applying scope changes; failed
status rejects the whole presented evidence and caps authority by its expiry.
There is no legacy missing-reference shape. Complete discovery of restrictive
Deltas remains a separate gate.

**Retained local authority (ADR-0106):** `AuthenticatedMembership` privately
retains the bounded checked VC/TC/Delta/Group references. Every provider must
implement `check_known` over an immutable 1–97-entry `KnownStatusReferences`;
there is no default success or source-fetch fallback. Stock memory/SQLite query
one coherent retained snapshot and return only a restrictive `KnownStatusCeiling`.
Final authentication and each RAC verification reject known revocations,
missing/corrupt state and original/current expiry; local refresh cannot extend
the original cached ceiling. Use `verify_rac_async` from async tasks. `check_time`
remains temporal only; ongoing session authorization is still #72.

**TLS runtime (ADR-0108/0109):** dedicated ML-DSA-44 TLS keys use standard mutual
CertificateVerify, TLS 1.3 and X25519MLKEM768-only KEX. `TlsKeyDelegation` binds the
full four-key identity, local network, derived IPv6, TLS key and both validity
endpoints in two-entry standard COSE. Both delegation legs and the standard
self-signature are mandatory. No raw/classical TLS fallback, resumption, tickets
or early data. The ML-DSA live proof is not a dual-signature hedge. Native fixtures
must have valid notBefore dates; pure verification runs under madsim too. See
`docs/tls-key-delegation.md`; independent review #65/#77, other consumer profiles
#79 and time/session/application guarantees remain separate gates.

## Document Map

| File | Role | Read when… |
|------|------|------------|
| `ADMISSION.md` | Prudent Admission spec, v0.2 | Working on credentials, DIDs, status lists, transparency log, Disaster Mode, federation |
| `MESH_ROUTING.md` | Prudent Mesh spec, v0.2 | Working on addressing, tree routing, anti-entropy, QUIC transport, bootstrap |
| `PROTOCOLS.md` | Shared crypto registry + phasing, v0.2 | Picking algorithm codepoints; consulting the cross-protocol identity binding (`§4`); planning a phase cutover |
| `ROADMAP.md` | Implementation plan + 29 lessons-learned, v0.1 | Starting any implementation work; reviewing a PR; deciding whether a behaviour matches a load-bearing lesson |
| `BRAND.md` | Trademark/namespace clearance for the "Prudent" name | Anything that touches naming, public-facing copy, USPTO drafting, or the GitHub org |
| `research/` | 38 reference papers, RFCs, drafts, specs | Citing prior art in an ADR; verifying wire-format details against the actual standard |
| `research/README.md` | Index mapping each reference → which spec section cites it | Locating the canonical source for a given protocol decision |

## Architecture

```
                ┌──────────────────────────┐
                │   Prudent Admission      │     control plane
                │   (federated CA + VCs +  │     — credentials, revocation,
                │    Disaster Mode +       │       partition tolerance, governance
                │    transparency log)     │
                └────────────┬─────────────┘
                             │
                  consumed by│
                             ▼
   ┌─────────────────────────────────────────────────────────┐
   │ Consumers (one admission-agent per data-plane tool):    │
   │  Nebula CA  •  Yggdrasil  •  MeshCore  •  Tor v3        │
   │                  -- and --                              │
   │  Prudent Mesh    (the reference data plane)             │
   └─────────────────────────────────────────────────────────┘
                             │
                             ▼
                ┌──────────────────────────┐
                │   Prudent Mesh           │     data plane
                │   (tree routing +        │     — single tier, IP-only,
                │    QUIC hybrid +         │       Yggdrasil-class
                │    PinSketch/Negentropy) │
                └──────────────────────────┘
```

**The two protocols share one identity.** Per `PROTOCOLS.md §4.1`, each member generates one hybrid keypair set (Ed25519 + ML-DSA-44 signing, X25519 + ML-KEM-768 KEM); the SHA-256 over the four pubkeys is the `pubkey_thumbprint`. This thumbprint is:

- The VC subject identifier in Prudent Admission
- The HKDF input that produces the Prudent Mesh IPv6 interface ID
- The root-election identifier
- The peer-advertisement identifier

**A verifier holding a member's VC can derive the member's expected IPv6 address** without further information. This binding is load-bearing (lesson L15); any drift between admission and mesh on the four-pubkey concatenation order, the HKDF salt, or the thumbprint hash function breaks cross-protocol verification.

This is why `prudent-core` is one crate, not three (ADR-0003): every type that participates in the L15 binding — `identity::PubkeyThumbprint`, `address::Ipv6Iid`, `credentials::VcSubject`, `codec::cose::HybridEnvelope` — lives in the same crate, so the binding is enforced by module structure rather than by cross-crate coordination.

## Crate layout

Per `ROADMAP §3` and `decisions/ADR-0003-crate-consolidation.md`. The repository root is `prudent/`; crates live under `crates/`. Rust crates grouped by **deployable artifact** + the sibling Go conformance workspace. The diagram below is the ADR-0003 target; what has landed today is `prudent-core`, `prudent-sim`, `prudent-mesh`, `prudent-admission`, `prudent-conformance`, `rbsr`, and `minisketch` (the PinSketch backend) — `reference-impl-go` currently implements independent COSE conformance only.

```
prudent/
├── ADMISSION.md            MESH_ROUTING.md   PROTOCOLS.md
├── ROADMAP.md              BRAND.md          CLAUDE.md           (this file)
├── research/               (38 reference items)
├── spec/
│   ├── cddl/               (normative wire contracts, Phase 0)
│   ├── vectors/            (positive + negative conformance vectors, Phase 0)
│   └── registry/           (capability scopes, COSE codepoints)
├── decisions/              (ADR-NNNN.md per spec — lesson L23)
└── crates/
    ├── prudent-core/       no-I/O algorithms + wire types + identity (modules:
    │                       codec::{cbor,cose}, crypto::{primitives,hybrid},
    │                       identity, address, credentials, status_list, capability)
    ├── prudent-admission/  control-plane runtime (modules: verifier,
    │                       issuer::oid4vci, transparency, disaster,
    │                       did_resolver, agents::{nebula,yggdrasil,
    │                       meshcore,tor,l2_shim} — feature-gated)
    ├── prudent-mesh/       data-plane runtime (modules: routing, quic,
    │                       aem, bootstrap, trust)
    ├── prudent-l2/         L2 payload-encryption data plane (ADR-0084):
    │                       frame codec + AEAD seal/open + replay window +
    │                       L2Device/SubstrateResolver + prudent-l2d daemon
    ├── prudent-sim/        actor sim framework (madsim/tokio dual-mode, L18)
    ├── prudent-conformance/ vector loader + byte-equality harness (L5, L6)
    ├── rbsr/               Negentropy (Apache-2.0 OR MIT dual; extractable
    │                       per NEGENTROPY.md)
    └── reference-impl-go/  sibling Go workspace — second-implementation
                            byte-equality canary
```

**`prudent-core`** is the L15 cross-binding anchor: identity, addressing, credentials, COSE envelopes, and the status-list math all live in one crate so drift between admission and mesh on the four-pubkey concatenation order or the HKDF salt is a compile-time impossibility rather than a coordination problem. Feature `crypto` (default on) toggles the heavy PQ deps; parser-only consumers and the no-default-features lane (L22) can disable.

**`prudent-admission`** ships consumer agents as feature-gated modules (`agent-nebula`, `agent-yggdrasil`, `agent-meshcore`, `agent-tor`), not separate crates. A Nebula-only deployment compiles only the Nebula agent.

**`prudent-mesh`** is single-crate by design: routing, QUIC transport, anti-entropy, bootstrap, and the TOFU/admission-integrated trust modes are tightly coupled — the natural unit of reuse is the whole runtime.

**`prudent-sim`** stays separate because of its compile-time `cfg(madsim)` surface and dev-dep posture. **`prudent-conformance`** stays separate so the harness can depend on `prudent-core` and reference-impl-go outputs without circularity. **`rbsr`** stays separate by deliberate plan (NEGENTROPY.md): dual-licensed and extractable.

## Tech Stack

- **Core:** Rust (2021 edition), tokio async runtime
- **Determinism testing:** `madsim` (compile-time switch via `RUSTFLAGS="--cfg madsim"`)
- **Serialization:** dCBOR (`dcbor` crate from Blockchain Commons) + COSE (`coset` or hand-rolled strict subset)
- **Crypto:** `ed25519-dalek`, `ml-dsa`, `x25519-dalek`, `ml-kem` — all with `zeroize` feature pinned on at workspace level
- **Anti-entropy:** `minisketch-rs` for PinSketch (consumed by `prudent-mesh::aem`); **Negentropy is built from spec to Prudent's discipline** as the separate `rbsr` crate (see `NEGENTROPY.md`) — a maintained Rust crate exists (`yukibtc/rust-negentropy`, MIT) but its C++-idiom API and lack of Prudent's size caps / dual-license make a from-spec build the right call. Conformance vectors captured byte-for-byte from Hoyte's C++ reference; spot-check against the existing Rust crate for tricky cases.
- **QUIC:** `quinn` with `rustls` configured for the hybrid TLS 1.3 handshake per draft-ietf-tls-ecdhe-mlkem-04
- **DID resolution:** custom (did:web is straightforward; `did.json.sig` validation is hand-rolled)
- **Sigstore client:** `sigstore-rs` for Rekor v2 interaction
- **Second implementation:** Go on `quic-go` + `dcbor-go` (Blockchain Commons) for the byte-equality gate

## Build & Run

**Phases 0–3 have landed; these commands work today** under the pinned stable toolchain (1.89 via `rust-toolchain.toml`). The `Rust` CI workflow mirrors them — a sub-phase is not "gate met" until the full lane set is green locally, not just a default-feature `cargo test` (lesson L22; a week of red CI was the cost).

```bash
# Standard test (parallel tokio), all features
cargo test --workspace --all-features

# Deterministic simulation test (madsim)
dev/run-madsim-tests.sh

# No-default-features build (catches workspace feature-unification bugs — lesson L22)
cargo test --workspace --no-default-features

# Lints / format / docs. clippy MUST be --all-features or feature-gated code
# (the whole `daemon` module, the `admission-trust` paths) is linted by no lane (L22).
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features

# Run / validate the production daemon (feature-gated)
cargo run -p prudent-mesh --features daemon --bin prudent-meshd -- run --config /etc/prudent-mesh/config.toml
cargo run -p prudent-mesh --features daemon --bin prudent-meshd -- check-config /etc/prudent-mesh/config.toml

# Rust conformance vectors; Go COSE checks run separately in crates/reference-impl-go
cargo test -p prudent-conformance

# CDDL schema validation + parse-check
cddl spec/cddl/credentials/member-vc.cddl validate spec/vectors/positive/member-vc-001.cbor
cddl compile-cddl --cddl spec/cddl/routing/datagram.cddl
```

Both madsim and tokio CI lanes run per PR. The madsim lane runs each test at 10 different runtime seeds with a determinism-self-check (`dev/run-madsim-tests.sh`, ADR-0009 and ADR-0088) so interleaving-dependent flakiness surfaces fast. Failing seeds and shared output are captured under `spec/vectors/sim-regressions/`; per-seed bincode capture remains planned (lesson L18).

## Design Discipline — load-bearing rules

These are the rules that exist because their absence cost sylvan real time. Each cites the lesson number in `ROADMAP §2`. PRs that touch the relevant area must demonstrate they comply.

**Wire format**
- **L1 — CDDL first.** Schema before Rust types. `bstr .size 32` is contract; "32-byte identifier" is intent.
- **L2 — Strict-subset parser, never permissive.** Do not import a permissive CBOR parser of the full standard and hope encoder discipline is enough. (Sylvan ADR-0005 → ADR-0008.)
- **L3 — `dcbor::ByteString` explicit at every byte-string field.** Bare `Vec<u8>` encodes as `Array<uint>` under dCBOR. Make the encoder require `ByteString` at the type level.
- **L4 — Hybrid signatures are `COSE_Sign` with two entries, never `COSE_Sign1`.** Single-signature acceptance is a stripping attack. Reject single-entry envelopes at the type system level, not at runtime.

**Security**
- **L7 — Adversary size caps on every decoded `Vec<u8>` / `Vec<T>` / `String`.** Bound both count and byte-size. Bound nesting depth. At decode time, not after.
- **L8 — Authority chain ⊆ parent capability at each link.** A capability-bearing chain is not the same as a signature chain.
- **L9 — Never authorise on a truncated identifier.** PinSketch elements truncate `pubkey_thumbprint` to 64 bits for bandwidth — fine for reconciliation, **not** for security gates. Check the full pubkey.
- **L10 — `Zeroize` wrappers on every key-bearing struct.** Derive `ZeroizeOnDrop` on private-key holders; wrap transient buffers in `Zeroizing<T>`; enable the `zeroize` feature on every PQ crate at the workspace pin. (PQ crates ship with `zeroize` off by default.)
- **L11 — Make silent failures visible.** Every silent-drop path (parse truncation, unknown sender, status-list miss, cuckoo FP) becomes an error or a metric. Counters drifting from reality is worse than a noisy error log.
- **L12 — Integration tests round-trip through the production API.** Hand-constructed intermediate state (`let _foo = …`) is the canonical tell that a test is skipping the surface it claims to exercise.

**Architecture**
- **L13 — Anti-entropy is push/pull, not flood.** PinSketch first, Negentropy fallback. (Sylvan Phase 3 found flood does not scale past ~1k nodes.)
- **L14 — Tier-aware peer selection from day one.** The trait shape (RoundRobin / RandomReachable / SignalStrengthTopK) goes in early; retrofitting per-tier policies after the fact is painful.
- **L15 — Cross-protocol identity binding is load-bearing.** Same hybrid keypair → same `pubkey_thumbprint` → admission VC subject + mesh IPv6 IID + root election ID. Any divergence breaks the verifier's ability to cross-bind.

**Testing**
- **L18 — Actor-based simulation: madsim for determinism, tokio for scale.** Real production code under both runtimes. Failing seeds become deterministic regressions.
- **L19 — Per-fixture parallel indexes in sims are an O(N²) trap.** Audit sim-side complexity before blaming the algorithm-under-test for not converging.
- **L20 — On macOS, use `vmmap --summary` Physical-footprint, not `ps RSS`.** They diverge by 3×+ under pressure.
- **L21 — 10k+ node sims need EC2 c8g.4xlarge (32 GB Graviton).** Local M1 swap-thrashes.

The full 29-lesson list lives in `ROADMAP §2` (L25–L29 are prudent's own, added since the original sylvan-derived L1–L24). When a PR adds or changes load-bearing behaviour, cite the relevant `L#` in the commit body.

### Crypto + state-machine design discipline (corollaries to L7–L11, L15, L18)

Specific patterns the Phase 1B.0–1B.2 review (commit `0a48252`) and the Phase 1B.3–1B.5 review (commit `38985b0`) caught after the initial commits shipped. Cite these when designing any new signing flow, single-use token store, capability composition, or wire-format type — at design time, not at PR review:

- **Domain separation + length prefixes on signing inputs — no structural-separation exceptions.** Any signing input where the key is shared with another protocol (in Prudent the Ed25519 root + member keys are shared across at least four contexts via L15; officer keys are shared across whatever Sites the officer serves) MUST be prefixed with `b"prudent-<purpose>-v<n>\0" ‖ len_be(field1) ‖ field1 ‖ … ‖ len_be(fieldN) ‖ fieldN`. **The `"type"` discriminator inside canonical CBOR is defense-in-depth, never the primary defense.** If your ADR is making the argument "the canonical encoding starts with `"type": "..."` so it byte-distinguishes from other typed artifacts," that argument is wrong: a future protocol can collide on any byte prefix, and dedicated-key disjointness is not enforceable across federation boundaries. Bare `SHA-256(field1 ‖ field2)` is a cross-protocol forgery vector AND so is `SHA-256(canonical_cbor(typed_map))` — the only safe layout is the explicit tag + length-prefixed fields. The signing helper is `pub` and shared by signer + verifier. (Corollary to L15. Recurrence: `0a48252` for RAC + OID4VCI PoP; `38985b0` for offline offer, disaster authorization, disaster log entry.)
- **Approved COSE-only L25 amendment (ADR-0087 / ADR-0090).** Standard COSE signs its RFC 9052 Sig_structure with authenticated, operation-selected Prudent purpose/context in external AAD. Do not prepend the raw-signing tag to that structure. The literal-tag rule above continues for non-COSE signing. A payload type field alone remains insufficient.
- **Constant-time secret-vs-secret equality.** Use `subtle::ConstantTimeEq::ct_eq(...).into()` for PINs, MAC tags, access tokens, c_nonces, challenge_ids, officer signatures. NEVER `==` / `String::eq` / `slice::eq` on a value that's part of the secret search space. (Corollary to L11 / L9.)
- **Apply most-restrictive constraint LAST in capability composition.** Federation Group ceiling AFTER Capability Deltas, never before — otherwise a Delta's `union(added)` re-adds scope past the group's intersection. Order: chain-bounded base → Deltas → chain-tail re-intersect → Federation Group ceiling. (Corollary to L8.)
- **Validate-before-consume on single-use stores.** Stores with `take` semantics MUST provide a non-consuming `get` too; engine calls `get → validate-everything → take`. Consuming before validation lets an attacker spraying invalid requests burn legitimate users' single-use allowances. (Corollary to L11.)
- **L7 caps at every adversary-decoded field, not just body.** `#[serde(deserialize_with = "de_<category>_string")]` on every `String` field; `extract_string_capped` on every dCBOR string field; per-field `MAX_*` constants documented at module top. Body-level caps protect transport; per-field caps protect post-parse memory. (Sharpens L7.)
- **Cap caller-controlled `Vec<T>` iteration.** Every public `pub fn` that iterates a `Vec<T>` / `&[T]` parameter needs a `MAX_*` const + length check + discriminated error variant. Decode caps protect parse; method-parameter caps protect iteration cost. (Sharpens L7.)
- **No internal non-deterministic inputs in library code exercised by the madsim lane.** Originally framed as "no `getrandom` / `thread_rng`" (Phase 1B.1 review `0a48252`); broadened after the Phase 1C.0 review `8fa4ca7` caught `SystemTime::now()` as the same class of bug. The full prohibition: no `getrandom` / `thread_rng` / `OsRng`, no `SystemTime::now()` / non-`tokio::time` `Instant::now()`, no `std::env::var` / `process::id` / `gethostname`. Non-deterministic inputs are either caller-supplied per call (the `NonceMaterial` pattern for randomness; raw `now_ms: u64` for point queries; injected `Clock` / `DecisionTime` across authorization I/O per ADR-0103) or behind a trait the test / sim lane swaps (the `Clock` trait at `prudent_admission::agents::common::clock` is the reference). Any one of these read internally breaks the L18 determinism-check (ADR-0009). (Corollary to L18 + L26.)

When in doubt, walk the security-review checklist before pushing: `/Users/bobby/.claude/projects/-Users-bobby-code-github-bobby-prudent/memory/feedback_security_review_checklist.md`. The four critical bugs in commit `0a48252` would have been caught 4-for-4 by that checklist; the 14 findings in `38985b0` would have been caught by walking the checklist + refusing to ship any ADR that argues "this security discipline doesn't apply because <structural argument>." When you catch yourself writing that argument, the argument is the bug — the discipline applies; implement it or escalate. See `feedback_no_security_rule_relitigation.md` for the meta-failure that drove both review commits.

## Testing strategy summary

| Layer | Tool | When |
|-------|------|------|
| Unit | `cargo test` | Per crate, per commit |
| Integration | `cargo test` (workspace) | Per PR |
| Negative vectors | Vector-driven harness in `crates/conformance` | Per PR — covers stripping, non-canonical, expired, revoked, replayed-nonce, stale-STH, cross-Site chain break |
| Determinism | `dev/run-madsim-tests.sh` | Per PR; multi-seed (ADR-0009) — 10 seeds × determinism-check = 20 iterations per test; failing seed → regression vector |
| Parallel scale | Tokio actor-sim | Per sub-phase exit gate |
| EC2 scale | `dev/ec2-benchmark-launch.sh` (adapt from sylvan) | Phase-2F + Phase-3 gates |
| Two-implementation byte equality | Rust + Go conformance suites | Pre-merge to main |
| Soak | 24-hour madsim + 7-day in-cluster | Phase exit only |

## Key Constants

- **Pubkey thumbprint:** `SHA-256(ed25519_pub ‖ mldsa_pub ‖ x25519_pub ‖ mlkem_pub)`. Concatenation order is fixed and load-bearing.
- **IPv6 IID derivation:** `HKDF-SHA256(salt = network_GID ‖ "mesh-routing-v1-iid", ikm = same four-pubkey concatenation, info = b"", L = 80 bits)`.
- **Member VC validity:** typically 1 year.
- **Site root validity:** 10 years (ML-DSA-65 + Ed25519 hybrid; Level 3).
- **Re-Affirmation Credential validity:** 1 hour default (Ed25519 only — short validity bounds the PQ risk).
- **Disaster Mode threshold:** 72 hours of Rekor mirror unreachability triggers declaration.
- **Disaster-issued credential validity:** ≤ 30 days, no renewal until normal operation.
- **Officer quorum:** M=7 N=4 default (configurable per Site).
- **Status list bucket size:** 2¹⁷ = 131,072 entries per bucket (recommended).
- **Status list cache validity:** 24 hours nominal, 30 days under Disaster Mode.
- **Anti-entropy interval:** 30 s ± 5 s jitter per peer (steady state).
- **PeerAdvertisement interval:** 30 s + 0–5 s jitter steady state; content changes (gateway flag, federated prefixes, tree position, neighbor count) emit expedited within one 200 ms election tick, floored at 1 s between consecutive expedited emissions so a flapping input can't flood (ADR-0083). Joining peers also get a targeted replay of the cached signed advert on `PeerUp`, age-gated at STALE_PEER_AGE_MS (the peer-table freshness horizon, not a liveness window — a self-advert can't name a dead node), closing the same-tick-reconnect peer-table gap (ADR-0083 amendment, #22).
- **Self-root RootAnnouncement refresh:** 10 s (= ROOT_TIMEOUT/3); joining peers get a targeted replay of the cached signed announcement, age-gated at ROOT_TIMEOUT (30 s, the receiver's freshness window) (ADR-0083).
- **QUIC keepalive / idle timeout:** 5 s PING / 30 s idle, set explicitly on both directions (ADR-0083).
- **PinSketch initial capacity:** 128 elements; hard cap 1,024.
- **Cuckoo filter target FPR:** 1%, 8 hash entries per bucket.
- **QUIC handshake rate limit:** 10 / minute per source IP.
- **Re-election hysteresis:** 60 s suppression after a re-election.
- **Roughtime timestamp tolerance:** ±60 s on member-side requests.

**Native connection ownership (ADR-0111).** One physical owner per full member
thumbprint/L15 address; duplicate links use the completed TLS exporter selection
profile in *Prudent Mesh* §4.1. Native `PeerReady` atomically carries both verified
role decisions; old-task cleanup cannot remove a replacement's admission view.
The registry cap is 1024 direct peers. Online refresh and complete active-session
withdrawal remain #14/#72; policy-change rejection here covers pending candidates.

**Cached forwarding roles (ADR-0112).** A reduced verified role decision clears
the corresponding cached gateway flag/federated prefixes when the actor applies
it, preserving member routing and identity metadata. A grant does not recreate a
stripped claim without a received advert passing the current policy. Whole-session
withdrawal and authoritative refresh remain #72/#80/#14.

## What Prudent does not do

Boundaries chosen deliberately. Future-session sessions: do not propose extending into these areas unless explicitly asked.

- **No anonymity overlay.** Use Tor v3 or Nym carried as applications over Prudent Mesh.
- **No native LoRa routing.** LoRa is reached via explicit gateway nodes running MeshCore or Reticulum.
- **No IPv6 multicast.** Group communication uses MLS (RFC 9420) at the application layer. (Prudent still routes no multicast of its own; the `prudent-l2` plane, ADR-0084, *encrypts* the multicast that batman-adv routes at L2 — it does not add multicast routing to Prudent.)
- **No threshold-PQ signing.** Mis-issuance detection via transparency log replaces mis-issuance prevention via threshold cryptography until threshold ML-DSA standardises (2027–2029 estimate).
- **No global trust root.** Federation is by mutual Cross-Site Trust Credentials, many-to-many.
- **No custom session protocol on top of QUIC.** The mesh control plane uses QUIC streams + datagrams natively for inter-peer link traffic; we do not invent a new framing inside them. (QUIC is the *inter-peer link*, not the application-facing session abstraction — applications see a normal IPv6 interface per `MESH_ROUTING §4.4`. ADR-0047.)
- **No source routing.** Each hop makes a local forwarding decision.
- **No DHT-based bootstrap in v1.** Deferred to v2 once admission-layer maturity supports Sybil-resistant DHT participation.
- **No claim on `fd00::/8` or `fc00::/8`.** Networks use their own pseudorandom `/48` per RFC 4193.

## Relationship to Sylvan

`../sylvan/` is the prior implementation that informed prudent's design. Its Phase 1–5.3 work (commits `b63d7a5..f13c7b5`) surfaced the first 24 lessons (L1–L24) in `ROADMAP §2`; L25–L28 were added from prudent's own phase reviews. Several of its ADRs (0005, 0008, 0011, 0016, 0017, 0018) are cited by lesson number.

**Sylvan is the lesson source, not the code source.** Do not blanket-port sylvan crates into prudent. Specific differences that prevent direct reuse:

- Prudent's `pubkey_thumbprint` is over four pubkeys (signing + KEM, classical + PQ); sylvan's NodeID is over signing only.
- Prudent collapses sylvan's tier abstraction to a single tier per `MESH_ROUTING §1`. Multi-tier code does not apply.
- Prudent uses Yggdrasil-style tree routing; sylvan attempted RIBLT + BFF first and pivoted in Phase 5.0.
- Prudent's admission layer is a separable control plane; sylvan's was integrated.

When a sylvan pattern *is* worth reusing (e.g., the tier-aware peer selection trait from sylvan commit `7d4900c`, or the Hello-time `accepted_sig_algs` negotiation from sylvan ADR-0011), re-derive it against the prudent specs — do not copy-paste.

## Lessons-Learned discipline

`ROADMAP §2` enumerates 29 lessons named `L1` through `L29`. The pattern for adding a new one:

1. The lesson must come from a *specific cost incurred*. Speculative "best practices" do not earn a number.
2. The lesson body has three parts: the rule, why (often a past incident), and how to apply.
3. New lessons get the next `L##` number; numbering is append-only — never reuse.
4. PRs that touch a load-bearing area cite the relevant `L#` in the commit body.
5. When an ADR (`decisions/ADR-NNNN.md`) supersedes a prior decision, mark the prior ADR `Superseded by ADR-NNNN` and update the lesson if the underlying rule changed.

## Research references

`research/` contains 38 reference items (RFCs, IETF drafts, FIPS standards, academic papers, W3C/OIDF/Sigstore specs, and GitHub-hosted protocol references). Each subdirectory has a `NOTES.md` recording which spec section cites it and any caveats. The master index is `research/README.md`.

Known stale-reference caveats already captured in NOTES:
- `draft-cose-kyber` saved as `draft-steele-cose-kyber-00`; the WG draft doesn't exist (work migrated to LAMPS/CMS). Expect codepoint churn.
- `draft-tls-ecdhe-mlkem-04` is the highest archive revision currently.
- Stainton "KEM-Sphinx 2023" resolved to IACR ePrint 2023/1960 ("Post Quantum Sphinx") — saved as a "do not implement" reference for `MESH_ROUTING §9.4`.
- `sigstore-rekor-v2` is a composite (Sigstore docs + `rekor-tiles` README); no single canonical Rekor v2 spec exists yet.

## Conventions

**Rust**
- Async-first: all I/O via tokio (or madsim-tokio under the determinism cfg).
- Strong types for `DestHash`, `PubkeyThumbprint`, `NetworkGid`, capability scopes — no stringly-typed APIs.
- Errors: `thiserror` per crate; propagate; never `unwrap` in library code.
- `Zeroize` derives on key-bearing structs; `Zeroizing<T>` on transient secret buffers.

**Wire format**
- All artifacts: CBOR per RFC 8949 with dCBOR deterministic profile.
- Signed artifacts: `COSE_Sign` for hybrid, `COSE_Sign1` for single-algorithm only where validity is bounded to ≤ 24 h (Re-Affirmation Credentials, status mutations).
- Every top-level CBOR map carries `v` at key 0. Map keys [0, 23] reserved for the spec; [24, 65535] for registered extensions; negative integers for vendor extensions.
- Every adversary-decoded `Vec`/`String` has an explicit decode-time size cap.

**Documentation**
- Specs are markdown with embedded CBOR/CDDL fragments fenced as ` ```cddl ` or ` ```cbor `.
- ADRs live in `decisions/ADR-NNNN.md`, statused `Proposed` / `Accepted` / `Superseded by ADR-NNNN`.
- Cross-document references use italic short names: `*Prudent Admission*`, `*Prudent Mesh*`, `*Prudent Protocols*`.

**Branding**
- Repo + crate family + GitHub org + docs all use "Prudent" per `BRAND.md`.
- USPTO drafting (when it happens) must confine goods identification to "encrypted mesh networking software; computer software for federated credential management; computer software for routing data over decentralized peer-to-peer networks" — **no drift into financial, fintech, payments, insurance, or asset-management terminology** (Prudential Financial dilution-shadow concern).
- Defensive registrations: `prudent.rs` (primary), `prudentmesh.com`, GitHub `@prudent` org.

## Important notes for future sessions

- **The four spec documents are the source of truth.** When prose in CLAUDE.md and a spec disagree, the spec wins; update CLAUDE.md.
- **The lessons in `ROADMAP §2` (L1–L29) are append-only history.** Do not re-number, do not delete, do not soften. New lessons append.
- **The two-implementation gate is non-negotiable.** v1 freeze requires Rust + Go byte-equality on every conformance vector. Plan for it from Phase 0.
- **Madsim and tokio CI lanes both run per PR.** Semantic divergence between them is a blocker.
- **Prudent's value is concentrated in admission, not routing.** When prioritising work, admission ships first per `PROTOCOLS §5.1`. Routing is the reference data plane; the genuine novelty is the federated, partition-tolerant, PQ-aware admission layer.
- **Do not invent crypto.** The PQ algorithms (ML-DSA, ML-KEM) are FIPS-finalised; the hybrid construction follows draft-ietf-pquip-hybrid-signature-spectrums; the deterministic encoding follows dCBOR. Composing these correctly is the work — designing new primitives is not.
- **When in doubt about a wire-format decision, write the CDDL first** (lesson L1). The CDDL forces the question of what's actually on the wire.
- **When in doubt about a security boundary, look for the truncation, the size cap, or the chain-walk** (lessons L7–L9). Three of sylvan's reviewed-and-fixed security regressions were in those three patterns.
