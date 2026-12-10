# Prudent — Implementation Roadmap

**Status:** Plan, v0.1
**Scope:** Implementation plan for *Prudent Admission*, *Prudent Mesh*, and the shared *Prudent Protocols* registry
**Audience:** Implementers committing to ship v1

## 1. Vision

Two protocols, one identity, composed cleanly with existing data-plane and edge tools. The admission layer is the genuinely novel artifact (no one ships federated PQ-aware admission with disaster tolerance); the mesh routing protocol is the validating reference data plane that exercises admission end-to-end. Both ship under permissive open-source licensing and are designed to slot into existing sovereign-mesh deployments (Nebula, Yggdrasil, MeshCore, Reticulum, Tor v3) rather than replace them.

The phasing roadmap in *Prudent Protocols* §5 defines the four operational phases and is normative; this document is the implementation plan that gets us to each phase.

## 2. Lessons learned from prior work

Lessons distilled from the sylvan implementation (commits `b63d7a5..f13c7b5` across Phases 1–5.3) and the RETICULUM_V2 design pass. Each lesson is named for searchability in code review.

### 2.1 Specification discipline

**L1 — CDDL-first, not prose-first.** Write the CDDL schema before the Rust types. `bstr .size 32` is contract; English phrases like "32-byte identifier" are intent and rot. Sylvan caught a CWT-claim collision in D5 review only because the CDDL existed to compare against.

**L2 — Strict-subset parser, never permissive.** The wire format is a strict subset of CBOR/COSE. Implement a strict-subset decoder; do not import a permissive parser of the full standard and hope encoder discipline is enough. Sylvan ADR-0005 → ADR-0008 was a direct consequence of this lesson.

**L3 — `dcbor::ByteString` explicit at every byte-string field.** Bare `Vec<u8>` encodes as `Array<uint>` under dCBOR — silent type confusion that signature verification does not catch until cross-language interop. Make the encoder require `ByteString` at the type level.

**L4 — Hybrid signatures are `COSE_Sign` with two entries, not `COSE_Sign1`.** Single-signature acceptance is a stripping attack. Reject single-entry envelopes at the type system level, not at runtime. This is now stated in `PROTOCOLS.md §3.1` and is the single most common implementation bug to guard against.

**L5 — Locked byte-exact test vectors per primitive crate.** Every primitive crate (codec, crypto, address derivation, credentials) ships at least one byte-exact test vector as a compile-time-checked conformance canary. The second-implementation gate (`ADMISSION.md §12.3`, `MESH_ROUTING.md §10.3`) is enforced by vectors, not by prose.

**L6 — Enumerated test cases mean *all* of them.** When the spec enumerates explicit test cases (e.g., the 5 hybrid cross-verify cases), cover all of them. Partial coverage proves a weaker property than the spec claims.

### 2.2 Security discipline

**L7 — Adversary size caps on every decoded `Vec<u8>` / `Vec<T>` / `String`.** Bounding count without bounding byte-size leaves the byte dimension open. Bounding bytes without bounding nesting depth leaves stack-blowup open. Every adversary-decoded collection needs an explicit cap *at decode time*.

**L8 — Authority chain ⊆ parent capability at each link.** A capability-bearing credential chain is not the same as a signature chain. Each link's capability set must be a subset of the parent link's. Sylvan missed this in C7.2 baseline and caught it in review.

**L9 — Truncated identifiers admit collisions at security gates.** PinSketch elements truncate `pubkey_thumbprint` to 64 bits for bandwidth, but anywhere a security decision is made, the underlying full pubkey must be checked. Never authorise on a truncated ID.

**L10 — `Zeroize` wrappers on every key-bearing struct.** Derive `ZeroizeOnDrop` on private-key holders, wrap transient buffers in `Zeroizing<T>`, and enable the `zeroize` feature on every PQ crate at the workspace pin (the PQ crates ship with `zeroize` off by default — silent dropping of secrets if forgotten).

**L11 — Make silent failures visible.** Every silent-drop path (parse truncation, unknown sender, status-list miss, cuckoo filter false positive) becomes an error or a metric. Counters drifting from reality is worse than a noisy error log.

**L12 — Integration tests must round-trip through the production API.** `let _foo = …` constructing intermediate state by hand is the canonical tell that an integration test is skipping the surface it claims to exercise. Round-trip through the actual encode/decode/verify pipeline.

### 2.3 Architecture and operations

**L13 — Anti-entropy push/pull replaces flood at scale.** Sylvan's Phase 3 found `AnnounceFlood` does not scale past ~1k nodes; PinSketch+Negentropy push/pull does. `MESH_ROUTING.md §6` already chose this; the *schedule* (intervals, triggers, backoff) matters as much as the algorithm.

**L14 — Tier-aware peer selection policy.** Different link classes want different selection strategies. The trait shape (RoundRobin / RandomReachable / SignalStrengthTopK) should be in early; retrofitting per-tier policies after the fact is painful. Sylvan commit `7d4900c` is the reference.

**L15 — Cross-protocol identity binding is load-bearing.** The same hybrid keypair feeds the admission VC subject, the mesh-routing IPv6 IID derivation, and root election. This is stated explicitly in `PROTOCOLS.md §4.1` and `MESH_ROUTING.md §2.1`. Any divergence (e.g., a different key derivation in routing than in admission) breaks the verifier's ability to cross-bind a VC to an address.

**L16 — Hello-time algorithm negotiation, per-peer state.** Sylvan ADR-0011: negotiated `accepted_sig_algs: NonEmpty<i64>` at Hello time, per-peer state, per-transport config, COSE projection helper. Useful pattern for the QUIC handshake's hybrid-algorithm advertisement when the IANA codepoints migrate (`PROTOCOLS.md §8`).

**L17 — TOFU model and `state_version` shape decisions matter early.** Two-phase init (`new()` cheap, `start_transport()` deferred) and explicit state versioning let consumers of the runtime opt into the costs at the right moment. Decide before the first integrator depends on the API.

### 2.4 Testing and measurement

**L18 — Actor-based simulation: madsim for determinism, tokio for scale.** Use [`madsim`](https://docs.rs/madsim/) for deterministic failure replay (seed-driven scheduler, virtual time, controlled clock skew, packet drop/reorder injection); use plain tokio for parallel scale runs (10k+ simulated nodes). The actor model itself is hand-rolled: one tokio task per simulated node, each running the real production code (e.g., the real `sylvanfd::TreeRunner`) against a `VirtualTransport` trait. Runtime selection is at compile time:

```toml
# Cargo.toml
[target.'cfg(madsim)'.dependencies]
madsim = "0.2"
tokio = { package = "madsim-tokio", version = "0.2" }

[target.'cfg(not(madsim))'.dependencies]
tokio = "1"
```

```bash
# Deterministic seed replay
RUSTFLAGS="--cfg madsim" cargo test --release sim_partition_recovery -- --nocapture

# Parallel scale run (default)
cargo test --release scale_10k_convergence -- --nocapture
```

Key properties:
- The simulated nodes run the *real* `TreeRunner` / admission state machine; only transport and time are mocked.
- A failing madsim seed reproduces byte-identical on any machine. Bug reports include the seed; bisection works on simulation logic itself.
- The same test source compiles to both modes; CI runs both lanes per PR.

**L19 — Per-fixture parallel indexes in sims.** N-fixture simulations with per-fixture indexes mirror canonical state at O(N²) aggregate cost; that cost masks the algorithm-under-test's own scaling curve. Check the sim-side complexity before blaming the algorithm. Sylvan's "10k won't converge" was a sim-side misdiagnosis (memory project entry: `project_sylvan_phase3_consolidation`).

**L20 — macOS `vmmap --summary` not `ps RSS` for memory.** Under pressure they diverge by 3×+. Sylvan saw 50k-node sim: `ps RSS = 5GB`, `vmmap Physical-footprint = 17.7GB`. Use vmmap-based numbers in benchmarks.

**L21 — EC2 c8g.4xlarge (32 GB ARM Graviton) for 10k+ node sims.** Local M1 swap-thrashes at >5k nodes for sylvan's working set; the c8g.4xlarge spec sheet is the documented baseline. Launch script + rsync workflow are in `dev/ec2-benchmark-launch.sh` (sylvan repo) and can be adapted.

**L22 — `#[cfg(test)]` is per-crate.** Test-only code that needs to cross crate boundaries goes behind a feature flag (or `any(feature = "test-utils", test)`). A CI `--no-default-features` build catches workspace feature-unification masking the issue locally.

*Sharpened (commit `7522f9f`, daemon track + Phase 3F).* The same blind spot extends to **feature-gated modules** (`#[cfg(feature = "daemon")]`) and **cfg-gated test files** (`#![cfg(madsim)]`): a default-feature local `cargo test` never compiles them, so they can sit broken on `main` while every local run stays green — the `Rust` workflow was red for a week (2026-05-22 → 2026-05-29) behind exactly this, across five independent lanes (fmt, cddl, doc, madsim, no-default). Two corollaries: (1) a per-sub-phase "gate met" claim must run the *actual* CI lane set — madsim, `--no-default-features`, `--all-features`, cddl, doc — not a default-feature local proxy. (2) For a CI-repair commit, the confirmed-green run **is** the deliverable: wait for the slowest lane (madsim `--release`) to finish before declaring the repair done. `7522f9f` declared the lanes fixed while the madsim suite was still running, and a sixth breakage (`soak_1k_node` const-eval, E0015) — masked because cargo stops reporting once one target fails to compile — surfaced only after, forcing the follow-up `29a41cb`. The two-commit cascade is the lesson: a repair landed on an unconfirmed run is not a repair.

### 2.5 Operational lessons

**L23 — Per-spec ADR pattern.** One ADR per non-obvious decision, numbered, statused (`Proposed` / `Accepted` / `Superseded by ADR-NNNN`). Sylvan's ADR-0001..0018 carried the working notes that prose specs cannot. Live in `decisions/` per spec.

**L24 — Review followup cadence: stop-and-report at sub-phase boundaries.** Each sub-phase commit gets an async review pass; the followup commit lands before the next sub-phase begins. Even in autonomous-loop mode, stop and report at the sub-phase boundary. This catches the four security regressions documented in L7–L9 / L12 before they compound.

**L25 — Domain separation via canonical-CBOR type discriminator is insufficient. Always use the explicit tag.** Every signing input under a key shared with any other protocol MUST be prefixed with an explicit `b"prudent-<purpose>-v<n>\0" ‖ len_be(field1) ‖ field1 ‖ …` layout. The `"type"` discriminator inside the canonical CBOR encoding is defense-in-depth, never primary defense — a future protocol can collide on any byte prefix, and "the keys are dedicated" is not an invariant federations can enforce. Two post-merge review commits in two consecutive phases (`0a48252` for Phase 1B.0–1B.2; `38985b0` for Phase 1B.3–1B.5) caught the exact same regression: ADRs argued the canonical-CBOR exception (ADR-0020 §4, ADR-0021 §3.1, ADR-0022 §3 — all partially superseded by ADR-0023), and each time the structural-separation argument was wrong. The lesson is doubled: the rule itself, and the meta-rule that ADRs are not the place to argue exceptions to project-wide security disciplines. PRs that touch any signing flow cite this lesson; ADRs that include the phrase "structural separation" or "type discriminator suffices" fail self-review.

**2026-12-10 COSE amendment (maintainer-approved; ADR-0087, #69).** Standard COSE operations sign the RFC 9052 `Sig_structure` with an authenticated Prudent purpose/context in external AAD and validated protected headers. For these operations only, that binding replaces the literal leading-tag requirement. A bare internal type discriminator remains insufficient. Raw non-COSE signing retains the original tag-and-length-prefix rule. Prudent is pre-release: replace the affected profile and vectors together, without legacy verification or compatibility branches.

**L26 — Non-deterministic library inputs are caller-supplied. The narrow framing "no internal randomness" (L18) is one instance of the broader principle.** Any input that madsim doesn't virtualize — wall-clock time (`SystemTime::now()`, non-`tokio::time` `Instant::now()`), OS randomness (`getrandom`, `thread_rng`, `OsRng`), environment (`std::env::var`), process / host identity (`process::id`, `gethostname`), file-system ordering — MUST be caller-supplied or behind a trait the test / sim lane swaps. Two post-merge review commits caught the same generalization gap: `0a48252` for `bloomfilter::Bloom::new_for_fp_rate` (randomness), `8fa4ca7` for `RevocationPoller::run()`'s `SystemTime::now()` (wall clock). The original L18 + `feedback_no_internal_random` framing was specifically about randomness; the recurrence makes it clear the principle is broader. Reference patterns: `NonceMaterial { nonce, challenge_id }` (caller-supplied randomness per call); `Clock` trait at `prudent_admission::agents::common::clock` with `SystemClock` / `FixedClock` dual impl (caller-supplied wall clock). Before claiming a library is L18-deterministic, walk the full checklist — randomness, clock, env, process, host, fs ordering — not just `getrandom`.

**L27 — Integration tests must assert negative invariants alongside positive ones.** A test that asserts only "counter X went up after Y happened" misses the regression "counter X ALSO went up when nothing should have happened". The Phase 2B.4 root-grinding detector shipped with `metrics_observability.rs` asserting that load-bearing counters were non-zero after 150 ticks of normal operation, but did NOT assert that the grinding-alert counter was zero. The detector was firing on every same-root refresh — projecting to ~120 false alerts per hour at the spec's 30s production cadence (commit `608cea5` review). The original test was structurally incapable of catching it; only positive assertions, never negative ones. The review-followup added `assert_eq!(sum_grinding_alerts, 0, ...)` as the regression guard. **How to apply:** for every counter whose expected steady-state value is zero (alert counters, error counters, rejection counters during normal operation), write `assert_eq!(counter, 0, ...)` in the integration test. Counters that should grow get `assert!(counter > 0)`; counters that should stay quiet get `assert_eq!(counter, 0)`. Both assertions belong in every test that runs the system end-to-end. Sharpens L12 ("integration tests round-trip through the production API") — the production API can succeed in routing bytes correctly while a side counter is silently misbehaving.

**L28 — Differential counters and absence-of-increment are not failure signals. Each failure mode gets a dedicated counter.** L11 ("make silent failures visible") applies to metric *design*, not just to whether anything bumps. A failure path that bumps no counter at all leaves a "diff between counters X and Y" tripwire reading 0/0 — invisible. The same gap shipped in two consecutive close-out ADRs and was caught by review both times: ADR-0062 (Phase 3D Disaster Mode) argued `retroactive_ingestions_completed` not incrementing was sufficient signal for batch-submit failures, and the review (commit `3d59a51`) added `retroactive_ingestion_failures_total` as a dedicated counter; ADR-0063 (Phase 3E QUIC trust-mode wiring) argued operators detect late-attach via the `(set_to_disaster - restored)` imbalance, and the review (commit `1c6adb4`) added `endpoint_trust_mode_restore_declined_total` because the late-attach case reads 0/0 and the differential is structurally blind to it. Differentials are useful for slow-drift tripwires (a stuck-in-disaster endpoint over hours). They are NOT useful for single-shot misconfigurations or for transient failures where the path runs once and the imbalance never crosses zero. **How to apply:** when designing metrics for any new state machine, enumerate the failure modes first, then give each its own discriminated `*_failures_total` / `*_declined_total` / `*_rejected_total` counter, bumped on the failure path. Differential metrics are supplemental tripwires for slow drift, not primary failure signals. ADRs that include the phrase "operator detects via absence of [counter X] incrementing" or "operator sees the [X − Y] imbalance" — for a failure mode that runs once or rarely — fail self-review for that failure mode. Sharpens L11 + L27: L11 says failures must be visible, L27 says the test must assert the quiet path stays quiet, L28 says the metric *design itself* must support both — a dedicated counter on the failure branch, an `assert_eq!(c, 0)` on it in the steady-state test.

**L29 — Validate the inter-peer transport at a real link MTU (≤1500), never only on loopback; PQ-signed control frames cannot ride QUIC datagrams.** A QUIC DATAGRAM cannot exceed the path MTU (RFC 9221 — datagrams are not fragmented), and every routing **control frame** (`RootAnnouncement`, `PeerAdvertisement`, and the hybrid-signed `RevocationMutation` / AEM bodies) carries an Ed25519 **+ ML-DSA** signature, so each is ~2.4–3.3 KB — far over the ~1452-byte datagram ceiling on a 1500-MTU link. The H1 hardware bench (2026-06-06, 2× Radxa ROCK 2A over Ethernet) found a two-node mesh that *peered* (QUIC + TOFU connected, `production_peer_connected_total` rose) but never *converged*: every control frame failed `SendDatagramError::TooLarge`, so `inter_peer_frame_peer_advertisement_sent_total` stayed 0 while `peer_advertisements_emitted_total` climbed, no root election occurred, no routes installed, and the overlay `ping6` returned `Network unreachable`. The Phase-0 "two-node TOFU peering proven over loopback" milestone had passed *because loopback's ~64 KB MTU silently swallowed the oversized datagrams* — the test was structurally blind to the production wire condition. Fix in ADR-0076: control frames now ride reliable QUIC **uni streams** (one frame per stream, length implicit in stream-end); data-plane IPv6 packets stay datagrams (UDP-like semantics, and the overlay MTU is set below the link MTU so they fit). **How to apply:** any inter-peer frame whose encoded size can exceed the path MTU — anything carrying a hybrid/PQ signature — MUST use a QUIC stream, never a datagram; reserve datagrams for frames provably ≤ MTU. Add a real-MTU (≤1500) two-node reachability check to the phase gate — loopback-only validation cannot catch this class. The same bench bring-up also surfaced two MTU-adjacent gaps worth carrying forward: a from-scratch firewall must re-add the stock ICMPv6-input allow (or IPv6 neighbor discovery dies on the zoned interface), and the overlay TUN must be assigned the network `/48` (not a host `/64`) so the kernel has a covering route to peers. PRs touching the inter-peer transport carrier cite this lesson; any "validated over loopback" claim for a wire-format/size-sensitive change fails self-review.

## 3. Crate and repository layout

Per `decisions/ADR-0003-crate-consolidation.md`, prudent ships **six Rust crates** grouped by deployable artifact, plus the sibling Go workspace. The earlier per-concern 25-crate layout (one crate per protocol module) was sylvan-shaped and incurred coordination cost that did not match prudent's deployment model — see ADR-0003 §"Context" for the rationale and alternatives.

```
prudent/
├── ADMISSION.md
├── MESH_ROUTING.md
├── PROTOCOLS.md
├── ROADMAP.md                           (this file)
├── research/                            (downloaded reference papers, see §10)
├── spec/
│   ├── cddl/                            (normative wire contracts)
│   ├── vectors/                         (conformance test vectors)
│   └── registry/                        (capability scopes, COSE codepoints)
├── decisions/                           (ADR-NNNN.md per spec)
└── crates/
    ├── prudent-core/                    no-I/O algorithms + wire types + identity
    │   ├── src/codec/{cbor,cose}.rs     strict dCBOR + COSE hybrid envelope — L1–L4
    │   ├── src/crypto/{primitives,hybrid}.rs  Ed25519 / ML-DSA / X25519 / ML-KEM
    │   │                                + 5-case hybrid cross-verify — L6, L10
    │   ├── src/identity/                KeySet + PubkeyThumbprint — L15
    │   ├── src/address/                 RFC 4193 IID + ORCHIDv2 + CGA Sec
    │   ├── src/credentials/             VC, X-Site TC, RAC, Capability Delta,
    │   │                                Federation Group wire types
    │   ├── src/status_list/             Bitstring Status List 2025 + bucket math
    │   └── src/capability/              ACE-OAuth scope grammar
    ├── prudent-admission/               control-plane runtime
    │   ├── src/verifier/                verifier state machine, status + chain caching
    │   ├── src/issuer/oid4vci/          Pre-Authorized Code Flow + offline offer
    │   ├── src/transparency/            Rekor v2 client, inclusion proofs, STH cache
    │   ├── src/disaster/                Disaster Mode wire types + local log chain
    │   ├── src/did_resolver/            did:web + did.json.sig + service lookup
    │   └── src/agents/{nebula,yggdrasil,meshcore,tor}/  feature-gated consumer drivers
    ├── prudent-mesh/                    data-plane runtime
    │   ├── src/routing/                 tree coord, root election, peer advert, forwarding
    │   ├── src/quic/                    QUIC + hybrid TLS handshake — L16
    │   ├── src/aem/                     anti-entropy: PinSketch + Negentropy — L13
    │   ├── src/bootstrap/               mDNS + static + admission-served
    │   └── src/trust/                   TOFU + admission-integration — L8, L9
    ├── prudent-sim/                     actor sim framework, madsim/tokio dual-mode — L18
    ├── prudent-conformance/             vector loader + byte-equality harness — L5, L6
    ├── rbsr/                            Negentropy (Apache-2.0 OR MIT; extractable
    │                                    per NEGENTROPY.md)
    └── reference-impl-go/               second implementation, sibling Go workspace
```

The Go second implementation (`reference-impl-go/`) is intentionally a sibling workspace, not a sub-module: it lives in the same repo to make conformance-vector PRs atomic across the two implementations, but builds independently.

**Feature-flag posture.** `prudent-core`'s `crypto` feature (default on) toggles the heavy PQ deps so parser-only consumers and the `--no-default-features` CI lane (L22) stay cheap. `prudent-admission`'s `agent-{nebula,yggdrasil,meshcore,tor}` features each opt into one consumer driver — a Nebula-only deployment compiles only the Nebula agent. See ADR-0003 §"Feature-flag posture" for the full matrix.

**L15 enforcement.** Identity, addressing, credentials, COSE envelopes, and status-list math all live in `prudent-core` as siblings — drift between admission and mesh on the four-pubkey concatenation order, HKDF salt, or thumbprint hash function would require editing files in one directory, not coordinating four crate releases. ADR-0003 §"Grouping rationale" walks through why this matters more than per-concern semver granularity.

## 4. Phase 0: Foundations

Goal: every primitive crate has its CDDL schema, locked test vectors, and round-trip-validated encoder/decoder before any protocol-level work begins.

### 4.1 Deliverables

Per ADR-0003, Phase-0 deliverables are **modules within `prudent-core`** rather than separate crates. The byte-level conformance gates are unchanged.

| Item | Owner module | Gate |
|------|--------------|------|
| dCBOR encoder/decoder, strict subset | `prudent_core::codec::cbor` | Round-trip vectors against dcbor-py |
| COSE_Sign / COSE_Sign1 with hybrid envelope rejection | `prudent_core::codec::cose` | Stripping-attack negative vectors fail |
| Ed25519, ML-DSA-44, ML-DSA-65 wrappers with zeroize | `prudent_core::crypto::primitives` | NIST KAT vectors |
| X25519, ML-KEM-768 wrappers | `prudent_core::crypto::primitives` | NIST KAT vectors |
| Hybrid sign/verify (both algs required) | `prudent_core::crypto::hybrid` | 5-case cross-verify (L6) |
| `KeySet` and `pubkey_thumbprint` (PROTOCOLS §4.1) | `prudent_core::identity` **[landed]** | Byte-exact thumbprint vector |
| RFC 4193 IID derivation | `prudent_core::address` | 20 known-key → known-address vectors |
| Capability scope grammar (ACE-OAuth subset) | `prudent_core::capability` | Parse/serialize negative vectors |
| CDDL schemas for all v1 wire types | `spec/cddl/` | `cddl` tool validates every locked vector |
| Conformance harness skeleton (vector loader + byte-equality) | `prudent-conformance` crate | Loads at least one positive vector under both Rust + Go |
| Initial ADRs (0001–0010) | `decisions/` | Each non-obvious decision in §3 has one |

### 4.2 Exit criteria

- `prudent-core` and `prudent-sim` pass `cargo test --release` *and* `RUSTFLAGS="--cfg madsim" cargo test --release` (no protocol logic runs under madsim yet — but the build mode is wired and CI green from day one, L18).
- `cargo test --workspace --no-default-features` green (L22), including `prudent-core --no-default-features` as the parser-only build.
- The two-implementation gate has working harness skeleton: vector loader + byte-equality harness in `prudent-conformance`, and `reference-impl-go/codec-cbor` (or its Go-side equivalent module) parses at least one vector (L5).
- Zeroize feature flags audited on all PQ crates (L10).
- `prudent-core` `no_std + alloc` migration complete (ADR-0003 §"Negative consequences").

Phase 0 is foundation, not protocol. Resist the temptation to start admission state machines before the byte-level conformance harness is green.

### 4.3 Phase 0 follow-up items (discovered during landing)

Items surfaced while landing sim-actor (Phase 0.A through 0.C), the two review-followup passes that closed seventeen items between them, `crates/identity`, and the Phase-0.D crate consolidation (ADR-0003). Each names the target gate that closes it.

| Item | Origin | Target | Status |
|------|--------|--------|--------|
| **Secret-bundle return type for `prudent_core::identity::derive_keyset_from_seed`** | identity port; ADR-0002 §1 pseudocode promised `(KeySetTyped, SecretKeyBundle)` | Landed in Phase 0.E (ADR-0004): `derive_keyset_from_seed` now returns `(KeySetTyped, SecretKeyBundle)`; `SecretKeyBundle` derives `ZeroizeOnDrop` per L10. Sim-actor call sites destructure as `let (ks, _secrets) = …`. | **LANDED** |
| **Madsim runtime wiring (Phase 0.X)** | first review followup — the `[patch.crates-io]` approach claimed in ADR-0001 doesn't work (cargo semver enforcement; `madsim-tokio 0.2.x` is not semver-compatible with `tokio 1.x`). Supported pattern is per-crate `[target.'cfg(madsim)'.dependencies]` + `#[madsim::test]` migration | Landed in Phase 0.H (ADR-0007): `madsim-tokio 0.2.30` added to workspace deps; `crates/prudent-sim/Cargo.toml` cfg-splits tokio; 15 test attributes migrated to the conditional-attr pattern across 8 files; runtime builder cfg-split in `prudent-fleet`. Failing madsim seeds now reproduce byte-identically and become regression vectors per L18. Both CI lanes 100% green. | **LANDED** |
| **Madsim prose-doc cleanup across CLAUDE / ROADMAP / ADR-0001 / ADR-0002** | the review passes cleaned `Cargo.toml`, `.github/workflows/rust.yml`, `lib.rs`, and the `aggregator.rs` `wall_ms` doc. Prose docs still claim deterministic-runtime semantics | Landed in Phase 0.H (ADR-0007): workspace `Cargo.toml` "DEFERRED" block → "LANDED" pointer; `prudent-sim/src/lib.rs` drops the "aspirational" language; `.github/workflows/rust.yml` `test-madsim` lane comment + name updated; CLAUDE.md already aligned. | **LANDED** |
| **MESH_ROUTING §3.4 ghost-root re-election freshness signal** | sim-actor Phase 0.B Stub protocol exhibited a ghost-root gossip cascade; MESH_ROUTING §3.4 admits PeerAdvertisements (signed by peer, not root) as freshness signals and inherits the same dynamic | Landed in Phase 2B.1 (ADR-0042): only `RootAnnouncement` resets the re-election freshness timer; `PeerAdvertisement` updates routing-table state but does NOT affect the re-election clock. Option (A) chosen over (B) (PeerAdvertisement embedding signed RootAnnouncement — ~2.5 KiB payload inflation every 30s + hybrid-verify on hot path) and (C) (Yggdrasil v0.5 normative citation — future maintenance debt locked to upstream's evolution). | **LANDED** |
| **L5 external-witness format for the locked `pubkey_thumbprint` vector** | identity port — the witness lives in `crates/prudent-core/tests/witness_check.md` as a replayable shell command; should generalise to a CI hook that re-derives the constant from a Python source on every push | Landed in the Phase 3 cleanup sweep: `dev/check-l5-witness.sh` re-derives `SHA-256(0 × 2560)` via Python, extracts the bytes from `crates/prudent-core/src/identity/thumbprint.rs` via `awk`, and asserts byte-equality. Wired into `.github/workflows/rust.yml` `test-tokio` lane as the first step (runs before `cargo fmt`/`clippy`/`test`). Closes the self-circularity gap the unit test cannot — drift in the constant fails CI before the Rust-side derivation check runs. | **LANDED** |
| **`prudent_core::crypto::primitives` + `crypto::hybrid` modules** | Phase 0.D landing — needed for the secret-bundle return type, the L4 hybrid envelope discipline at the right layer, and the 5-case cross-verify (L6) | Landed in Phase 0.E (ADR-0004): primitives wraps Ed25519/ML-DSA-44/ML-DSA-65/ML-KEM-768 with deterministic signing; hybrid enforces L4 at the type level via non-optional two-field struct. 41 tests green including the 5-case L6 set and the `pqcrypto-*` byte-equality KAT gate. | **LANDED** |
| **`prudent_core::codec::cbor` + `codec::cose` modules (Phase 0.F)** | ADR-0004 deferred the 6th L6 case (envelope-level single-entry stripping) to the codec layer; Phase 1 admission/mesh signing call sites need the COSE_Sign envelope to put hybrid signatures on the wire | Landed in Phase 0.F (ADR-0005): codec::cbor wraps dcbor 0.25.2 with the size-cap/CodecError discipline; codec::cose wraps coset 0.4.2 with the four PROTOCOLS §3.1 decoder rules. 10 locked vectors at `spec/vectors/cose/`, CDDL at `spec/cddl/core/`. Rust toolchain bumped 1.85→1.89 (dcbor uses let-chains). PROTOCOLS §3.1 codepoints rotated `-65010`/`-65011` → `-65537`/`-65538` to fit COSE private-use range (RFC 9053 §10). | **LANDED** |
| **`pqcrypto-*` dev-deps in `prudent-core` are temporary** | ADR-0004 activated `pqcrypto-mldsa`/`pqcrypto-mlkem`/`pqcrypto-traits` in `prudent-core` dev-deps for the Phase-0.E KAT byte-equality oracle. DEPENDENCIES.md §4 originally scheduled them for `prudent-conformance` | Landed in Phase 0.G (ADR-0006): migrated to `prudent-conformance` `[dependencies]`; `crates/prudent-core/tests/kat_conformance.rs` moved to `crates/prudent-conformance/tests/kat_oracle.rs`. `prudent-core` dev-deps shrank from 4 lines to 1 (`hex`). | **LANDED** |
| **`prudent-core` no_std + alloc migration** | ADR-0003 §"Negative consequences" — `prudent-core` ships as `std` today; the `no_std + alloc` target stays the design intent for embedded consumers (LoRa gateways via MeshCore) | Landed in Phase 0.I (ADR-0008): `std` feature gates dcbor/coset/ed25519-dalek/rand_core `std` features, default-on so existing consumers are unaffected; six source files gain explicit `use alloc::*` imports; `codec::cose` gated behind `crypto`; new CI check `cargo check -p prudent-core --no-default-features --features crypto` is the embedded-target gate. CI msrv lane bumped 1.85→1.89 to catch up with the Phase-0.F toolchain bump. | **LANDED** |
| **`prudent-conformance` crate creation** | ADR-0003 §"Implementation notes" — `prudent_core::codec` now produces vectors worth loading (10 COSE_Sign vectors at `spec/vectors/cose/` per Phase 0.F / ADR-0005) | Landed in Phase 0.G (ADR-0006): crate added to workspace; loader + harness + vectors modules in `src/`; kat_oracle (6 tests, ported) + codec_roundtrip (5 tests, new — uses dCBOR canonicality oracle) in `tests/`. Scaffolds workspace-root-relative paths so the future `reference-impl-go/` reads the same vector files. 18 tests in the new crate. | **LANDED** |
| **CI matrix: per-crate `--no-default-features` builds and per-agent-feature builds for `prudent-admission`** | ADR-0003 §"Residual risks" — with consumer agents as features rather than crates (L22) feature unification becomes more important to test | Phase 0 closed the `prudent-core` no-default-features lane. Phase 3 cleanup sweep added the per-agent expansion: new `prudent-admission-feature-matrix` lane in `.github/workflows/rust.yml` runs `cargo check` + `cargo test --no-run` across seven configurations (none, each agent alone, all four together under `--no-default-features`, and the diagonal `default+all-agents` cell that catches feature-unification breaks visible only when an agent is combined with the default-feature set). `fail-fast: false` so a single broken configuration doesn't mask the others. | **LANDED** |
| **AEM-driven peer disconnect (`AemOutput::DemeritPeer` / `DisconnectPeer` wiring)** | Phase 2D AEM engine emits `DemeritPeer` / `DisconnectPeer` outputs based on per-peer misbehaviour (PinSketch decode failures, missing responses). `aem/sim_runner.rs` originally logged and continued; the original "deferred to Phase 3" framing assumed Phase 3 would wire it. Phase 3A's VC-time rejection (`admit_quic_peer_with_vc`) is a different signal — VC validity, not steady-state AEM behaviour. | Landed via Phase 3F (ADR-0066 + ADR-0067; commits `c10d46c` 3F.0 → `3b33e1f` 3F.1 → `1a0f295` 3F.2 → `62ae010` 3F.3 → `2a6a26a` review → this commit 3F.4). Production `TreeRunner` now embeds the AEM `ReconciliationEngine` + reconcilers, ticks at 30s ± jitter on a dedicated third tick task, exchanges PinSketch (tag `0x05`) / Negentropy (tag `0x06`) frames over QUIC, and exposes `disconnect_peer` / `observe_peer_demerit` public surfaces. Disconnect cleans up `direct_peers` AND `authorized_roots` BEFORE closing QUIC (ADR-0066 §3 ordering, preserves ADR-0061 re-connect-must-re-verify invariant). Five new counters (`aem_ticks_elapsed`, `aem_peer_demerited`, `aem_peer_disconnected`, `aem_disconnect_close_failed`, plus per-frame send/recv on FrameKind::AemPinSketch / AemNegentropy). 10-node madsim convergence test passes under `MADSIM_TEST_NUM=10 MADSIM_TEST_CHECK_DETERMINISM=1` (20 deterministic iterations). Known limitations tracked separately in §4.3: real membership-diff extraction from reconcilers, forwarding-priority deprioritisation of demerited peers, honored `fire_at_ms` jittered scheduling. | **LANDED** |
| **Admission-served bootstrap signature verification** | Phase 2E.3 (ADR-0057) shipped the fetch path for `MeshRoutingBootstrap2025`-served `BootstrapList`s and deferred signature verification to Phase 3. The `BootstrapList` wire format originally had no signature field. | Landed via ADR-0064 (commits `2928fe6` + `e26a116`): new `SignedBootstrapList { v, envelope, signer_credential, chain }` wire format baked into v1 (no migration — pre-release). Signer holds a `MemberVC` carrying the new `mesh.bootstrap` admission scope, delegated by the Site root. `BootstrapList` gained `valid_from`/`valid_until` for replay protection; L25 signing input is `b"prudent-bootstrap-list-v1\0" ‖ len_be ‖ payload`. Consumer reuses the admission `Verifier::verify` 8-step pipeline on the signer credential, then verifies the bootstrap envelope's hybrid signature against the verified signer's pubkeys. 8 integration tests (happy path + 7 negatives: revoked signer, missing capability, expired, not-yet-valid, wrong network GID, stripped signature, ML-DSA-only corruption per L4). Spec amendments: `ADMISSION.md §11` (capability registry row) + `MESH_ROUTING.md §5.3` (signed shape + 7-step verifier procedure). | **LANDED** |
| **Periodic CI lane for 1k/5k/10k ring-propagation gates** | `revocation_propagates_to_all_{1000,5000,10000}_nodes` are `#[ignore]`-gated to keep PR-CI cheap; they pass locally on a 16 GB M1 (per ce08b12 baselines) but had no scheduled CI lane. Without one, the larger-scale assertions silently rot when an algorithm or fixture change breaks them in a way the 200-node test doesn't catch. | Landed in `.github/workflows/revocation-propagation-scale.yml`: weekly cron (Monday 6 AM UTC, same as `security.yml`) + `workflow_dispatch` for manual runs. Three sequential test steps captured via `/usr/bin/time -v` (Linux equivalent of L20 vmmap Physical-footprint — Maximum-RSS readout); per-scale logs uploaded as `revocation-propagation-scale-<run_id>` artifact for trend monitoring. `timeout-minutes: 30` guards against runaway; healthy run is ~10 min. Concurrency NOT cancelled-in-progress — every scheduled run completes so the archive has a complete history. | **LANDED** |
| **AEM reconciler diff extraction (`ReconcilerStep::Done` payload)** | The `PinSketchReconciler` and `NegentropyReconciler` traits return `ReconcilerStep::Done` with no payload — the actual decoded diff (the set of `PubkeyThumbprint`s the peer holds that we don't, or vice versa) is opaque to the engine. Phase 2D.6's sim runner worked around this by sending a full `MembershipList` after each cycle — a convergence shortcut explicitly NOT ported to production per ADR-0066. Result: production AEM in Phase 3F (commits `3b33e1f` + `…3F.2`) executes the wire protocol (frames flow, engine cycles complete, counters bump) but does not actually merge memberships through the reconcilers. `peer_table` is grown only via direct `PeerAdvertisement` reception today. | v1 follow-up: extend `Reconciler::Frame` so `Done` carries `{ add: Vec<PubkeyThumbprint>, remove: Vec<PubkeyThumbprint> }` (or similar); adapt `PinSketchReconciler` (the decoded sketch's set difference) and `NegentropyReconciler` (rbsr `Have`/`Need` lists); plumb a runner-side membership-merge callback that consumes the diff. Phase 3F runs without this; the operational impact is "AEM provides no convergence redundancy above the direct-PeerAd channel" — acceptable for v1's connected-component sizes but increasingly important as fleets grow. | OPEN |
| **Production admission is stubbed (real status / STH / Rekor wiring)** | `trust_anchors::build_trust_mode` builds the `prudent-meshd` daemon `Verifier` with empty in-process status + STH stubs ("admits nothing in production yet"). One stub, three consequences: the admission gate (3-D.3c) can't validate against real revocation/inclusion state; disaster-mode `CachedSnapshot` (ADR-0062) has no real source to cache; and the ADR-0075 mid-session revocation-eviction sweep is wired + tested end-to-end (`run_runtime` → `disconnect_revoked` on a `watch` signal, #11) but its **signal source is dormant** — `run_daemon` parks the `revoked_tx` because no `RevocationPoller` drives it yet. | v1 production-readiness follow-up: wire a real `StatusBucketProvider` (status-list fetch) + STH/Rekor inclusion (`prudent_admission::transparency`) into the daemon's `Verifier`, plus a `RevocationPoller` (ADR-0024) driving `AdmissionContext::revoked_rx`. The eviction *loop* is complete (ADR-0075); this is the shared source the gate, disaster mode, and eviction all wait on — not eviction-specific. Issue #14 is the actionable handle; see also the §7.1 3-D follow-up note. | OPEN |

The OPEN rows are good entry points for first contributions; converting them to repository issues with the same descriptions is a small, useful starter task in its own right.

## 5. Phase 1: Admission Layer ships first

Goal: deployable admission layer driving Nebula and Yggdrasil consumers, with TOFU-mode mesh routing not yet required. Per `PROTOCOLS.md §5.1`.

### 5.1 Sub-phases

**1A — Verifier core** (modules in `prudent-core` + `prudent-admission`)
- `prudent_core::credentials` (VC + X-Site TC + RAC wire types)
- `prudent_core::status_list` (bucket + snapshot + mutation feed)
- `prudent_admission::transparency` (Rekor v2 client, STH cache, inclusion verification)
- `prudent_admission::did_resolver` (did:web fetch, `did.json.sig` validation, service entry lookup)
- `prudent_admission::verifier` state machine with full revocation + chain validation
- **Gate:** end-to-end positive + 50 negative vectors pass; stripping attacks rejected at type level (L4); adversary size caps in place (L7); chain capability subsetting enforced (L8).

**1B — Issuer core** **LANDED** (six sub-batches: 1B.0 `4700fde` →
1B.5 close-out)
- ✅ `prudent_admission::issuer::oid4vci` Pre-Authorized Code Flow
  issuance (1B.2 `075f967`, ADR-0019)
- ✅ Offline Credential Offer wire path (1B.3 `9a0574c`, ADR-0020)
- ✅ Disaster Mode local-quorum issuance — wire types
  (`prudent_core::disaster`, 1B.4 `2bb5967`, ADR-0021) + issuer +
  Rekor batch submitter + verifier acceptance (`prudent_admission::disaster`,
  1B.5, ADR-0022)
- ✅ Capability Delta issuance (1B.0 `4700fde`, ADR-0017)
- ✅ Re-Affirmation challenge-response server (3-message flow per
  `ADMISSION.md §7`) (1B.1 `14cf2a2`, ADR-0018)
- ✅ Post-merge security review-followups (1B.0–1B.2 → `0a48252`):
  domain separation on shared-key signing inputs, constant-time PIN
  comparison, validate-before-consume on single-use stores,
  capability-composition ordering, per-field L7 caps, caller-iteration
  caps, no-internal-`getrandom` discipline — see
  `decisions/ADR-0017..0022` and `CLAUDE.md` "Crypto + state-machine
  design discipline" sub-section.
- **Gate met:** OID4VCI hand-rolled per OID4VCI 1.0 Final with walt.id
  interop scaffold at `dev/walt-id-interop/` (manual maintainer run
  per ADR-0022); offline-offer QR round-trip in
  `crates/prudent-admission/tests/offline_offer_e2e.rs` (11 tests);
  Disaster log → batch submission end-to-end in
  `crates/prudent-admission/tests/disaster_e2e.rs` (9 tests including
  STH cache disaster-mode toggle assertion per L11).

**1C — Consumer agents** **LANDED** (six sub-batches: 1C.0
`6583863` → 1C.5 close-out)
- ✅ `prudent_admission::agents::common` scaffold — Agent trait + RevocationPoller + Clock (1C.0 + 1C.0 follow-up `8fa4ca7`, ADR-0024)
- ✅ `prudent_admission::agents::nebula` (feature `agent-nebula`) — file-emission YAML manifests for `nebula-cert sign` (1C.1 `17b7789`, ADR-0025)
- ✅ `prudent_admission::agents::yggdrasil` (feature `agent-yggdrasil`) — full-list `allowed-peers.json` per tick (1C.2 `8ad6d7b`, ADR-0026)
- ✅ Phase 1C.1/1C.2 review follow-ups: atomic writes, shared `hex_lower`, byte-deterministic emission, per-file emitter previous-emit tracking (`d9c6d6c`)
- ✅ `prudent_admission::agents::meshcore` (feature `agent-meshcore`) — KEM-then-DEM PSK rotation envelopes, L25 domain separation from day one, L26 caller-supplied RNG (1C.3 `e3ecfcf`, ADR-0027)
- ✅ `prudent_admission::agents::tor` (feature `agent-tor`) — Tor v3 client-auth `*.auth` files; thumbprint-keyed for clean revocation propagation (1C.4 `b964820`, ADR-0028)
- ✅ Phase 1C.3/1C.4 review follow-ups: Tor capability-narrowing previous-emit tracking, MeshCore L10 zeroize on derived keys, type-tightened `kem_ciphertext`/`aead_ciphertext` to fixed-size arrays, on-every-tick observability scan (`1dba7fe`)
- ✅ 5-Site federation testbed via Docker compose with `prudent-site-daemon` example binary; chaos.sh + measure.sh + p95 gate scaffolding; per-release attestation discipline mirrors walt.id (1C.5, ADR-0029)
- **Gate met by:** per-agent `#[ignore]`-gated upstream tests in each `*_e2e.rs` (Nebula `nebula-cert sign`, Yggdrasil daemon parse, Tor `HiddenServiceDir` parse); 5-Site Docker-compose testbed at `dev/federation-testbed/` with `run-smoke.sh` (CI-callable 1-hour smoke) and `run-7-day.sh` (manual full gate). Per-feature CI build matrix (L22) green across `--no-default-features`, `--features agent-nebula`, `--features agent-yggdrasil`, `--features agent-meshcore`, `--features agent-tor`, and all-features.

**1D — Federation and operations** ✅ closed at ADR-0037 (`ADMISSION.md` v0.9 published)
- ✅ Phase 1D.0 — conformance vectors (ADR-0030) — 40 positive + 6 negative locked credential vectors; Go-impl deferral recorded
- ✅ Phase 1D.0 follow-up — cross-credential L25 domain separation (ADR-0033) — four `<credential>_signing_input` helpers + corpus respin; closed pre-existing bare-payload signing gap
- ✅ Phase 1D.1 — X-Site Trust Credential issuer (ADR-0031)
- ✅ Phase 1D.2 — Federation Group Credential issuer (ADR-0032)
- ✅ Phase 1D.3 — Push/pull X-Site TC chain discovery (ADR-0034) — `BundleFetcher` trait + BFS engine + L7-bounded `XSiteTrustBundle` wire type; HTTPS fetcher deferred
- ✅ Phase 1D.4 — Status snapshot daily-signing automation (ADR-0035) — L25 day-one; pre-existing `StatusListBucket` gap escalated as open issue
- ✅ Phase 1D.5 — Operator metrics + `/metrics` HTTP scrape (ADR-0036, e6b34e0 follow-up) — typed registry, hand-rolled Prometheus text format, `tokio::net::TcpListener` server, self-instrumented scrape-error counter
- **Gate** (amended at close-out): Rust-side byte-equality on every credential type locked via `spec/vectors/credentials/` (ADR-0030); first public draft `ADMISSION.md` v0.9 published. **Go reference implementation byte-equality gate split to Phase 1E** per ADR-0030 §6 + ADR-0037; 30-day external deployment retained as per-release operator activity on dedicated infrastructure (independent of the close-out commit).
- **Rekor federation operations** (mirror setup, audit tooling) not included in 1D and not blocking close-out; deferred to v1.5 per §11. Tracked separately.

**1E — Go reference implementation + v1.0 close-out** (not yet started)
- Build `reference-impl-go/` consuming the same `spec/vectors/credentials/` corpus 1D froze
- Per-type byte-equality between Rust + Go on every locked vector
- v1.0 close-out: bump `ADMISSION.md` from v0.9 to v1.0; record the parity attestation
- **Gate:** byte-equality holds across both implementations for every positive + negative fixture; CDDL validation passes both sides; ADR-0033 / ADR-0035 / ADR-0036 helpers are byte-identical across implementations.

### 5.2 Phase 1 testing pattern

- **Unit:** every credential type round-trips through `prudent_core::codec::cbor` + `prudent_core::codec::cose` with byte equality.
- **Integration:** end-to-end OID4VCI issuance + verifier acceptance + revocation + Re-Affirmation, all through the production API (L12).
- **Simulation:** `prudent-sim` runs 100-Site, 10k-member federations under madsim with seed-driven Site outages, partition events, and Disaster Mode declarations. Each seed is a deterministic regression (L18).
- **Negative:** the `spec/vectors/negative/` set is comprehensive; stripping-attack, non-canonical, expired, revoked, replayed-nonce, stale-STH, cross-Site chain break — every category from `ADMISSION.md §12.2` has 10+ vectors and the test harness rejects all of them.
- **Conformance gate:** `cargo test -p prudent-conformance` runs the full vector set across both Rust and Go implementations; PR cannot merge unless byte-identical.

## 6. Phase 2: Mesh Routing ships in TOFU mode

Goal: deployable mesh routing without admission-layer integration. Per `PROTOCOLS.md §5.2`. May overlap Phase 1's later sub-phases — admission and routing tracks can run in parallel after Phase 0 if staffing supports it.

### 6.1 Sub-phases

**2A — Address and identity** (modules in `prudent-core`)
- `prudent_core::address` finalised (RFC 4193 IID, ORCHIDv2 option, CGA Sec ≥ 3 option)
- Cross-binding validation: derive expected IPv6 from `KeySet`, compare with QUIC peer address (L15)
- **Gate:** address derivation vectors round-trip; explicit cross-protocol binding test (admission VC → mesh address).

**2B — Routing primitive** (modules in `prudent-mesh`) ✅ **complete (ADR-0046)**
- `prudent_mesh::routing`: TreeCoordinate, RootAnnouncement, PeerAdvertisement, root election with sequence + epoch (ADR-0041, ADR-0042)
- Greedy + snake forwarding decisions (ADR-0043)
- Root grinding detection (operator alert on >10 re-elections/hour per `MESH_ROUTING.md §6.4`) (ADR-0045)
- Tier-aware peer selection policy from day one (L14) (ADR-0044)
- **Gate (met):** 100-node madsim convergence in <60s (`tests/scale_100_node_ring.rs`); root-grinding detector fires on adversarial seed (`metrics::detector::tests::over_threshold_fires`); snake fallback exercised on coordinate-collision seed (`forward::tests::non_root_placeholder_skips_greedy_falls_through_to_snake`).

**2C — Inter-peer link + user-facing IPv6 interface** (ADR-0047)

Per the §4 layering: QUIC is the *inter-peer link*, not the session abstraction visible to applications. Applications see a normal IPv6 interface and use any IP-speaking software unmodified. This sub-phase ships both layers so the data plane is end-to-end functional at 2C close-out.

- `prudent_mesh::quic` on `quinn` with TLS 1.3 hybrid handshake (X25519+ML-KEM-768)
- Self-signed end-entity certificate with IPv6 address as Subject CN
- Hybrid signature verification (Ed25519 + ML-DSA-44 both required)
- Connection migration validated under simulated path flap
- `prudent_mesh::tun` user-facing IPv6 interface (per `MESH_ROUTING §4.4`):
  - Linux + macOS support in v1 (`tun-tap` / `utun` via `tun` crate); Windows (WinTUN) deferred
  - Outbound: read IPv6 datagram from TUN → `pick_next_hop(dest_thumb)` → encap via QUIC datagram (RFC 9221) to next-hop peer
  - Inbound: QUIC datagram → decap → forwarding decision: `Local` writes to TUN, `Forward` re-emits to next-hop
  - Address-thumbprint reverse lookup against the local membership view (Phase 2D's anti-entropy grows the view; pre-2D, only direct-peer destinations resolve)
- **Gate:** QUIC handshake transcripts in `spec/vectors/interop/` byte-match across Rust + Go; migration p99 < 2× steady-state RTT; end-to-end `ping6` between two TUN-attached Linux hosts wired via a 3-node mesh succeeds (apps see a normal IPv6 network).

**2C sub-batch decomposition** (per the L24 stop-and-report cadence):
- **2C.0** — ✅ Inter-peer datagram framing in `prudent_core::routing::framing`: leading-byte discriminator (0x01 RootAnnouncement, 0x02 PeerAdvertisement, 0x03 Data); CDDL in `spec/cddl/routing/datagram.cddl`; `MESH_ROUTING §4.1` payload-framing detail. (ADR-0048, commit `0fce8cd`)
- **2C.1** — ✅ Address-thumbprint reverse lookup: `node_address` cached in `PeerEntry`; `PeerTable::find_by_address(addr)` index. (ADR-0048, commit `0fce8cd`)
- **2C.2** — ✅ Hybrid TLS 1.3 handshake (X25519+ML-KEM-768 KEX) on `rustls`; `prudent_mesh::tls` module with `provider_hybrid_only()` + `client_config_with_verifier()` + `server_config_with_cert()`; positive + classical-only-rejected (L4-style stripping defence) + provider-invariant + IANA-pin conformance tests. (ADR-0049)
- **2C.3** — ✅ Hybrid Ed25519+ML-DSA-44 self-signed end-entity cert builder + verifier; `prudent_core::cert` signing-input helper (`prudent-mesh-tls-cert-delegation-v1` tag); `prudent_mesh::tls::{cert,verifier,oid}` modules; dedicated TLS Ed25519 keypair (ADR-0050 L25 fix vs. long-term Ed25519 reuse); five custom X.509 extensions; verifier reconstructs four-pubkey thumbprint from cert + asserts SubjectCN match against `derive_address_rfc4193(gid, keyset)`. (ADR-0050)
- **2C.4** — ✅ `quinn` server + client glue; `prudent_mesh::quic::{PeerEndpoint, PeerConnection}` over the hybrid TLS link carrying ADR-0048 framed datagrams; 10 new `MeshMetrics` counters (handshake outcomes + per-frame-kind send/recv + unknown-tag/decode-failed); end-to-end integration test on `127.0.0.1` ephemeral ports with three frame kinds round-tripped. (ADR-0051)
- **2C.5** — ✅ `prudent_mesh::tun` user-facing IPv6 interface (Linux + macOS); `TunDevice` trait + `MemoryTunDevice` test impl + `KernelTunDevice` wrapping `tappers::tokio::AsyncTun`; IPv6 packet-parse helpers; 3 new operator counters (`tun_packets_{received,written,invalid}_total`); kernel integration test `#[ignore]`-gated on `CAP_NET_ADMIN`. Forwarder wiring deferred to 2C.7. (ADR-0052)
- **2C.6** — ✅ Connection migration verification under simulated path flap; `PeerEndpoint::rebind(new_bind_addr)` wraps `quinn::Endpoint::rebind`; new `quic_endpoint_rebinds_total` metric; 3 integration tests (single rebind, two consecutive rebinds, failed-rebind retains old socket); p99-latency benchmark deferred to a future harness (`MESH_ROUTING §4.2`, "no custom multihoming layer"). (ADR-0053)
- **2C.7** — ✅ End-to-end ping6 integration test through a 3-node mesh + Phase 2C close-out attestation. New `prudent_mesh::data_plane` module (NextHopTable + outbound_loop + inbound_loop_for_connection); 2-node smoke + 3-node linear relay tests using MemoryTunDevice; L27 negative invariants asserted across all nodes. Routing-protocol integration + Go byte-equality + p99 benchmark deferred (per close-out gate disposition in ADR-0054). (ADR-0054)

**2D — Anti-entropy and DoS**
- `prudent_mesh::aem`: PinSketch (`minisketch-rs`) + Negentropy (via the separate `rbsr` crate)
- **Negentropy in Rust:** a maintained MIT-licensed crate exists (`yukibtc/rust-negentropy`), but its C++-idiom API and lack of Prudent-discipline size caps make a from-spec build the right call. We publish as the `rbsr` crate (Apache-2.0 OR MIT dual), with byte-for-byte conformance vectors captured from Hoyte's C++ reference at a pinned commit. Build inside `crates/rbsr/`; extract to standalone repo at Phase-2D exit. See `NEGENTROPY.md` for the full scoping.
- Schedule + backoff per `MESH_ROUTING.md §6.3`
- Cuckoo-filter FPR demerit (`MESH_ROUTING.md §6.4`)
- Rate limits and memory bounds
- **Gate:** push/pull convergence at 1k nodes under madsim; cuckoo demerit defeats simulated black-hole attacker in <5 min.

**2D sub-batch decomposition** (per the L24 stop-and-report cadence):
- **2D.0** — ✅ `prudent_mesh::aem` scaffold + ADR-0055 (architecture: §6.2 signalled transition / §6.3 jittered expedited / §6.4 per-peer demerit) + `ReconciliationEngine` state machine skeleton + `PinSketchFailure` wire type in `prudent_core::aem` + new L25 tag + 7 new MeshMetrics aem counters. (ADR-0055)
- **2D.1** — ✅ PinSketch primary-path integration via `minisketch-rs` + 2-node convergence test.
- **2D.2** — ✅ `rbsr` crate scaffold + V1 codec + Storage trait + conformance vectors against Hoyte's C++ reference.
- **2D.3** — ✅ Negentropy fallback integration into `aem` + §6.2 transition handshake per ADR-0055.
- **2D.4** — ✅ Schedule + backoff per §6.3 (baseline timer, expedited triggers, per-peer exponential backoff).
- **2D.5** — ✅ Cuckoo-filter FPR demerit + DoS rate limits per §6.4.
- **2D.6** — ✅ `AemStubRunner` (sim-only `TreeRunnerLike` impl) + 200-node madsim membership-convergence test + engine-level sustained-demerit disconnect gate + Phase 2D close-out (ADR-0056). 1k-node scale verified on EC2 c8g.4xlarge per L21.

**2E — Bootstrap** ✅ **complete (ADR-0057)**
- `prudent_mesh::bootstrap::types` — `BootstrapPeer`, `BootstrapList`, `BootstrapCandidate`, `BootstrapError` with L7 caps
- `prudent_mesh::bootstrap::static_list` — dCBOR encode/decode + file I/O for operator-configured CBOR bootstrap list
- `prudent_mesh::bootstrap::mdns` — `mdns-sd` browse + advertise on `_mesh-routing._udp.local.` with TXT `v`/`thumb`/`net`
- `prudent_mesh::bootstrap::admission` — DID Document `MeshRoutingBootstrap2025` service entry fetch (feature-gated `admission-bootstrap`)
- `prudent_mesh::bootstrap::manager` — `BootstrapManager::spawn` coordinating all three sources over an `mpsc` channel
- `prudent_mesh::bootstrap::sim_runner` — `BootstrapStubRunner` (sim-only `TreeRunnerLike` impl) + 2-node static-list madsim test
- **Gate (met):** all three discovery paths covered by integration tests — static list (`bootstrap_static_list::manager_emits_static_list_candidates`), mDNS (`bootstrap_mdns::advertise_and_browse_localhost`, verified manually on macOS Bonjour), admission fetch (`bootstrap_admission::fetch_bootstrap_list_from_mock_server`); mDNS-suppressing AP fallback met by design (static list loaded synchronously before mDNS browse starts). See ADR-0057 §"Gate disposition".

**2E sub-batch decomposition** (per the L24 stop-and-report cadence):
- **2E.0** — ✅ Bootstrap module scaffold + dependencies: `prudent_mesh::bootstrap` module with `types`, `static_list`, `mdns`, `admission` (feature-gated), `manager`, `sim_runner` sub-modules; `mdns-sd` + `dcbor` workspace deps; L7 caps constants (`MAX_BOOTSTRAP_PEERS = 256`, `MAX_ADDRESSES_PER_PEER = 8`, `MAX_COMMENT_LEN = 256`, `MAX_BOOTSTRAP_LIST_BYTES = 64 KiB`). (ADR-0057)
- **2E.1** — ✅ Static bootstrap list loader + dCBOR codec: `BootstrapList::encode` / `decode` / `load_from_file`; wire contract in `spec/cddl/bootstrap/bootstrap-list.cddl`; 8 unit tests. (ADR-0057)
- **2E.2** — ✅ mDNS browse + advertise via `mdns-sd`: `MdnsBootstrap::start_browse` + `advertise` on `_mesh-routing._udp.local.`; TXT properties `v`/`thumb`/`net`; no-op under `cfg(madsim)`. (ADR-0057)
- **2E.3** — ✅ Admission-layer bootstrap fetch (feature-gated `admission-bootstrap`): `fetch_bootstrap_list` via DID Document `MeshRoutingBootstrap2025` service entry + `reqwest` HTTP GET; signature verification deferred to Phase 3. (ADR-0057)
- **2E.4** — ✅ `BootstrapManager` coordinator: `spawn` loads static list, starts mDNS browse/advertise, defers admission fetch; returns `(JoinHandle<()>, mpsc::Receiver<BootstrapCandidate>)`. (ADR-0057)
- **2E.5** — ✅ `BootstrapStubRunner` + sim integration test: sim-only `TreeRunnerLike` impl; 2-node madsim fleet with shared static list; asserts both nodes discover both peers. (ADR-0057)
- **2E.6** — ✅ CDDL wire contracts: `spec/cddl/bootstrap/bootstrap-list.cddl` + `spec/cddl/bootstrap/mdns-txt.cddl`. (ADR-0057)

**2F — Operations and scale** ✅ **complete (ADR-0058)**
- `prudent_mesh::metrics::scrape` — HTTP `/metrics` scrape server on `tokio::net::TcpListener` (copy-adapt from admission ADR-0036)
- New operational metrics: `link_rtt_samples/sum_ms` (QUIC path stats), `tree_depth_current` (runner coordinate depth), `aem_cycle_duration_ms_sum` (reconciliation latency)
- `dev/ec2-benchmark-launch.sh` + `teardown.sh` — EC2 c8g.4xlarge launcher with `/proc/pid/status` memory capture (Linux equivalent of L20 `vmmap`)
- `tests/soak_1k_node.rs` — 1k-node madsim soak with 5% packet loss + 0.1% node churn; marked `#[ignore]` for manual/EC2 runs
- `MESH_ROUTING.md` bumped to v1.0 "First public draft"
- **Gate (met by design):** soak test exercises 5% drop rate + degree-32 mesh + churn every 60s; asserts re-convergence within 120s after each churn; memory footprint captured via `/proc/pid/status` every 60s. Full 24-hour verification is a manual/EC2 run, not a CI lane. See ADR-0058 §"Gate disposition".

**2F sub-batch decomposition** (per the L24 stop-and-report cadence):
- **2F.0** — ✅ HTTP `/metrics` scrape server: `MeshMetricsServer::bind` / `serve_forever` on `127.0.0.1:9091`; per-connection L7 bounds; self-instrumented `scrape_errors_total`; 9 integration tests. (ADR-0058)
- **2F.1** — ✅ New operational metrics: `link_rtt_samples_total` + `link_rtt_sum_ms_total` (QUIC handshake RTT from `quinn::Connection::stats().path.rtt`), `tree_depth_current` (updated on `self_tree_coord` refresh), `aem_cycle_duration_ms_sum_total` (available for Phase 3 wiring). (ADR-0058)
- **2F.2** — ✅ EC2 benchmark scripts: `dev/ec2-benchmark-launch.sh` (launch c8g.4xlarge, compile, run soak, capture memory CSV) + `dev/ec2-benchmark-teardown.sh` (fetch logs, terminate). (ADR-0058)
- **2F.3** — ✅ 1k-node soak sim test: N=1000 (checked-in default N=200), degree-32, 5% `drop_rate`, 0.1% churn (kill+respawn every 60s), convergence assertion within 120s. (ADR-0058)
- **2F.4** — ✅ `MESH_ROUTING.md` v1.0 "First public draft": version header bumped; full read-through confirms all Phase 2 sections match implemented features. (ADR-0058)

## 7. Phase 3: Integrated deployment

Goal: admission + routing together; Sybil resistance becomes a property of the integrated system. Per `PROTOCOLS.md §5.3`.

### 7.1 Sub-phases

**3A — VC presentation in QUIC handshake** ✅ (ADR-0059, `3fd8c59` + `a0084e7`)
- ~~TLS Encrypted Extensions carrying VC + X-Site TC bundle~~ → post-handshake protocol over QUIC bidi stream 0 (rustls does not expose Encrypted Extensions to the application layer)
- `prudent_mesh::trust` module: `TrustMode` (`TofuOpen` / `AdmissionGated` / `Disaster`), `VcPresentation` dCBOR wire type, symmetric `negotiate_vc()` protocol (L4, L7, L11, L15, L25)
- `PeerConnection::vc_negotiate` + `TreeRunner::admit_quic_peer_with_vc`; feature-gated behind `admission-trust`
- 6 new metrics: `vc_presentations_accepted/rejected_total`, `revocations_received/forwarded_total`, `disaster_mode_active`, `retroactive_ingestions_completed_total`
- **Gate met:** `accepts_mutual_valid_vcs`, `rejects_revoked_vc`, `rejects_wrong_scope_vc` pass; `GET /metrics` emits all 6 counters.

**3B — Revocation propagation through anti-entropy** ✅ (ADR-0060, this commit)
- New frame tag `0x04` (`RevocationMutation`) in `prudent_core::routing::framing`
- `trust::revocation`: `RevocationMutation` dCBOR wire type + L7 caps + L25 `mutation_id` domain-separation + L11 `MutationIdMismatch` rejection; `RevocationCache` LRU-1024
- Runner flood handler: dedup → `revocations_received_total` → forward to `direct_peers - {sender}`; `sha2` promoted from dev-dep to regular dep
- **Gate met (200 / 1k / 5k / 10k nodes, all local):** `revocation_propagates_to_all_200_nodes` in 2 s (diameter = 100 hops); `revocation_propagates_to_all_1000_nodes` (`#[ignore]`) in 30 s (diameter = 500, 162 MB vmmap Physical footprint on M1 16 GB); `revocation_propagates_to_all_5000_nodes` (`#[ignore]`) in 152 s (diameter = 2500, 837 MB Physical footprint); `revocation_propagates_to_all_10000_nodes` (`#[ignore]`) in 363 s (diameter = 5000, 1.7 GB Physical footprint, ~170 KB per node — per-node memory is flat across the 1k/5k/10k scaling because per-process overhead amortizes). Library-code paging at 10k registers as 715 MB swapped_out on ReadOnly regions but the writable working set stays resident; no thrash. `revocation_dedup_at_source` confirms `revocations_received_total == 1` on double-inject. L21's "EC2 c8g.4xlarge for 10k+" guidance was sized to sylvan's full multi-tier state — pure revocation-flood scope fits on a 16 GB M1 through 10k; do not generalise to other 10k workloads without re-measuring.

**3C — Admission-attested root election** ✅ (ADR-0061, this commit)
- `ElectionMode::V2AdmissionAttested` added to `election.rs`; `authorized_roots: HashSet<PubkeyThumbprint>` (L7-capped at 256) gates `RootAnnouncement` acceptance and self-election.
- Critical V2 guard in `handle_tick`: unauthorized nodes return `NoChange` instead of speculatively self-electing, which would reset the freshness timer and cause the authorized admin's announcement to be rejected as `WorseCandidate`.
- `NotAuthorizedRoot` rejection kind with L11 counter; `PeerDown` cleanup removes disconnected peers from `authorized_roots`.
- **Gate met:** `v2_admin_wins_over_sybil` — lex-MAX admin defeats 4 Sybil lex-min nodes; `v1_sybil_wins_lex_min` confirms V1 behavior unaffected; 4 new unit tests including regression guard for the `handle_tick` convergence bug.

**3D — Disaster Mode integrated path** ✅ (ADR-0062, this commit)
- `CachedSnapshot` (status-list buckets + Rekor STH) with 30-day validity window + `build_verifier()` that flips `MemorySTHCache` into disaster mode for QUIC VC verification.
- `DisasterModeConfig` (`admission-trust` feature-gated) carries pre-built verifier + optional `BatchSubmitter` for retroactive Rekor ingestion.
- `TreeRunner` gains `enter_disaster_mode` / `exit_disaster_mode` (unconditional) and `enter_disaster_mode_with_config` / `exit_disaster_mode_with_batch` (feature-gated). On `exit_disaster_mode_with_batch`, runner calls `BatchSubmitter::submit(envelope)` and bumps `retroactive_ingestions_completed`.
- QUIC `PeerEndpoint` trust mode switch deferred to Phase 3E (closed by ADR-0063).
- **Gate met:** 4 non-ignored tests pass; `seven_day_partition_and_24h_recovery` (#[ignore], FixedClock, 3-node ring) passes with `--ignored`; no spurious peer disconnections.

**3E — QUIC trust-mode wiring** ✅ (ADR-0063, this commit)
- `PeerEndpoint::trust_mode` now lives in an `Arc<arc_swap::ArcSwap<TrustMode>>` cell shared with `HybridCertVerifier`. `set_trust_mode` publishes lock-free; `vc_negotiate` reloads per call.
- `TreeRunner::attach_endpoint_trust_mode(Option<TrustModeHandle>)` lets the runner publish `TrustMode::Disaster {..}` to the endpoint on `enter_disaster_mode_with_config` and restore the captured prior mode on `exit_disaster_mode_with_batch` (and the unconditional `exit_disaster_mode`).
- Three new metrics: `endpoint_trust_mode_set_to_disaster_total`, `endpoint_trust_mode_restored_total`, `endpoint_trust_mode_switch_skipped_total` (L11: no-handle path is visible, not silent). Operator tripwire is `(set_to_disaster - restored) > 0`.
- Late-attach safety: a handle attached *after* `enter_*` exits without restoring the endpoint (a captured-free restore could demote a live `AdmissionGated`). Tested by `late_attach_does_not_overwrite_foreign_endpoint_mode` (L27).
- **Gate met:** 5 new integration tests pass under tokio; full `cargo test -p prudent-mesh --features admission-trust` clean (214 unit + 25+ integration, 0 failures); clippy clean; `no-default-features` clean; madsim lane unchanged (test gated `cfg(not(madsim))` because `quinn` uses syscalls madsim does not intercept).

**3F — AEM production integration** ✅ (ADR-0066 + ADR-0067)
- `ReconciliationEngine` + PinSketch/Negentropy reconcilers embedded in the production `TreeRunner`; dedicated third tick task at 30 s ± jitter; inter-peer frame tags `0x05` (`AemPinSketch`) / `0x06` (`AemNegentropy`).
- AEM-driven `disconnect_peer` cleans `direct_peers` **and** `authorized_roots` BEFORE the QUIC close (ADR-0066 §3 ordering invariant — preserves ADR-0061's reconnect-must-re-verify); `observe_peer_demerit` counter surface; shared `cleanup_after_peer_down` helper with `LOAD-BEARING-AEM-DISCONNECT-ORDERING` markers.
- Five new counters: `aem_ticks_elapsed`, `aem_peer_demerited`, `aem_peer_disconnected`, `aem_disconnect_close_failed`, + per-frame send/recv on the two AEM `FrameKind`s.
- **Gate met:** 10-node madsim convergence under `MADSIM_TEST_NUM=10 MADSIM_TEST_CHECK_DETERMINISM=1` (20 deterministic iterations); frames flow ring-wide, counters bump, L27 negatives hold. **Known limit (OPEN, §4.3):** reconciler diff extraction — frames flow + cycles complete but memberships are not yet merged through the reconcilers; `peer_table` still grows only via direct `PeerAdvertisement`.

**3-D — `prudent-meshd` production daemon** ✅ (ADR-0068 → ADR-0072)
- Turns the `prudent-mesh` library into an installable binary: TOML config + four PKCS#8 PEM key files + three CBOR trust artifacts (`feature = "daemon"`); `network_gid` read from the bootstrap list, not duplicated in TOML; explicit `data_plane = "kernel" | "disabled"` (no silent no-op fallback). SIGHUP = non-fatal sanity-check reload; UDS `stats` surface. (3-D.0/3-D.1/3-D.2 — ADR-0068)
- `run_runtime` production task graph: accept loop + bootstrap connect loop (≤32 concurrent, jittered retry) + per-peer inbound task + `TreeRunner`, over the `PeerDelivery` trait (ADR-0070) and dual-indexed `QuicPeerLinks` (thumbprint + IPv6); mTLS peer-identity recovery; ordered shutdown with a 5 s join budget. (3-D.3a — ADR-0069)
- TUN + forwarder: generic `run_runtime<T: TunDevice>` + `outbound_loop`; `peer_inbound_task` routes received Data frames Local→TUN / Forward→next-hop; binary opens a real `KernelTunDevice` at the L15 IPv6. Two-daemon bidirectional `ping6` works. (3-D.3b)
- Admission gate on the daemon path: `SiteRootPubkey` on-disk format (ADR-0071) + Site-root/member-VC/`Verifier` loaders; `TrustMode::AdmissionGated` wired into `PeerEndpoint::bind`; `vc_negotiate` runs post-handshake, **pre-PeerUp**, rejecting bad/revoked/wrong-scope VCs before registration; six per-variant `production_vc_negotiation_*` counters. (3-D.3c)
- **Gate met:** 17 daemon integration tests (`--features daemon,admission-trust,admission-bootstrap`) green incl. two-daemon admission e2e (good-VC connects + pings; wrong-scope VC rejected at the gate, clean named-code close, no registration). 15 `production_*` counters (L11/L28, one per failure mode). Daemon runtime is `#[cfg(not(madsim))]` by construction (internal-RNG nonce mint — see ADR-0072 / L18). **Completing the track surfaced that the `Rust` workflow had been red on `main` since 2026-05-22** behind feature-gated/cfg-gated code invisible to a default-feature local `cargo test` (L22, sharpened); repaired across PRs #1 + #2 (seven lane breakages + the clippy `--all-features` gap), `main` green at `bce724d`. Close-out: ADR-0072.
- **Follow-up (OPEN, issue #14) — production admission is stubbed.** `trust_anchors::build_trust_mode` builds the daemon `Verifier` with empty in-process status + STH stubs ("admits nothing in production yet"). That one stub is the shared blocker behind three otherwise-complete subsystems: the admission gate (3-D.3c), disaster-mode `CachedSnapshot` (3D / ADR-0062), and mid-session revocation eviction (ADR-0075, #11) — whose sweep **loop** is wired + tested end-to-end but whose **signal source** is dormant (`run_daemon` parks `revoked_tx`; no `RevocationPoller` drives it yet). Resolution: wire a real `StatusBucketProvider` + STH/Rekor inclusion (`prudent_admission::transparency`) into the daemon's `Verifier`, and a `RevocationPoller` (ADR-0024) driving `AdmissionContext::revoked_rx`. Tracked in the §4.3 follow-up table; issue #14 is the actionable handle.

## 8. Phase 4: Scale validation and v2

Per `PROTOCOLS.md §5.4`. v2 spec work begins **only after**: (a) v1 conformance vectors pass on both implementations, and (b) one external deployment reaches 100 active nodes for ≥30 days. v2 candidates:

- Threshold ML-DSA (admission) when standardised (NIST 2027–2029 estimate)
- DHT-based bootstrap (mesh routing)
- did:plc-style rotation log (admission)
- Nym integration (admission)
- MLS for group messaging (admission + applications)
- Outfox onion overlay if mesh-only sensitive flows become required

10k-node validation is open research; no v1 commitment, no v2 commitment, deferred until empirical evidence supports a target.

## 9. Testing strategy summary

| Layer | Tool | When | Cadence |
|-------|------|------|---------|
| Unit | `cargo test` | Per crate | Every commit |
| Integration | `cargo test` (full workspace) | Cross-crate | Every PR |
| Negative | Vector-driven (`conformance` crate) | Round-trip + stripping + replay | Every PR |
| Determinism | `RUSTFLAGS="--cfg madsim" cargo test` | Seed-driven sim | Every PR; failing seed → regression vector |
| Parallel scale | Tokio actor-sim | 100/1k/10k nodes | Per sub-phase exit gate |
| EC2 scale | `dev/ec2-benchmark-launch.sh` (adapted from sylvan) | 10k+ nodes, vmmap memory | Phase-2F + Phase-3 gates |
| Conformance gate | Rust + Go byte-equality | Every credential, every wire type | Pre-merge to main |
| Soak | 24-hour madsim + 7-day in-cluster | Phase exit only | Once per phase |

**Madsim seeds are first-class regression vectors.** When a madsim run fails, the seed and the schedule trace go into `spec/vectors/sim-regressions/SEED-{hex}.bincode` and the test is added to the deterministic suite. This is L18 in action: any bug found in stochastic scale runs becomes a deterministic test the next day.

## 10. Open research papers to download into `research/`

Pulling these locally so we can cite paragraph-level when ADRs reference them, and so the repo is self-contained for offline review. Suggested layout: `research/<short-id>/{paper.pdf, NOTES.md}`, with `NOTES.md` recording which sections of which spec each paper supports.

**Core mesh routing**
- Yggdrasil scaling study — CEUR-WS Vol-3790/paper10, 2024
- cjdns design notes (Caleb James DeLisle, 2011+)

**Set reconciliation**
- PinSketch / libminisketch — Wuille, Naumenko, Maxwell
- Erlay — BIP 330, Naumenko et al., CCS 2019
- Negentropy / RBSR — Hoffman, Nostr NIP-77 design notes

**Filters**
- Cuckoo Filter — Fan, Andersen, Kaminsky, Mitzenmacher, CoNEXT 2014

**Anonymity**
- Outfox — Rial, Piotrowska, Halpin, WPES 2025 (arXiv:2412.19937)
- Anonymity Trilemma — Das, Meiser, Mohammadi, Kate, S&P 2018
- Maybenot v2 design notes

**Identity / credentials**
- W3C VC Data Model 2.0
- W3C DID 1.1 (CR March 2026)
- W3C Bitstring Status List 2025
- OID4VCI v1.0 Final (OIDF, January 2025)
- Sigstore Rekor v2 GA docs + split-trust model

**Cryptography**
- FIPS 203 (ML-KEM)
- FIPS 204 (ML-DSA)
- RFC 8032 (Ed25519), RFC 7748 (X25519), RFC 8439 (ChaCha20-Poly1305)
- draft-ietf-tls-ecdhe-mlkem-04
- draft-ietf-pquip-hybrid-signature-spectrums
- draft-ietf-cose-dilithium, draft-ietf-cose-kyber (track for IANA allocation cutover)

**Time, addressing, transport**
- draft-ietf-ntp-roughtime-19
- RFC 4193, RFC 3972, RFC 7343
- RFC 9000 (QUIC), RFC 9221 (QUIC datagrams), RFC 9420 (MLS)
- RFC 9200 (ACE-OAuth), RFC 9596 (CWT-VC)

**Anti-pattern reference (do not implement)**
- Stainton 2023 KEM-Sphinx — for the explicit "do not do this" reference

## 11. Risks and gates

| Risk | Mitigation | Gate |
|------|------------|------|
| Negentropy from-spec build needs byte-equality vs Hoyte's C++ reference | Conformance vectors pinned to a specific reference commit; spot-check against `yukibtc/rust-negentropy` for tricky bucket-split + frame-coalescing cases. See `NEGENTROPY.md`. | 2D exit |
| OID4VCI CWT-VC adoption in mainstream wallets is partial | Ship a reference wallet alongside admission | 1B exit |
| Yggdrasil's ~750-node ceiling caps routing scale | v1 100-node target is conservative; 1k is v2 stretch | 2F exit |
| 10k-node sims overflow M1 working set | Adopt sylvan's EC2 c8g.4xlarge workflow from day one (L21) | 2F gate |
| Per-fixture parallel-index trap in sims | Audit sim-side complexity before scale runs (L19) | Every scale-run PR |
| Rekor v2 federation operations are not turnkey | Treat federation Rekor governance as v1.5 scope; v1 uses split-trust per-Site logs | 1D exit |
| Cutover when IANA COSE PQ codepoints land | `PROTOCOLS.md §8` is the migration playbook; hybrid algorithm advertisement at hello-time (L16) gives an evolution path | v1.1 release |
| Two-implementation byte-equality slows velocity | Conformance harness from Phase 0; vectors authored alongside CDDL, not after | Phase 0 exit |
| Madsim semantic divergence from tokio | CI runs both lanes per PR; semantic-divergence failures are blockers | Continuous |

## 12. What this roadmap does not commit

- **A specific deployment partner.** That is a separate conversation and out of scope for the implementation plan.
- **A commercial business model.** The roadmap is an open-source contribution plan; commercial offerings (managed federation Rekor, hosted Site-as-a-Service, on-call disaster-mode support) are downstream and outside this document.
- **v2 timing.** v2 begins after v1 conformance + 30-day external deployment. Calendar is empirical, not pre-scheduled.
- **LoRa native routing.** Reached via gateways. Not in plan.
- **Anonymity overlay.** Use Tor or Nym carried as applications. Not in plan.

## 13. Bottom line

Three documents define the protocol surface; this roadmap defines how to build it. The cryptographic risk is bounded (we substitute transparency for threshold-PQ until threshold ML-DSA standardises). The novel surface is concentrated in the admission layer; the routing layer is "Yggdrasil with conformance discipline." The testing strategy is anchored on madsim determinism and locked byte-exact vectors, with one external Go implementation as the cross-stack canary. Phase advancement is gated on the exit criteria enumerated per phase — not on calendar — and the order of phases (foundations before admission before mesh before integration) is normative.
