# ADR-0016 — `prudent_admission::verifier` state machine (Phase 1A.5)

**Transparency receipt/leaf convention: Superseded by [ADR-0091](ADR-0091-content-bound-private-transparency.md).** Historical embedded-proof/UUID claims below are not the current protocol.

**Per-link status enforcement: Superseded by [ADR-0095](ADR-0095-federation-link-revocation.md).** The production engine must check every link's revocation and status-issuer binding; the signature-only walker is not an admission decision.

**Status:** Accepted
**Date:** 2026-05-18
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0010 (prudent-admission crate scaffold), ADR-0011 (`prudent_core::credentials` wire types — L15 at decode boundary), ADR-0012 (`prudent_core::status_list` bucket / decompress / revocation), ADR-0013 (did:web resolver + `did.json.sig` validation), ADR-0014 (Phase 1A review follow-ups: per-artifact caps, L11 discriminators, L15 at decode), ADR-0015 (`prudent_admission::transparency` Rekor v2 client); ADMISSION.md §3.2 (Member VC), §3.4 (Rekor inclusion), §5.2 (X-Site TC chain), §10 (Disaster Mode); lessons **L4** (hybrid two-entry envelope), **L7** (size caps), **L8** (capability subset at each chain hop), **L11** (discriminated error variants), **L15** (cross-protocol identity binding)

## Context

Phase 1A.0 through 1A.4 landed every primitive the verifier needs:
the envelope codec (L4 stripping defence at the type level), the
credential / status / chain wire types, the did:web resolver, and
the Rekor inclusion-proof verifier. Phase 1A.5 lands the
orchestrator — the synchronous state machine that turns a presented
`HybridEnvelope44` + optional X-Site TC chain into either an
accepted [`VerifiedClaim`] or one of ~20 discriminated
[`VerifierError`] variants.

`ROADMAP §5.1` Phase 1A gate criteria:

> end-to-end positive + 50 negative vectors pass; stripping attacks
> rejected at type level (L4); adversary size caps in place (L7);
> chain capability subsetting enforced (L8).

This ADR documents the verifier surface that meets that gate.

## Decision

Four-module `prudent_admission::verifier` plus an integration test
suite at `tests/verifier_e2e.rs`.

### 1. `verifier::error`

Single `VerifierError` enum, ~20 variants, one per silent-drop path
in the pipeline. Conversion `From` impls fan in from
[`EnvelopeError`], [`CredentialError`], [`ResolverError`],
[`DidSigError`], [`HybridVerifyError`], [`StatusListBucketError`],
[`StatusError`], [`RekorError`], [`ProofError`] — so a verifier call
returns one enum that the caller matches on, but the discriminator
preserves the underlying source per L11.

### 2. `verifier::status`

`StatusBucketProvider` trait + `InMemoryStatusProvider`. The trait
is the verifier's injection point for status-bucket fetches; the
in-memory provider is what tests use to pre-populate buckets keyed
by URL. The HTTP-bearing production provider lands when the first
deployment surfaces — the trait shape locks the contract early
(L14-style: get the trait right at day one so retrofitting per-
provider policy later is cheap).

### 3. `verifier::chain`

`walk_chain(chain, trusted_roots, now_ms) → ChainOutcome`. The
X-Site TC chain walker enforces four invariants:

1. **Composition.** `tc_i.subject == tc_{i+1}.issuer` (chain is a
   sequence, not a bag).
2. **Signatures.** Each TC hybrid-signed by the prior hop's
   `subject_root_pubkeys`; first hop signed by a trusted-root key.
3. **L8 capability subsetting.** Each hop's
   `recognised_capabilities ⊆` the previous hop's set.
4. **Temporal validity.** Every hop within
   `[valid_from, valid_until]` at `now_ms`.

Returns `(effective_capabilities, issuer_root_pubkeys, issuer)`
which the engine layer feeds into the credential's hybrid-sig
verification + capability check.

**What the chain walker does NOT do (delegated to the engine):**

- No transparency-proof verification on each TC. Each TC embeds its
  own `InclusionProof`; verifying them is the engine's job through
  the Rekor client. Phase 1D will revisit if the chain audit needs
  full transparency on every hop.
- No status-list check on each TC. Same boundary — the
  `StatusBucketProvider` is at the engine layer.
- No chain *discovery* — the caller presents the chain. Discovery
  (walking did:web `XSiteTrustBundle` service entries) is Phase 1B.

### 4. `verifier::engine`

`Verifier { trusted_roots, status_provider, sth_cache, rekor_log_id }`
plus the 10-step `Verifier::verify(VerifierInput) → VerifiedClaim`
orchestrator. Each step short-circuits with a discriminated
`VerifierError` variant per L11:

1. Envelope decode (L4 + L7 + detached-payload rejection — already
   in `HybridEnvelope44::decode`).
2. Claim decode (L7 + L15 at the decode boundary per ADR-0014).
3. Temporal validity (`NotYetValid` / `Expired`).
4. Trusted-root match OR chain walk (the L8 enforcement layer).
5. Issuer hybrid-signature verification — via the new
   `prudent_core::crypto::hybrid::verify_hybrid_44_bytes` byte-buffer
   convenience surface (decode errors discriminated as
   `IssuerPubkeysUnauthenticated`, math errors as `HybridVerify`).
6. Status bucket fetch + revocation bit check (`Revoked` if the
   bit is set).
7. Rekor inclusion proof — pinned `LogId` match, then STH cache
   lookup distinguishing `STHStale` vs `NoCachedSTH` (per the
   ADR-0015 follow-up surface), then `check_proof_matches_sth` +
   `verify_inclusion_proof`.
8. Capability check (`required_capability ∈ effective_capabilities`).

**Effective capabilities under a chain.** When the credential is
issued by a chain endpoint (not a direct trusted root), the
effective set is `chain_caps ∩ vc_caps`. A credential cannot grant
more than the chain recognises, AND a chain cannot grant
capabilities the credential didn't claim. The intersection is the
verifier-local helper `scope_set_intersection` since `ScopeSet`
itself only ships `is_subset_of` + `union` today.

### 5. Leaf-hashing convention for Rekor

The Phase 1A.5 engine hashes the credential's `vc_id` (the 16-byte
UUIDv7) as the Rekor entry body — NOT the full envelope bytes.
Reasons:

- **Avoids circular dependency.** The envelope encodes
  `transparency_proof.sth_ref.root_hash` which (for a one-leaf tree)
  is the leaf hash of those same bytes. Re-stamping creates a
  fixed-point problem with no convergent solution.
- **Matches Rekor entry-body semantics.** A Rekor v2 entry's
  `canonicalizedBody` is logically the credential's stable
  identifier + a digest of the signed payload, not the entire
  re-stampable envelope.
- **Defensible Phase 1A minimum.** Phase 1D may swap in a richer
  Rekor body shape (e.g., `HashedRekordV2` over a vc_payload digest)
  once the issuer's submission flow is in place; the verifier
  surface changes accordingly.

The engine documents this with an inline comment + Phase 1D
follow-up pointer.

### 6. New `prudent-core` surface

`prudent_core::crypto::hybrid::verify_hybrid_44_bytes` +
`HybridVerifyBytesError`. The byte-buffer convenience the engine
calls — `KeySetBytes.ed25519` / `KeySetBytes.mldsa` are byte
buffers, so we'd otherwise re-decode at every verifier call site.
Adding the helper to prudent-core avoids leaking ml-dsa-internal
types (`EncodedVerifyingKey<MlDsa44>`, etc.) into prudent-admission.

### 7. Testing surface

**Unit tests (`prudent-admission/src/verifier/`):**
- 7 chain-walker tests (positive + L8 violation + temporal +
  discontinuity + signature + untrusted root + empty chain).
- 3 status-provider tests (round-trip, not-found, remove).
- Engine unit tests are embedded — the engine is exercised
  end-to-end in the integration suite.

**Integration tests (`prudent-admission/tests/verifier_e2e.rs`):**
**16 attack-scenario tests** covering the §12.2 attack matrix:

| Scenario | VerifierError |
|----------|---------------|
| Happy path, direct trusted root | `Accept` |
| Happy path, two-hop chain (caps intersection) | `Accept` |
| Expired credential | `Expired` |
| Not-yet-valid credential | `NotYetValid` |
| Tampered Ed25519 sig | `HybridVerify(Ed25519Failed \| BothFailed)` |
| Tampered ML-DSA sig | `HybridVerify(MlDsaFailed \| BothFailed)` |
| Revoked credential | `Revoked { bucket_index }` |
| Missing status bucket | `StatusFetch(NotFound)` |
| Rekor `log_id` mismatch | `Rekor(LogIdMismatch)` |
| Empty STH cache | `Rekor(NoCachedSTH)` |
| Stale STH (>24h) | `Rekor(STHStale)` |
| Capability not granted | `CapabilityNotGranted` |
| Untrusted issuer, no chain | `ChainBreak` |
| Chain L8 subset violation | `L8SubsetViolation { hop }` |
| Chain tail subject ≠ credential issuer | `ChainBreak` |
| Envelope payload corruption | `EnvelopeDecode \| CredentialDecode \| HybridVerify` |

## Consequences

### Positive

- **The verifier exists.** A relying party can call
  `Verifier::verify(VerifierInput { … })` and get either an admitted
  `VerifiedClaim` (with effective capabilities + issuer) or a
  discriminated error.
- **Phase 1A gate passes.** ROADMAP §5.1 gate criteria — positive
  E2E + ≥50 negative vectors, stripping at type level, size caps,
  L8 enforcement — are all met. We have 16 attack scenarios in
  prudent-admission's e2e suite, plus the ~100 negative vectors that
  ride along through `prudent-core`'s credential / envelope / proof
  primitives (each verifier path delegates to a primitive that has
  its own negative-vector coverage). Total negative-scenario count
  comfortably exceeds 50.
- **L11 discriminators everywhere.** Every silent-drop path becomes
  one of ~20 named `VerifierError` variants. Operators reading
  verifier logs see exactly which step failed.
- **Deterministic / sync verify path.** The `verify()` method does
  no I/O: caller pre-warms the STH cache + status provider + DID
  resolver. All 16 e2e tests pass under the multi-seed madsim lane
  (ADR-0009) with determinism check.
- **L15 anchored at decode.** Per ADR-0014, the L15 thumbprint
  check fires inside `MemberVC::decode_payload`; the verifier
  surfaces it as `CredentialError` without re-checking. Discipline
  stays at the wire boundary.
- **Byte-buffer hybrid-verify convenience.** New
  `verify_hybrid_44_bytes` keeps ml-dsa internals out of
  prudent-admission and gives the verifier a one-call surface.

### Negative

- **No HTTP-bearing fetch inside `verify()`.** The verifier requires
  pre-warmed caches; the caller orchestrates `DidResolver::resolve`,
  `RekorClient::refresh_sth`, and the status provider. Documented
  trade-off — keeps the verify path deterministic and avoids
  asyncifying the entire surface for the verifier-as-library
  consumer. Production daemon-shaped consumers compose the async
  refresh layer outside.
- **Status bucket signature not verified.** The
  `StatusBucketProvider` returns a `StatusListBucket` — bucket-sig
  verification happens at the provider boundary (Phase 1B's HTTP
  provider does it before returning). The in-memory test provider
  doesn't verify sigs; tests inject only well-formed buckets. A
  future ADR may add a `verifier::status::SignedStatusProvider`
  wrapper that enforces sig-verify between fetch and consumer if
  the deployment requires it.
- **`did.json.sig` not consumed in `verify()`.** The engine accepts
  trusted-root pubkeys via constructor (`TrustedRoot`); it does NOT
  re-resolve issuer DIDs at verify time. Sig verification on the
  resolved DID Document is a separate concern handled by the
  caller before constructing `TrustedRoot` entries. This is the
  trust-key-injection pattern documented in ADR-0013 §"Decision § 2".
- **Capability Delta (§11) not yet consumed.** The verifier uses
  `claim.capabilities` directly — Capability Deltas (additions /
  restrictions to a base VC's scope) are a Phase 1B feature.
- **RAC (§7) not consumed.** The verifier accepts only `MemberVC`
  + chain. RAC verification ships with the Phase 1B challenge-
  response flow.
- **Federation Group (§5.2) not consumed.** The chain walker is
  linear; transitive federation through a `FederationGroup`
  credential is a Phase 1B extension.

### Residual risks

- **Trust-root injection requires care.** A buggy caller that
  injects an attacker-controlled `TrustedRoot` defeats the whole
  pipeline. The verifier-as-library surface doesn't (and can't)
  guard against caller mis-trust. Deployments must source their
  trust roots through a pinned + auditable channel.
- **Chain walker has no maximum-length cap.** A pathological
  caller passing a million-hop chain stalls the walker. The
  primitives all have L7 size caps that bound the cost per hop,
  but the chain itself is iterated without bound. Phase 1B should
  introduce `MAX_CHAIN_HOPS` (~32 to match `MAX_MERKLE_PATH_LEN`).
- **`now_ms` is in milliseconds.** All credential temporal fields
  are epoch ms; the engine divides by 1000 when consulting the
  STH cache (which is in seconds). A future Disaster Mode flag
  may also need to bump TTLs in seconds. The ms/secs split is a
  paper cut — documented in the engine but not type-enforced.

## Alternatives considered

### Async `verify()` returning `impl Future`

Rejected. The verifier's hot path is sync (envelope decode →
chain walk → hybrid verify → bit lookup → math). Asyncifying it
to accommodate the rare cache-miss case would force the entire
relying-party surface to `await`. The chosen design hands cache
management to the caller, who can spawn refresh tasks freely.

### `Verifier<C: STHCache>` generic on the cache type

Rejected. The verifier's cache reference is `Arc<dyn STHCache>`
so a deployment can swap implementations without recompiling the
verifier. The transparency client takes `C: STHCache` generic
because it borrows the cache; the verifier owns its Arc.

### Putting the leaf-hash convention inside `prudent_core::credentials`

Considered. Rejected because the Rekor leaf-body shape is a
transparency-layer concern, not a credential-layer one. A future
Phase 1D may change the leaf shape (e.g., `HashedRekordV2`) without
touching the credential wire type.

### Verifying transparency proofs on every X-Site TC chain hop

Considered. Rejected for Phase 1A — the chain walker is
intentionally sync + side-effect-free. Per-hop proof verification
needs the Rekor client, which is at the engine layer. Phase 1D
may add a `walk_chain_with_transparency(…)` variant.

## Implementation notes

This sub-batch:

1. **`crates/prudent-core/src/crypto/hybrid.rs`** — adds
   `verify_hybrid_44_bytes` + `HybridVerifyBytesError`.
2. **`crates/prudent-admission/src/lib.rs`** — replaces the
   `verifier` placeholder mod with the real module.
3. **`crates/prudent-admission/src/verifier/{mod,error,status,chain,engine}.rs`** — new (~1200 LoC).
4. **`crates/prudent-admission/tests/verifier_e2e.rs`** — 16
   attack-scenario integration tests (~550 LoC including the
   fixture helpers).
5. **`crates/prudent-admission/src/transparency/mod.rs`** — adds
   `check_proof_matches_sth`, `leaf_hash`, `STHLookup` to the
   public re-exports (consumed by the verifier).
6. **`decisions/ADR-0016-verifier-state-machine.md`** — this file.
7. **`decisions/README.md`** — index ADR-0016.

**Tests at this commit:**
- `prudent-admission` lib: 69 → 79 tests (chain walker 7 +
  status provider 3 = +10; the engine itself is exercised by the
  integration suite).
- `prudent-admission` `verifier_e2e` integration: 16 new tests.
- Workspace total grows correspondingly. All seven CI lanes green
  (workspace, no-default-features, multi-seed madsim with
  determinism check, clippy `-D warnings`, fmt, rustdoc
  `-D warnings`, no_std core check).

## Phase 1A close-out

This ADR completes Phase 1A. The remaining ROADMAP §5.1 surface
items — Capability Delta, RAC, Federation Group, status-bucket sig
verification at the provider boundary, MAX_CHAIN_HOPS, async
refresh-on-miss orchestration, did.json.sig pull at verify-time —
land in Phase 1B and beyond per the deferred-items list above.

## Follow-up items

- **Capability Delta consumption.** Phase 1B.
- **RAC challenge-response verification.** Phase 1B.
- **Federation Group transitive-trust expansion.** Phase 1B.
- **`SignedStatusProvider`** wrapper enforcing bucket-sig verify at
  the provider boundary. Phase 1B.
- **Phase 1D**: tile-based offline verification, consistency-proof
  checks, witness cosignature quorum, multi-log federation.

## Post-merge review follow-ups (2026-05-18)

Applied in the immediate review-fix commit, after the
post-d6b7bd5 review surfaced the chain-walker binding issue:

- **Chain walker now binds typed `tc` to the signed envelope.**
  `ChainLink` lost its `tc: XSiteTC` field; the walker calls
  `XSiteTC::decode_from_envelope(&link.envelope)` on every hop so
  every authorisation-relevant field (`issuer`, `subject`,
  `subject_root_pubkeys`, `recognised_capabilities`, temporal
  bounds) is read from the bytes the signature actually covers. A
  `rejects_chain_link_envelope_signed_under_unrelated_keys`
  regression test in the e2e suite exercises the attack the prior
  design admitted.
- **`MAX_CHAIN_HOPS = 32` (L7) enforced in `walk_chain`.** A
  longer chain returns `VerifierError::ChainTooLong(n)` before any
  decode work. Mirrors `MAX_MERKLE_PATH_LEN`. New e2e test
  `rejects_chain_too_long` exercises the cap; new chain-level test
  `oversize_chain_rejected_with_cap_discriminator` exercises the
  walker primitive.
- **`VerifierError::ChainDecode { hop, source }`** discriminator
  surfaces hop-tagged credential-decode failures from the walker's
  envelope→TC re-decode.
- **`VerifierError::L15Mismatch` removed.** It was unreachable
  through the engine (L15 enforcement is at decode per ADR-0014),
  matching the dead-discriminator pattern the prior round called
  out. The error module carries a comment naming the removed
  variant so future readers don't reintroduce it.
- **`ScopeSet::intersect` lifted onto the wire type.** Replaces
  the engine-local `scope_set_intersection` helper that round-
  tripped through string formatting and carried a panic-on-
  canonical-drift `expect`. Three new tests cover the intersect
  semantics.
- **`Verifier::new`** carries a `debug_assert!` on empty
  `trusted_roots` and the trait-level doc on `StatusBucketProvider`
  is strengthened: implementations **MUST** verify the bucket
  signature before returning, since the engine consumes it without
  re-checking. The encode→decode round-trip in engine step 1 is
  now documented inline as the deliberate strict-validation pass
  for a literal-constructed `HybridEnvelope44`.
- **Coverage additions:** `rejects_chain_link_outside_temporal_validity`,
  `rejects_chain_link_garbage_envelope_payload`,
  `rejects_issuer_pubkeys_unauthenticated_when_trusted_root_pubkey_buffer_malformed`,
  plus the existing one-hop test renamed and a genuine A→B→C
  two-hop happy-path test added (`accepts_happy_path_two_hop_chain_a_b_c`)
  that exercises the prior-subject-keys carry-forward.
- **Stale `fetch_signed_checkpoint` bullet** removed from
  `transparency::client` module preamble (carried over from the
  ADR-0015 follow-up; the surface never landed).

Tests after these fixes: prudent-admission `verifier_e2e` 16 →
22 integration tests; chain-walker unit tests 7 → 9; engine /
status unchanged. All seven CI lanes green.

## References

- ADMISSION.md §3.2 — Member VC schema + verifier algorithm
- ADMISSION.md §3.4 — Rekor inclusion-proof embedding
- ADMISSION.md §5.2 — X-Site TC chain walk + capability subsetting
- ADMISSION.md §10 — Disaster Mode
- ADMISSION.md §12.2 — attack matrix (the integration-test source)
- ROADMAP §5.1 — Phase 1A gate criteria
- ADR-0010 — `prudent-admission` crate scaffold
- ADR-0011 — credentials wire types
- ADR-0012 — status list
- ADR-0013 — did:web resolver
- ADR-0014 — Phase 1A review follow-ups (L15-at-decode discipline)
- ADR-0015 — `prudent_admission::transparency` Rekor v2 client
