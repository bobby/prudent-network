# ADR-0030 — Phase 1D.0 credential conformance vectors + Go-impl deferral

**Transparency receipt/leaf convention: Superseded by [ADR-0091](ADR-0091-content-bound-private-transparency.md).** Historical embedded-proof/UUID claims below are not the current protocol.

**Status:** Accepted
**Date:** 2026-05-20
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0005 (codec::cose + COSE vectors pattern), ADR-0006 (`prudent-conformance` crate), ADR-0011 (credentials wire types), ADR-0014 (decode-time L15 thumbprint enforcement); ROADMAP §5.1 Phase 1D gate; lessons **L1**, **L2**, **L4**, **L5**, **L6**, **L7**, **L8**, **L12**, **L15**

## Context

`ROADMAP §5.1` Phase 1D gate: "two-implementation byte-equality on every credential type; one external deployment runs the stack for 30 days; first public draft of `ADMISSION.md` published."

Phase 1A–1C landed every credential wire type (`MemberVC`, `XSiteTC`, `FederationGroup`, `CapabilityDelta`, `Rac`, `OfflineCredentialOffer`) plus the corresponding CDDL schemas. The byte-equality gate needs a locked corpus of fixtures, generated through the production `encode_to_envelope` API, that any second implementation can re-derive against.

The existing COSE corpus (Phase 0.F, ADR-0005) established the pattern: a per-category generator binary in the owning crate, fixtures under `spec/vectors/<category>/{positive,negative}/`, named `pub const` paths in `crates/prudent-conformance::vectors`, and a typed integration suite that asserts byte-equality + discriminated rejections. Phase 1D.0 extends that pattern to the credential layer.

## Decision

### 1. Credentials corpus layout under `spec/vectors/credentials/{positive,negative}/`

Per-category subdir mirroring `spec/vectors/cose/{positive,negative}/`. Filenames carry the typed family + index: `member-vc-001.cbor` … `member-vc-010.cbor`, `x-site-tc-001.cbor` … `x-site-tc-010.cbor`, etc. Negative vectors carry an explicit scenario tag in the filename (`stripping-cose-sign1-member-001.cbor`, `expired-temporal-fg-001.cbor`).

### 2. Generator at `crates/prudent-core/examples/gen-credential-vectors.rs`

Mirror the `gen-cose-vectors.rs` pattern: one binary, pinned seeds + timestamps + IDs as `const`, round-trip through the production `encode_to_envelope` API (L12). All inputs deterministic — re-running on a clean tree produces byte-identical files. Determinism is verified by hashing the corpus twice and asserting equality (smoke during development, not a CI test).

### 3. Forty positive + six negative vectors across six wire types

Counts:

- `MemberVC` — 10 positive (varying issuer Site, scope cardinality, timestamps, status-list bucket index, merkle path length)
- `XSiteTC` — 10 positive (rotating through three issuer Sites, varying recognised scopes + subject Sites)
- `FederationGroup` — 5 positive (varying member counts, unified scope sizes)
- `CapabilityDelta` — 5 positive (varying added/removed scope shapes)
- `Rac` — 5 positive (short-validity, varying issued_at offsets)
- `OfflineCredentialOffer` — 5 positive (embedding `member-vc-001` as the carried credential; varying expiries)

Negatives:

- `stripping-cose-sign1-member-001.cbor`, `stripping-cose-sign1-xsite-001.cbor` — **L4** envelope-level COSE_Sign → COSE_Sign1 stripping; envelope decode rejects with `EnvelopeError::WrongSignatureCount(1)`
- `thumbprint-mismatch-member-001.cbor` — **L15** at-decode enforcement: `subject_pubkey_thumbprint != SHA-256(subject_keys)`; decode rejects with `CredentialError::L15ThumbprintMismatch` (per ADR-0014)
- `expired-temporal-member-001.cbor`, `expired-temporal-fg-001.cbor` — well-formed envelopes carrying `valid_until` in the past; the decode path accepts them and the verifier-level temporal gate is the rejection point. These are vectors the Phase 1D.1+ verifier work consumes as inputs to the L11 surface
- `chain-break-xsite-001.cbor` — **L8** subset-violation fixture (`recognised_capabilities` includes a scope outside the issuer's own parent set); decode is permissive, the `verifier::chain` walker is the rejection point

### 4. Test harness re-uses the existing `prudent-conformance` pattern

New integration test at `crates/prudent-conformance/tests/credential_vectors.rs`. Each typed family gets one `#[test]` that walks its `_ALL` const, asserting:

1. Envelope decode succeeds.
2. Envelope re-encode is byte-identical to the locked file (**L5**).
3. Typed-credential decode succeeds.
4. Typed-credential `encode_payload()` re-emits the envelope's `payload` bytes byte-identically (**L1** + **L2** typed-layer canonicality).
5. dCBOR canonicality oracle on the bytes (**L2**).
6. Issuer-side signature verifies against the seed-derived pubkey (closes the full encode → decode → verify loop).

Negative vectors get individual `#[test]` fns that assert specific discriminated rejection variants (not just `is_err()` — see the L4 trap in ADR-0005 §"Negative consequences").

### 5. Issuer key resolution: three pinned seeds → three issuer DIDs

The generator uses three pinned seeds (`SEED_ISSUER_A/B/C` → `did:web:site-{a,b,c}.example`) plus a federation-admin seed. The test side mirrors those constants as a small map (`issuer_pubkeys_for(&DidUri) → (ed25519_pk, mldsa44_pk_bytes)`). This avoids embedding pubkey bytes in vectors and keeps the harness self-contained: any deviation in the four-keygen pipeline (`derive_keyset_from_seed`) immediately surfaces as a signature-verify failure.

### 6. Go reference implementation deferred to Phase 1E

ROADMAP §5.1 Phase 1D gate lists "two-implementation byte-equality on every credential type." No `reference-impl-go/` exists yet, and building it is months of work (dCBOR-go + COSE-go + ml-dsa + ml-kem + the six credential types + the issuer + the verifier).

**Decision:** the Rust side of Phase 1D ships cleanly; the Go track becomes Phase 1E. The Phase 1D close-out (1D.6) publishes the design specs as **`ADMISSION.md` v0.9** rather than v1.0 — explicit marker that the two-impl gate hasn't fired yet. The Go work in Phase 1E reads from the same `spec/vectors/credentials/` corpus this ADR locks in, so the Phase 1D vectors directly accelerate Phase 1E delivery.

This is a scope deferral, NOT a discipline waiver. The corpus locked in this ADR is the input the eventual Go gate verifies against; the byte-equality discipline is preserved verbatim.

## Consequences

**Positive:**

- Phase 1D.1+ sub-batches (issuer flows, push/pull discovery, snapshot signing, metrics) have a fixed corpus to assert against. Adding a new field to `MemberVC` will fail the byte-identity check in `credential_vectors.rs` unless the generator is re-run and the new bytes diff-reviewed — exactly the L5 + L1 lock-in pattern that worked for the COSE corpus.
- The `verifier::chain` (Phase 1A) and `verifier::federation` (Phase 1B) modules can now consume the negative `chain-break-xsite-001.cbor` fixture in their own tests without hand-constructing a fixture inline.
- A single round-trip per family covers most of the L1 + L2 + L5 discipline. The remaining per-credential nuances (L4 stripping, L15 thumbprint, L8 chain-break) get one explicit negative each.

**Negative:**

- Phase 1D closes with ROADMAP §5.1's stated gate partially met: the Rust two-impl claim is unsupported until Phase 1E ships. The ROADMAP gate text is amended in the Phase 1D.6 close-out to record this split.
- Re-running the generator on a future schema bump will rewrite all 46 files; the L5 review burden is "diff every byte change" rather than per-fixture. This is intrinsic to the locked-corpus pattern and is the price for catching drift.
- Issuer seed table duplication between generator and test: if `SEED_ISSUER_A` changes in the generator without the test mirror updating, the signature-verify step fails on every member-vc fixture. The fail-loudly behaviour is the right escalation but adds a touch of cross-file coupling. Mitigated by the constants being trivially greppable in both files.

**Residual risk — chain-break fixture only locked at the encoding layer.** The Phase 1A `verifier::chain` walker is exercised by hand-built fixtures inside `chain.rs`'s own test module. The `chain-break-xsite-001.cbor` vector this ADR adds is a separate input the Phase 1D.3 push/pull-discovery work will pipe through the verifier; until then, the negative-vector test only asserts the wire-format shape carries the overreach scope. The end-to-end L8 assertion against the locked vector lands in 1D.3.

## Addendum (Phase 1D.0–1D.2 review follow-up)

This ADR was originally landed without flagging that the corpus locks in the pre-existing cross-credential L25 domain-separation gap shared by `MemberVC`, `XSiteTC`, `FederationGroup`, and `CapabilityDelta` (see ADR-0031 §"Open issues" and ADR-0032 §4). The Phase 1D.0–1D.2 code review surfaced this as a `feedback_no_security_rule_relitigation` violation — the gap was acknowledged but shipped unilaterally rather than escalated to the user.

The remediation landed in **ADR-0033**: four `<credential>_signing_input` helpers were added to `prudent-core`, the four issuers + the verifier-side `verify_hybrid_44` callers were migrated, and **this corpus was re-spun** in the same commit. The corpus shape (filenames, fixture counts, generator structure) is unchanged from the original 1D.0 landing — only the signature bytes change, since `sign_hybrid_44` now signs the L25 domain-separated 32-byte digest rather than the bare canonical payload. RAC fixtures are unchanged (RAC is not in the ADR-0033 scope; see ADR-0033 §"Scope").

Additional review notes deferred to follow-up sub-phases (NOT shipped in this ADR's respin):

- **Ed25519Envelope-shape negative coverage.** The review noted that RAC + OfflineCredentialOffer have no negative vectors; `MemberVC` + `XSiteTC` cover the `HybridEnvelope44` envelope-shape negatives via the two stripping fixtures, but the `Ed25519Envelope` shape is uncovered. Adding a `wrong-alg-rac-001.cbor` (or similar) is queued for a future review-followup sub-batch.
- **Shared issuer-seed table between generator + test harness.** Currently `SEED_ISSUER_A/B/C` are duplicated; drift between them surfaces loudly as a signature-verify failure on every fixture. A `pub const` in a `prudent-conformance::seeds` module would deduplicate without changing behaviour. Cosmetic; queued.

## Alternatives considered

- **JSON sidecar files describing expected outcomes** — proposed in the planning round. Rejected: the existing `codec_vectors.rs` pattern uses typed `matches!(err, EnvelopeError::WrongSignatureCount(1))` assertions, which catch the wrong-variant trap more sharply than dynamic dispatch through a sidecar. Adding sidecars would re-implement type checking at runtime.
- **One `#[test]` per fixture** — would push the test count from 12 → 46. The walked-`_ALL`-array pattern preserves per-failure diagnostics (the panic message includes the failing vector path) without the boilerplate explosion.
- **Vector counts: 5 each instead of 10/10/5/5/5/5** — would match COSE corpus density (5 positives). Plan locked in higher counts for `MemberVC` and `XSiteTC` because those two types carry the L15 thumbprint binding and the L8 chain walk, both of which need broader fixture coverage than the simpler typed families.
- **Generator binary inside `prudent-conformance/` instead of `prudent-core/examples/`** — rejected for parity with `gen-cose-vectors.rs`. Owning crate hosts its own generator; `prudent-conformance` hosts the loader + harness.

## Implementation notes

- Generator: `crates/prudent-core/examples/gen-credential-vectors.rs` (~600 LoC, runs `cargo run --example gen-credential-vectors -p prudent-core`)
- Corpus: `spec/vectors/credentials/positive/` (40 files) + `spec/vectors/credentials/negative/` (6 files)
- Named paths: `crates/prudent-conformance/src/vectors.rs` — `CRED_POSITIVE_*` and `CRED_NEGATIVE_*` consts plus `CRED_POSITIVE_*_ALL` arrays
- Test: `crates/prudent-conformance/tests/credential_vectors.rs` (12 tests)
- Determinism: re-running the generator on a clean tree leaves `git status` clean. Confirmed via shasum diff during development

The Phase 1D close-out ADR (eventually 1D.6) amends ROADMAP §5.1 Phase 1D's gate text to: "two-implementation byte-equality on every credential type — Rust side locked at Phase 1D.0 per ADR-0030; Go side deferred to Phase 1E."

## References

- ADR-0005 — `codec::cose` + the COSE corpus pattern this ADR mirrors
- ADR-0006 — `prudent-conformance` crate scaffolding
- ADR-0011 — Credentials wire types
- ADR-0014 — Phase 1A review follow-ups, including decode-time L15 enforcement
- `crates/prudent-core/examples/gen-cose-vectors.rs` — pattern reference for the credentials generator
- `crates/prudent-conformance/tests/codec_vectors.rs` — pattern reference for the credentials test
