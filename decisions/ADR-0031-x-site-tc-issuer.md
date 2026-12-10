# ADR-0031 — X-Site TC issuer (Phase 1D.1)

**Transparency receipt/leaf convention: Superseded by [ADR-0091](ADR-0091-content-bound-private-transparency.md).** Historical embedded-proof/UUID claims below are not the current protocol.

**Status:** Accepted
**Date:** 2026-05-20
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0011 (credentials wire types — XSiteTC wire shape), ADR-0014 (decode-time L15 / self-issued enforcement), ADR-0016 (verifier::chain walker that consumes the issued envelopes), ADR-0019 (oid4vci MemberVC issuer — the bare-payload-signing pattern this ADR mirrors), ADR-0020 (offline_offer issuer — the one-shot pattern this ADR mirrors); ROADMAP §5.1 Phase 1D; lessons **L8**, **L11**, **L12**, **L15**, **L25**, **L26**

## Context

`ROADMAP §5.1` Phase 1D includes "X-Site Trust Credential issuance + push/pull chain discovery." Phase 1D.1 lands the issuance helper only; push/pull chain discovery is Phase 1D.3.

The X-Site TC wire type already exists (`prudent_core::credentials::XSiteTC`, ADR-0011). The verifier-side chain walker (`prudent_admission::verifier::chain`, ADR-0016) already validates chains of X-Site TCs at L8 subset enforcement. What's missing is the issuer-side helper that mints a freshly-signed X-Site TC given the issuing Site's root keys, the subject Site's pubkey snapshot, and the parent capability scope.

## Decision

### 1. One-shot helper, mirroring `offline_offer::issuer::build_offer`

Phase 1B established two issuer shapes:

- **State-machine issuers** (`oid4vci` — three-message Pre-Auth Code Flow with stores + TTLs). Necessary when issuance is interactive.
- **One-shot helpers** (`offline_offer::build_offer` — single function, no state). Sufficient when issuance is a one-pass build-then-sign.

X-Site TC issuance is operator-driven and one-pass: Site A's operator already has Site B's pubkeys (out-of-band federation handshake) and the parent capability scope (federation policy). The issuer takes those inputs and emits one signed envelope. No stores, no TTLs, no state.

`crates/prudent-admission/src/issuer/x_site_tc/` ships:

- `issuer::build_x_site_tc(input, &issuer_root_secret) -> Result<IssuedXSiteTC, XSiteTCIssueError>`
- `issuer::XSiteTCIssuanceInput` — grouped inputs (DIDs, scope sets, validity window, status-list pointer, Rekor inclusion proof) so the call site doesn't need a 10-arg positional helper
- `issuer::IssuedXSiteTC` — typed credential + envelope (caller hands one to the verifier, serialises the other for Rekor / federation publish)
- `error::XSiteTCIssueError` — discriminated rejections (L11)

### 2. Three pre-sign gates, run BEFORE the ML-DSA-44 signature

The issuer enforces three constraints before computing any signature:

1. **No self-issued TC** (`issuer_did != subject_did`). The wire decoder rejects self-issued credentials at decode time (`CredentialError::SelfIssuedXSiteTC` per ADR-0011); the issuer enforces it pre-encode so a caller bug surfaces as `XSiteTCIssueError::SelfIssued` rather than a wire-format rejection after the signature is computed.
2. **Positive validity window** (`valid_until > valid_from`). A zero-or-inverted window is meaningless — refuse pre-sign so the issuer never emits a credential the verifier would reject on temporal grounds.
3. **L8 subset** (`recognised_capabilities ⊆ issuer_parent_caps`). The chain walker enforces L8 against the parent chain link; the issuer must refuse to mint a credential that would violate that gate at the first hop. The error variant carries `extra_count` (how many extra scopes the caller tried to grant) for L11 visibility into the overreach.

All three run before `sign_hybrid_44` is called. ML-DSA-44 signing is millions of cycles per call; caller-bug rejection in microseconds matters operationally.

### 3. Caller supplies the Rekor `InclusionProof`

`build_x_site_tc` does NOT submit to Rekor. The caller obtains the inclusion proof through the existing `prudent_admission::transparency` client (ADR-0015) and threads it through as part of the input. Reasons:

- Keeps `build_x_site_tc` a pure, no-I/O function (testable without an async runtime, runnable under both tokio and madsim lanes without futures-pollution).
- Lets the caller stage Rekor submission inside whatever async machinery they prefer (one operator might want to submit synchronously before issuance; another might batch many TCs into a single Rekor round).
- Matches the existing `oid4vci::issuer::handle_credential_request` pattern that takes a `Arc<dyn RekorSubmitter>` and calls into it explicitly — the new `build_x_site_tc` is one layer simpler (no trait object; the caller has already done the submit).

### 4. Caller supplies `tc_id` (no internal randomness)

L26 prohibits internal `getrandom` / `thread_rng` calls in library code that's exercised by the madsim lane. The caller passes `tc_id: [u8; 16]` — typically a UUIDv7 produced via the caller's own `Clock` + RNG abstractions, but the issuer doesn't impose a generation policy.

### 5. Pre-existing cross-credential L25 gap is documented, not fixed

The signing path uses `sign_hybrid_44(ed_sk, ml_sk, &XSiteTC::encode_payload())` directly. This mirrors the existing MemberVC issuance path (`oid4vci::issuer::handle_credential_request`, line ~358) which signs bare-payload too.

**This is not L25 domain-separated.** Per the `feedback_domain_separation` discipline, signing inputs whose key is shared across protocols (Site root Ed25519 + ML-DSA-44 sign all four hybrid-signed credentials — MemberVC, XSiteTC, FederationGroup, CapabilityDelta — plus RAC + offline-offer + status mutations) MUST be prefixed with `b"prudent-<purpose>-v<n>\0" ‖ len_be(payload) ‖ payload`. Canonical-CBOR `"type"`-discriminator is **never** sufficient.

**Why this ADR does NOT fix the gap inside 1D.1:**

- The gap is **pre-existing, cross-credential, and wire-format-load-bearing**. Fixing it for XSiteTC alone would re-spin the conformance vectors landed in 1D.0 (ADR-0030) and break byte-equality with the existing Phase 1B.2 MemberVC issuance path.
- The proper fix is a coordinated wire-spec amendment that defines `member_vc_signing_input`, `x_site_tc_signing_input`, `federation_group_signing_input`, and `capability_delta_signing_input` helpers (matching the existing `offer_signing_input` pattern for OfflineOffer), updates the verifier-side `verify_hybrid_44` callers to use the helpers, and re-spins `spec/vectors/credentials/`. This is one focused sub-batch's worth of work in its own right.
- Scheduling: tracked as the **first task on the Phase 1D review-followup queue** and called out in the Phase 1D close-out ADR.

**This is NOT a security-discipline relitigation.** The `feedback_no_security_rule_relitigation` memo is clear that no ADR may argue "this security discipline doesn't apply because <structural argument>." This ADR is not making that argument — it is acknowledging that the discipline **does** apply, the discipline is **currently violated** across four credential types pre-dating Phase 1D, and the fix requires a coordinated wire-spec change scheduled into Phase 1D's review-followup queue. Shipping 1D.1 with the same bare-payload signing as 1B.2 preserves byte-equality with the locked corpus and lets one ADR fix all four credentials atomically rather than spreading the fix across N sub-phases.

If the user / reviewer wants this fixed before further 1D work proceeds, the right action is to file the followup ADR immediately and re-spin the 1D.0 corpus before continuing to 1D.2.

## Consequences

**Positive:**

- Phase 1D.3's push/pull chain discovery can immediately consume `build_x_site_tc` to mint test fixtures. The 1D.3 tests no longer need hand-built TCs.
- The chain-break negative fixture from 1D.0 (`chain-break-xsite-001.cbor`) can now be generated mechanically via `build_x_site_tc` with an L8-violating input — and indeed the test for `l8_subset_violation_rejects_with_extra_count` confirms `build_x_site_tc` itself refuses to mint such a credential, so the chain-break fixture comes from the generator binary (which deliberately bypasses the issuer for fixture purposes) rather than from a buggy caller in production.
- The seven inline tests under `issuer::x_site_tc::issuer::tests` lock in the three-gate behaviour + the happy-path round-trip through `XSiteTC::decode_from_envelope` + `verify_hybrid_44`. A future L25 wire-format amendment will fail these tests (because the signature input changes), which is the intended L1 + L5 catch.

**Negative:**

- **L25 gap is now load-bearing across five credential types** (the original four + XSiteTC). The fix is bigger every sub-phase it isn't taken, and the operational cost (re-spinning conformance vectors, re-signing test fixtures) grows linearly.
- The `XSiteTCIssuanceInput` struct's nine fields are a lot for a single call. The grouped-struct shape mitigates positional-swap mistakes but the field set is intrinsic to the wire-type's shape (DIDs + scope sets + window + status-list pointer + inclusion proof).
- No type-level guarantee that `subject_root_pubkeys` matches the subject Site's *actual* current keys — the issuer trusts the caller. A misconfigured operator who snapshots a stale DID-doc will mint a TC whose chain walker will fail at verification time. Mitigation: ADR-0033 (the Phase 1D.3 push/pull chain discovery) will fetch + diff the subject Site's published DID doc as part of issuance flow, surfacing key-rotation drift before the operator signs.

**Residual risk — bare-payload signing.** Until the cross-credential L25 amendment lands, any of the four hybrid-signed credentials is theoretically forgeable by an attacker who can construct a different credential of a different type that happens to encode to the same canonical-payload bytes. In practice this requires constructing a `dcbor::Map` that round-trips through multiple typed decoders with different field names + types — not trivial, but also not impossible-by-design. The forgery defense today is "canonical-CBOR shape + the typed decoder's `"type"`-discriminator-like checks". The L25 amendment makes the defense cryptographic.

## Alternatives considered

- **Fix L25 inside 1D.1 only** — would re-spin every XSiteTC-related vector in 1D.0 and create a single-credential exception to the bare-payload pattern that the other three credentials still follow. Rejected: a partial fix is worse than the documented gap because operators (and future Claude conversations) would have to remember which credentials are L25-domain-separated and which aren't.
- **Defer 1D.1 until the L25 amendment lands** — would block Phase 1D progress on a fix that's bigger than 1D.1 itself. The L25 amendment requires changes to MemberVC's wire decoder + the OID4VCI issuer + the verifier-side `verify_hybrid_44` callers + a full conformance-vector re-spin. That's its own sub-phase, not a prerequisite to issuing a new federation credential type.
- **State-machine issuer with stores + TTLs** — mirrored `oid4vci`'s pattern. Rejected: X-Site TC issuance is operator-driven and one-pass; no need for pre-auth codes or access tokens. The `offline_offer::build_offer` pattern is the right fit.
- **Issuer fetches Rekor inclusion proof internally** — would make `build_x_site_tc` async and require an `Arc<dyn RekorSubmitter>` parameter. Rejected: keeps the function pure + sync; the caller controls when the Rekor submission happens (synchronous-before-sign vs batched-after-sign), and the test surface stays no-I/O.

## Implementation notes

- `crates/prudent-admission/src/issuer/x_site_tc/{mod,issuer,error}.rs` (~380 LoC total, 7 tests inline in `issuer.rs`)
- Re-exports surfaced at `prudent_admission::issuer::x_site_tc::{build_x_site_tc, IssuedXSiteTC, XSiteTCIssuanceInput, XSiteTCIssueError}`
- No new dependencies; consumes `prudent_core::{capability::ScopeSet, codec::cose::HybridEnvelope44, credentials::{DidUri, InclusionProof, StatusListRef, XSiteTC}, crypto::hybrid::sign_hybrid_44, identity::{KeySetBytes, SecretKeyBundle}}`
- All three CI lanes green: `cargo test --workspace --release`, `cargo test --no-default-features`, and the madsim multi-seed determinism lane

## Open issues

1. ~~**Cross-credential L25 domain-separation amendment.**~~ **Resolved by ADR-0033** (landed in the Phase 1D.0–1D.2 review follow-up commit). The four `<credential>_signing_input` helpers ship in `prudent-core::credentials`; this issuer now signs `x_site_tc_signing_input(&payload)` rather than the bare payload, and the 1D.0 corpus was re-spun in the same commit. The "residual risk — bare-payload signing" paragraph above is no longer load-bearing for XSiteTC.
2. **Subject DID-doc drift check.** Phase 1D.3 will fetch the subject Site's published DID doc as part of push/pull chain discovery. The issuer surface here doesn't validate the snapshot — a misconfigured caller can mint a TC that fails at verify time. Acceptable for 1D.1; 1D.3 closes the loop.

## References

- ADR-0011 — XSiteTC wire-format spec
- ADR-0014 — decode-time L15 / self-issued enforcement (the SelfIssuedXSiteTC variant the issuer's pre-check mirrors)
- ADR-0016 — verifier::chain walker (consumes the envelopes this issuer emits)
- ADR-0019 — OID4VCI MemberVC issuer (the bare-payload-signing precedent this ADR inherits)
- ADR-0020 — OfflineOffer issuer (the one-shot `build_offer` pattern this ADR mirrors)
- ADR-0030 — Phase 1D.0 conformance vectors (the corpus the L25 amendment will re-spin)
- `/Users/bobby/.claude/projects/-Users-bobby-code-github-bobby-prudent/memory/feedback_domain_separation.md` — the absolute-rule memo
- `/Users/bobby/.claude/projects/-Users-bobby-code-github-bobby-prudent/memory/feedback_no_security_rule_relitigation.md` — the meta-rule this ADR explicitly does NOT violate (the L25 gap is acknowledged, not waived)
