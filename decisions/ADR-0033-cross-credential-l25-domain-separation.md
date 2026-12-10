# ADR-0033 — Cross-credential L25 domain separation (Phase 1D.0 follow-up)

**COSE profile/signing status: Superseded by [ADR-0090](ADR-0090-strict-standard-cose-profile.md).** Unrelated raw-signature rules remain in force.

**Status:** Accepted
**Date:** 2026-05-20
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0011 (credentials wire types — the four hybrid-signed credentials), ADR-0014 (decode-time L15 enforcement), ADR-0016 (verifier::chain — consumes the migrated signing input), ADR-0019 (OID4VCI MemberVC issuer — co-migrated), ADR-0020 (OfflineOffer issuer — the `offer_signing_input` precedent), ADR-0030 (Phase 1D.0 conformance vectors — re-spun by this ADR), ADR-0031 (X-Site TC issuer — escalated the gap), ADR-0032 (Federation Group issuer — inherited the gap); ROADMAP §5.1 Phase 1D; lessons **L1**, **L5**, **L15**, **L25**

## Context

ADR-0031 §"Open issues" and ADR-0032 §4 documented a pre-existing cross-credential L25 domain-separation gap shared by the four hybrid-signed credentials: `MemberVC`, `XSiteTC`, `FederationGroup`, `CapabilityDelta`. Each issuer was computing `sign_hybrid_44(ed_sk, ml_sk, &<credential>.encode_payload())` — signing the bare canonical CBOR payload — with no explicit domain tag or length prefix.

Per the project's `feedback_domain_separation` memory and `CLAUDE.md` §"Domain separation + length prefixes on signing inputs — no structural-separation exceptions":

> Any signing input where the key is shared with another protocol ... MUST be prefixed with `b"prudent-<purpose>-v<n>\0" ‖ len_be(field1) ‖ field1 ‖ … ‖ len_be(fieldN) ‖ fieldN`. **The `"type"` discriminator inside canonical CBOR is defense-in-depth, never the primary defense.**

The Site root Ed25519 + ML-DSA-44 keypair signs all four hybrid-signed credentials, the disaster log entries, and (via the Ed25519 half alone) Re-Affirmation Credentials, status mutations, and OfflineCredentialOffers. `OfflineCredentialOffer` was fixed in Phase 1B.3 via `offer_signing_input` (ADR-0020 final). The remaining four hybrid-signed credentials lagged behind, and Phase 1D.0–1D.2 — which the Phase 1D.0–1D.2 code review surfaced — would have stacked two more issuers + a locked conformance corpus atop the broken pattern.

The Phase 1D.0–1D.2 code review explicitly applied the
`feedback_no_security_rule_relitigation` meta-rule:

> If, after implementing it, there is a SPECIFIC technical reason the discipline produces a worse outcome (not just "it's redundant" or "structural separation is enough"), capture that as an issue and **escalate to the user before shipping. Do not ship the exception unilaterally.**

ADR-0031's "the fix would re-spin the 1D.0 corpus" rationale is a *coordination cost*, not a *security outcome*. The right remedy was to do the fix; this ADR records it.

## Decision

### 1. Four `<credential>_signing_input` helpers in `prudent-core`

Mirroring [`prudent_core::credentials::offline_offer::offer_signing_input`] (ADR-0020), four new helpers ship in their respective credential modules:

```rust
pub const MEMBER_VC_DOMAIN_TAG:         &[u8] = b"prudent-member-vc-v1\0";
pub const X_SITE_TC_DOMAIN_TAG:         &[u8] = b"prudent-x-site-tc-v1\0";
pub const FEDERATION_GROUP_DOMAIN_TAG:  &[u8] = b"prudent-federation-group-v1\0";
pub const CAPABILITY_DELTA_DOMAIN_TAG:  &[u8] = b"prudent-capability-delta-v1\0";

pub fn <credential>_signing_input(canonical_payload: &[u8]) -> [u8; 32] {
    // SHA-256(<DOMAIN_TAG> ‖ len_be(payload, 4 bytes) ‖ payload)
}
```

Returned as a 32-byte SHA-256 digest, matching the established
`offer_signing_input` shape. The hybrid signature is then computed
over that 32-byte digest. ML-DSA-44 and Ed25519 both internally
hash arbitrary-length inputs; signing a 32-byte SHA-256 digest is
the standard "hash-then-sign" pattern and equivalent to signing the
prefixed bytes directly with a slightly tighter cache footprint.

### 2. Migrate all four signing call sites

- `crates/prudent-admission/src/issuer/oid4vci/issuer.rs::handle_credential_request` — MemberVC
- `crates/prudent-admission/src/issuer/x_site_tc/issuer.rs::build_x_site_tc`
- `crates/prudent-admission/src/issuer/federation_group/issuer.rs::build_federation_group`
- `crates/prudent-core/examples/gen-credential-vectors.rs` — all positive + negative generators across the four families

CapabilityDelta has no issuer-side helper today (Phase 1D.4 is the
likely landing), but the generator's positive `capability-delta-*` fixtures and the verifier's `decode_and_verify_deltas` path are co-migrated so the wire shape is locked from the start.

### 3. Migrate all verifier call sites

- `crates/prudent-admission/src/verifier/chain.rs::walk_chain` — XSiteTC chain hops
- `crates/prudent-admission/src/verifier/engine.rs::verify` (Step 5 — MemberVC) + `expand_groups` helper (FederationGroup) + `decode_and_verify_deltas` (CapabilityDelta)
- `crates/prudent-conformance/tests/credential_vectors.rs` — per-family verification harness
- Inline issuer tests in `x_site_tc::issuer` and `federation_group::issuer`
- The `verifier_e2e.rs` integration suite's chain / VC / delta / group constructors

Each verify-side call site now computes the same 32-byte signing input as the issuer.

### 4. Re-spin the 1D.0 conformance corpus

Re-run `cargo run --example gen-credential-vectors -p prudent-core`. Every MemberVC, XSiteTC, FederationGroup, CapabilityDelta, and OfflineOffer (the latter because its embedded MemberVC bytes get re-signed) positive vector + the three temporal/thumbprint/chain-break negatives + the two stripping negatives are byte-different from the locked corpus that ADR-0030 froze. The 5 RAC fixtures are unchanged because RAC is not in scope for this amendment (Ed25519-only, short-validity; ADR-0033 §"Scope" below).

Re-running the generator on a clean tree leaves `git status` clean per the L5 / determinism discipline. Confirmed via `shasum` double-run during this commit.

### 5. Scope — what this ADR does NOT touch

- **`Rac`** — signs the canonical payload directly via `sign_ed25519`. Ed25519 keys are shared with the Site root, so by the same `feedback_domain_separation` rule, RAC's signing input *should* be domain-tagged. This is a separate ADR (call it ADR-0034 when it ships) because (a) RAC has a separate validity model (≤ 1 hour) bounding the PQ risk, (b) RAC fixtures don't change today, (c) the fix is independent of the four-credential amendment. Tracked in the open issues below; **the rule still applies**, this is a scope decision not a discipline waiver.
- **`DisasterBatch`** — `prudent_admission::disaster::batch::build_batch` signs the bare canonical payload via `sign_hybrid_44`. Same L25 risk class. Same separate-ADR treatment. Tracked below.
- **The OID4VCI PoP signing input** (Phase 1B.1 review, commit `0a48252`) and the disaster-authorization / disaster-log-entry signing inputs (Phase 1B.5 review, commit `38985b0`) — already domain-separated in their respective modules. No change.

## Consequences

**Positive:**

- The four hybrid-signed credential types now satisfy the
  `feedback_domain_separation` ABSOLUTE rule. A future protocol that
  signs *any* canonical CBOR payload with the same Site root key (or
  an attacker who constructs a payload that round-trips through
  multiple typed decoders) cannot produce a signature that
  cross-replays against any of the four amended credentials.
- The L25 amendment landed *before* Phase 1D.3 (push/pull chain discovery) and the subsequent sub-batches, so no further code accumulates atop the broken pattern. The corpus respin happens once, not N times.
- The conformance harness now exercises the L25 helper on every positive vector verify, locking the signing input as load-bearing wire-format behaviour at L5.
- The four `_signing_input` helpers are `pub`, shared by signer + verifier, so any future drift is a compile error rather than a silent cross-protocol forgery vector.

**Negative:**

- 30+ positive fixtures + 5 negatives were re-spun. The `git diff` is binary-only and not human-readable; reviewers verify by (a) confirming the generator re-runs deterministically, (b) confirming all four credential-vectors conformance tests pass, (c) confirming the verifier-e2e suite passes.
- The conformance test harness's per-family `verify_hybrid_44` blocks gained a single line each (`let signing_input = <credential>_signing_input(&env.payload);`). This couples the test harness to the helper, which is the intended shape: a wire-format amendment must update the helper *and* the test in the same commit.
- The four `DOMAIN_TAG` consts are version-tagged (`v1`); a future spec rev that revises the canonical payload will need a `v2` tag + a coordinated migration. The naming convention is locked in by ADR-0020's `OFFLINE_OFFER_DOMAIN_TAG` precedent.

**Residual risk** — `Rac` and `DisasterBatch` remain on bare-payload signing pending their own ADRs. The risk surface is bounded by RAC's ≤ 1-hour validity (RAC) and the disaster log's small-N entry count + post-hoc Rekor reconciliation (DisasterBatch). Both are tracked in the open issues queue, not in code.

## Alternatives considered

- **Migrate RAC + DisasterBatch in this ADR too.** Rejected as scope creep — the four hybrid-signed credential types were what the Phase 1D.0–1D.2 review surfaced; adding RAC + DisasterBatch broadens the wire change to two more types with their own validity / threat-model nuances. Each gets its own ADR.
- **Sign the prefixed bytes directly (no SHA-256 hash) instead of the 32-byte digest.** Rejected for consistency with `offer_signing_input` and for cache-footprint reasons — both ML-DSA-44 and Ed25519 hash the message internally anyway, so a 32-byte SHA-256 digest is the right tradeoff.
- **Per-credential field length prefixes** (`SHA-256(TAG ‖ len_be(field1) ‖ field1 ‖ … ‖ len_be(fieldN) ‖ fieldN)`). The `CLAUDE.md` rule allows the whole-payload form for credentials that already encode as a single canonical-CBOR map (which is structurally a length-prefixed concatenation of fields). The four credentials here all use that shape; the whole-payload form matches `offer_signing_input` and is sufficient. A field-by-field form would be required if any of the credentials carried variable-shape sub-structures that didn't already serialise canonically; they don't.
- **Defer this ADR until Phase 1D.6 close-out.** Rejected as the explicit recurrence of the meta-failure that drove the `feedback_no_security_rule_relitigation` memo: the longer the deferral, the bigger the corpus respin, and the more sub-phases stack atop the broken pattern.

## Implementation notes

- Four `pub const <CREDENTIAL>_DOMAIN_TAG: &[u8]` + four `pub fn <credential>_signing_input(&[u8]) -> [u8; 32]` in `prudent-core::credentials::{member_vc,x_site_tc,federation_group,capability_delta}`. Each module gained one `use sha2::{Digest, Sha256};` import.
- Re-exports added to `prudent-core::credentials::mod.rs`.
- Issuer-side: 3 production sites (oid4vci MemberVC, x_site_tc, federation_group) + ~12 generator sites + 2 inline-test sites.
- Verifier-side: 4 production sites (chain.rs ×1, engine.rs ×3) + 4 conformance-test sites + ~7 verifier-e2e sites.
- Module docstrings updated in `x_site_tc/issuer.rs` and `federation_group/{mod,issuer}.rs` to remove the "L25 gap deferred" language and replace it with "Signs the L25 domain-separated signing input."
- All three CI lanes green: `cargo test --workspace --release`, `cargo test --no-default-features`, and the madsim multi-seed determinism lane.
- Corpus determinism verified by double-run + shasum.

## Supersession of ADR-0031 §"Open issues" item 1 and ADR-0032 §4

This ADR resolves:

- **ADR-0031 §"Open issues" item 1** ("Cross-credential L25 domain-separation amendment"). The deferral is closed; the helpers exist, the four issuers + verifiers + corpus all migrated.
- **ADR-0032 §4** ("Cross-credential L25 gap inherited verbatim from ADR-0031"). The inheritance is resolved at the source.

The "queue" language in both ADRs is removed via in-place clarifying edits referencing this ADR (those ADRs stay `Accepted`; this ADR is the resolution).

## Open issues

1. **`Rac` signing input** — same domain-separation discipline applies. Track as the next L25-class amendment; lower urgency given ≤ 1-hour validity.
2. **`DisasterBatch` signing input** — same. Same separate-ADR treatment.
3. **`v2` migration plan** — when any of the four canonical payloads gains a new field, the `<CREDENTIAL>_DOMAIN_TAG` rolls to `v2` and the conformance corpus respins. No code change needed beyond the const rename + corpus regen.

## References

- ADR-0020 — OfflineOffer (`offer_signing_input` — the precedent this ADR generalises)
- ADR-0030 — Phase 1D.0 corpus (re-spun by this ADR)
- ADR-0031 — X-Site TC issuer (escalated the gap; §"Open issues" item 1 superseded by this ADR)
- ADR-0032 — Federation Group issuer (inherited the gap; §4 superseded by this ADR)
- `/Users/bobby/.claude/projects/-Users-bobby-code-github-bobby-prudent/memory/feedback_domain_separation.md` — the absolute-rule memo
- `/Users/bobby/.claude/projects/-Users-bobby-code-github-bobby-prudent/memory/feedback_no_security_rule_relitigation.md` — the meta-rule that drove this resolution
