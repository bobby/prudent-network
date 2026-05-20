# ADR-0038 — L25 queue close-out (Rac + DisasterBatch + DisasterOfficerSet + StatusListBucket)

**Status:** Accepted
**Date:** 2026-05-20
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0033 (cross-credential L25 — the precedent this ADR follows + supersedes §"Open issues" items 1+2), ADR-0035 (snapshot signer — supersedes §"Open issues" item 1), ADR-0037 (Phase 1D close-out — names this queue as v1.0-gating), ADR-0011 + ADR-0012 + ADR-0021 (wire types of the four artifacts); lessons **L11**, **L25**

## Context

Phase 1D close-out (ADR-0037) named three queued L25 amendments tracked since ADR-0033 / ADR-0035 as the v1.0 gate items:

1. `Rac` Ed25519 signing input (ADR-0033 §"Open issues" item 1)
2. `DisasterBatch` hybrid-44 signing input (ADR-0033 §"Open issues" item 2)
3. `StatusListBucket` Ed25519 signing input (ADR-0035 §"Open issues" item 1)

Inspecting the disaster module during this batch surfaced a fourth Site-root bare-payload signing flow not previously listed: **`DisasterOfficerSet`** Ed25519 signing input (verified at `disaster::verify.rs:129` via `signed_officer_set.verify(&ed_pk)` — bare-payload). Adding it here is the right scope decision per `feedback_no_security_rule_relitigation` ("if the discipline applies, fix it; don't defer once discovered").

A fifth bare-payload flow surfaced too — **`ReAffirmChallenge`** (`issuer::rac::server.rs:202`) — but it has no production verify path in this tree (member-side verify lives in wallet/client code). It's tracked as ADR-0038 §"Open issues" item 1; see §"Scope" below for why it didn't land here.

## Decision

### 1. Four `<artifact>_signing_input` helpers in `prudent-core`

Mirroring the ADR-0033 + ADR-0035 pattern. Each helper is `SHA-256(DOMAIN_TAG ‖ len_be(payload, u32 big-endian) ‖ payload) -> [u8; 32]`:

```rust
pub const RAC_DOMAIN_TAG:                   &[u8] = b"prudent-rac-v1\0";
pub const DISASTER_BATCH_DOMAIN_TAG:        &[u8] = b"prudent-disaster-batch-v1\0";
pub const DISASTER_OFFICER_SET_DOMAIN_TAG:  &[u8] = b"prudent-disaster-officer-set-v1\0";
pub const STATUS_LIST_BUCKET_DOMAIN_TAG:    &[u8] = b"prudent-status-list-bucket-v1\0";

pub fn rac_signing_input(canonical_payload: &[u8]) -> [u8; 32]                  { … }
pub fn disaster_batch_signing_input(canonical_payload: &[u8]) -> [u8; 32]        { … }
pub fn disaster_officer_set_signing_input(canonical_payload: &[u8]) -> [u8; 32]  { … }
pub fn status_list_bucket_signing_input(canonical_payload: &[u8]) -> [u8; 32]    { … }
```

Located in `prudent_core::credentials::rac`, `prudent_core::disaster::batch`, `prudent_core::disaster::officer_set`, and `prudent_core::status_list::bucket` respectively. All four re-exported at their module's `pub use` line so call sites can pull from the natural top-level path (`prudent_core::credentials::rac_signing_input`, `prudent_core::disaster::disaster_batch_signing_input`, …).

### 2. Production signing call sites migrated

| Artifact | Call site | Helper |
|---|---|---|
| RAC | `prudent_admission::issuer::rac::server.rs:279` | `rac_signing_input` |
| DisasterBatch | `prudent_admission::disaster::batch.rs:57` | `disaster_batch_signing_input` |
| DisasterOfficerSet | (no production signer in-tree; operator/setup tool) | helper available for future use |
| StatusListBucket | (no production signer in-tree; status-mutation feed will use it) | helper available for future use |

### 3. Production verify call sites migrated

| Artifact | Call site | Helper |
|---|---|---|
| RAC | `prudent_admission::verifier::engine.rs:523` (`verify_rac`) | `rac_signing_input` |
| DisasterBatch | (no production verifier in-tree; Rekor reconciliation reader not shipped) | helper available for future use |
| DisasterOfficerSet | `prudent_admission::disaster::verify.rs:129` (officer-set envelope check) | `disaster_officer_set_signing_input` |
| StatusListBucket | `prudent_admission::verifier::status.rs:200` (`SignedStatusProvider::fetch`) | `status_list_bucket_signing_input` |

Test fixtures that signed bare-payload (`verifier::status::tests::signed_envelope_for`, `disaster_e2e::sign_officer_set_envelope`) migrated to use the helpers so the verifier-side change doesn't break test surface.

### 4. RAC conformance corpus re-spun

`spec/vectors/credentials/positive/rac-{001..005}.cbor` regenerated via `cargo run --example gen-credential-vectors -p prudent-core`. Same canonical payloads; new signatures over the domain-separated digest. The generator is deterministic; re-running on a clean tree leaves `git status` clean.

The other 41 fixtures in `spec/vectors/credentials/` are unchanged — the four hybrid-signed credential families migrated at ADR-0033 already use their respective helpers; offline-offer was migrated at ADR-0020 originally. Only RAC was lagging.

DisasterBatch / DisasterOfficerSet / StatusListBucket have no locked corpus in `spec/vectors/`; no respin needed.

### 5. Four L25 regression guards added

`l25_domain_tag_is_load_bearing` test in each of:

- `prudent_core::credentials::rac::tests`
- `prudent_core::disaster::batch::tests`
- `prudent_core::disaster::officer_set::tests`
- `prudent_core::status_list::bucket::tests`

Each guard asserts the bidirectional property: bare-payload sig fails domain-tagged verify, domain-tagged sig fails bare-payload verify, matched pair verifies. Mirrors the pattern locked in by commit `a0bbc5c` for the four hybrid-signed credentials. Future drift in either direction (caller migrates back to bare-payload, or helper is silently bypassed) is a compile-test failure.

## Consequences

**Positive:**

- Every Site-root-signed artifact in this tree that has an L25 risk class now uses domain-separated signing — the discipline applies uniformly across the seven artifacts named in ADR-0033, ADR-0035, and this ADR.
- Phase 1D close-out's "queued for v1.0" list (ADR-0037 §3) is empty modulo ReAffirmChallenge (see §"Open issues"). The ADMISSION.md v0.9 release notes paragraph about "three queued L25 amendments still pending" can be revised at the next docs touch.
- 4 regression guards × ~10 LoC each lock the discipline at the helper layer, where the canonical encoding lives. A future contributor who introduces a new caller can grep for `_signing_input` to find the right call shape.
- 536 passing tests (up from 532 — exactly the 4 new regression guards).

**Negative:**

- **`ReAffirmChallenge` retains bare-payload signing.** Discovered during this batch but kept out of scope — it has no production verify path in-tree, and the proper fix involves a wallet-side migration the wallet implementer needs to coordinate. Filed as Open Issue #1 below.
- The 5 RAC fixtures changed bytes; any external consumer that hard-pinned them must re-fetch.
- The bare-payload signing pattern was real (multiple call sites). Future ADRs adding new signed artifacts MUST go through the L25 helper pattern from the start; the project's track record of forgetting + having to fix later is at "two batches" now (ADR-0033 + this ADR), and a third would be a meta-failure.

**Residual risk** — `ReAffirmChallenge` is the only remaining bare-payload Site-root signing flow. Its risk surface is bounded by (a) no in-tree verifier (so cross-protocol replay against an in-tree consumer isn't possible today), (b) short validity window (challenge expiry ≤ 1 hour). The fix lands when the audit-side verifier is implemented; until then operators auditing past challenges should be aware that ReAffirmChallenge envelopes verify under bare-payload Ed25519.

## Alternatives considered

- **One ADR per artifact (ADR-0038, 0039, 0040, 0041).** Rejected — the ADR-0033 precedent landed four credentials atomically; the pattern is per-batch, not per-artifact. One ADR + one commit per "queue close-out" is the consistent shape.
- **Include `ReAffirmChallenge` in this batch.** Considered. Rejected because (a) it has no in-tree verifier so a verifier-side migration test isn't constructible here, (b) the wallet-side fix needs coordination with the wallet implementer, (c) this batch already touches 4 artifacts; adding a 5th broadens scope past the explicit ADR-0033/0035 queue. Filed as Open Issue #1 for the audit-side verifier landing.
- **Land production bucket-signer + officer-set-signer here too.** Considered. Rejected as scope creep — those are operational tools (status-mutation feed pipeline + Site-setup wizard) with their own ADR-shaped designs. The helpers exist; the tools land in their own sub-batches.

## Implementation notes

- 4 helpers + 4 DOMAIN_TAG consts in `prudent-core` (~120 LoC total + 1 `use sha2::{Digest, Sha256}` per module).
- 4 re-exports in `prudent-core` module roots.
- 2 production signing migrations: `rac/server.rs` + `disaster/batch.rs`.
- 3 production verify migrations: `verifier/engine.rs::verify_rac` + `disaster/verify.rs` officer-set check + `verifier/status.rs::SignedStatusProvider::fetch`.
- 2 test-fixture migrations: `verifier::status::tests::signed_envelope_for` + `disaster_e2e::sign_officer_set_envelope`.
- 1 generator migration: `gen-credential-vectors.rs::write_positive_racs`.
- 5 RAC fixtures re-spun (deterministic).
- 4 regression guards added.
- All three CI lanes green: workspace, `--no-default-features` (L22), madsim multi-seed (ADR-0009). 536 passing tests.

## Open issues

1. **`ReAffirmChallenge` signing-input amendment** — `prudent_admission::issuer::rac::server.rs:202` signs the challenge bare-payload via `sign_ed25519(&self.site_signing_key, &payload)`. Same risk class. Defer until the audit-side verifier lands so the helper + caller + verifier can migrate atomically. Add `REAFFIRM_CHALLENGE_DOMAIN_TAG` + `reaffirm_challenge_signing_input` in `prudent_core::reaffirmation::challenge` when that ADR ships.

2. **Production bucket signer** — When the status-mutation feed pipeline lands (Phase 1E review-followup or a dedicated phase), the new bucket signer code MUST use `status_list_bucket_signing_input`; the helper is there and the regression guard catches accidental bypass.

3. **Production officer-set signer / Site-setup wizard** — When the operator-side tool that publishes a Site's officer set lands, it MUST use `disaster_officer_set_signing_input`. Same regression-guard discipline applies.

## Supersession

- **ADR-0033 §"Open issues" item 1** ("Rac signing input"): closed by this ADR.
- **ADR-0033 §"Open issues" item 2** ("DisasterBatch signing input"): closed by this ADR.
- **ADR-0035 §"Open issues" item 1** ("StatusListBucket L25 amendment"): closed by this ADR.

Those ADRs stay `Accepted`; their "Open issues" sections retain the historical record but the named items are now resolved by ADR-0038.

## References

- ADR-0033 — the precedent (four hybrid-signed credentials, atomic)
- ADR-0035 — the second precedent (snapshot signer, L25 day-one) + its `StatusListBucket` escalation
- ADR-0037 — Phase 1D close-out that names this queue as v1.0-gating
- `/Users/bobby/.claude/projects/-Users-bobby-code-github-bobby-prudent/memory/feedback_domain_separation.md` — the absolute-rule memo
- `/Users/bobby/.claude/projects/-Users-bobby-code-github-bobby-prudent/memory/feedback_no_security_rule_relitigation.md` — the meta-rule that drove escalating `DisasterOfficerSet` once it was discovered (don't defer disciplines for coordination convenience)
