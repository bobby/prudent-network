# ADR-0023 — Phase 1B.3–1B.5 review follow-ups

**Status:** Accepted
**Date:** 2026-05-19
**Deciders:** Bobby Calderwood
**Related:** ADR-0020 (offline offer), ADR-0021 (disaster wire types), ADR-0022 (disaster issuance + verifier acceptance)
**Supersedes (in part):** ADR-0020 §4 (domain-separation rationale), ADR-0021 §3.1 (officer-key dedication rationale), ADR-0022 §3–4 (verifier authentication model)

## Context

A code review of commits `9a0574c` (Phase 1B.3 offline offer), `2bb5967` (Phase 1B.4 disaster wire types), and `6321823` (Phase 1B.5 disaster issuance + verifier acceptance) surfaced:

- Two CRITICAL findings in Phase 1B.5: (C-1) `DisasterAuthorization` was missing the `site_root_sig` field that ADMISSION.md §8.4 line 429 mandates, and (C-2) `Verifier::verify_disaster_issued` accepted a typed `DisasterOfficerSet` with no envelope verification, then flipped a process-global one-way disaster-mode flag.
- Three HIGH findings: (H-1) the disaster-mode flip ran on the strength of one verified credential with no disaster-declaration evidence; (H-2) disaster log entries shared the Site root Ed25519 key with Member VC / RAC / status mutations but had only canonical-CBOR "type discriminator" separation, not the explicit length-prefixed domain tag the project's crypto-design discipline requires; (H-3) the same critique applied to the officer signing input in Phase 1B.4.
- Seven MEDIUM findings ranging from per-field caps not joinly satisfiable (M-5: `MAX_LOG_ENTRIES_PER_BATCH × MAX_DISASTER_LOG_ENTRY_PAYLOAD = 96 MiB` while the outer `MAX_DISASTER_BATCH_PAYLOAD` was 1 MiB), through dead `DisasterIssuerError` variants (M-1), through a TOCTOU window between `InMemoryDisasterLog::next_seq` and `append` (M-3), to the `Verifier::sth_cache()` accessor exposing the disaster-mode mutation through a read-only-looking borrow (M-2).
- A QR oversize allocation bug (M-7) at `decode_qr`.

Two of the three HIGH findings (H-2, H-3) and the M-6 finding for the offline offer all stem from the same pattern: each new signing flow shipped an implicit-domain-separation argument in its ADR — "the `"type"` discriminator inside canonical CBOR is enough" — rather than the explicit `b"prudent-<purpose>-v<n>\0" ‖ len_be(field) ‖ field` discipline that CLAUDE.md "Crypto + state-machine design discipline" requires for any shared-key signing. The Phase 1B.0–1B.2 post-review fixes (`0a48252`) found the exact same regression class in the RAC and OID4VCI PoP signing inputs; the 1B.3–1B.5 ADRs re-litigated the decision and arrived at the wrong answer three more times.

## Decision

Land a single follow-up commit (this commit) that addresses every finding from the review plus a small number of correctness improvements surfaced while implementing the fixes:

### Phase 1B.3 (offline offer) follow-ups

1. **`OFFLINE_OFFER_DOMAIN_TAG` + length-prefixed signing input** (M-6). New constant `b"prudent-offline-offer-v1\0"` in `prudent_core::credentials::offline_offer`. New `offer_signing_input(canonical_payload: &[u8]) -> [u8; 32]` that hashes `tag ‖ 4-byte-be(len) ‖ canonical_payload`. The Ed25519Envelope payload remains the canonical CBOR (so receivers can decode the typed offer) but the signature is over the domain-separated digest. `build_offer` and `validate_offer` updated; `Ed25519Envelope::verify(pk)` is no longer called by the validator because it signs over the bare payload — wrong for this artifact. New regression test `validate_rejects_cross_protocol_signed_payload` confirms a bare-payload signature is rejected.
2. **`MAX_QR_STRING_LEN = 96 KiB` cap at the head of `decode_qr`** (M-7). New `OfferError::QrTooLarge { actual, max }` variant. Defends against an adversary handing the validator a multi-megabyte ASCII string whose decode would allocate ~75% of the input before any inner cap fires.
3. **`OfferError::Replayed` rustdoc note** (L-7). Documents that `Replayed` can also fire on a captured `offer_id` packaged with an invalid signature, since the replay-cache check runs before the cryptographic verify.

### Phase 1B.4 (disaster wire types) follow-ups

4. **`DISASTER_AUTH_DOMAIN_TAG` on the officer signing input** (H-3). `b"prudent-disaster-auth-v1\0"` prefix + 4-byte-be length prefix in `officer_signing_input`. The previous "officer keys are dedicated per ADMISSION.md §9, so the type discriminator suffices" argument was unaudited (ADMISSION.md §9 does not actually require dedicated keys) and fragile against any future Site-signed artifact whose canonical encoding shares a byte prefix. Add the explicit tag now and treat dedicated-key disjointness as a secondary defense.
5. **`verify_log_chain` reorders envelope-verify before `prev_hash` propagation** (M-4). The previous code happened to be correct because `prev_hash` wasn't used between sampling and verify, but the ordering was fragile: a future edit could trust an unsigned entry's `canonical_hash` into the chain step. The new ordering is "verify_envelope → then propagate `prev_hash`," same discipline at the genesis and at each subsequent iteration.
6. **`MAX_LOG_ENTRIES_PER_BATCH` lowered to 160 + `MAX_DISASTER_BATCH_PAYLOAD` raised to 4 MiB** (M-5). The pair is now jointly satisfiable: `160 × 24 KiB = 3.84 MiB < 4 MiB`. Pre-follow-up the constants advertised `4096 × 24 KiB = 96 MiB` of capacity while the outer cap bound at 1 MiB; an attacker couldn't actually pack 96 MiB through, but the constants confused the model. 160 entries covers ~5 issuances/day over a 30-day disaster round; higher-velocity rounds need multiple batches (re-evaluate in Phase 1C).

### Phase 1B.5 (disaster issuance + verifier) follow-ups

7. **`DisasterAuthorization::site_root_sig: Option<HybridSignature44>` field added** (C-1). Closes the spec-implementation gap with ADMISSION.md §8.4 line 429. The encoding distinguishes three canonical payloads:
   - `officer_signing_payload()` — `to_map(officer_sigs=false, site_root_sig=false)`. Officers sign this.
   - `site_root_signing_payload()` — `to_map(officer_sigs=true, site_root_sig=false)`. The Site root signs this (over the officer-attested content).
   - `encode_payload()` — `to_map(officer_sigs=true, site_root_sig=true)`. The full wire form for transport.
   New `site_root_signing_input(&self) -> [u8; 32]` applies the same domain-tag discipline as the officer signing input. New `verify_site_root_sig(&self, &KeySetBytes)` returns `Err(SiteRootSigMissing | SiteRootSigFailed { source })` on the inline-path failure. The HybridEnvelope44 wrapper path continues to work for legacy callers but the issuer now always populates the inline field.
8. **`DISASTER_LOG_ENTRY_DOMAIN_TAG` + length-prefixed signing input** (H-2). `b"prudent-disaster-log-v1\0"`. New `DisasterLogEntry::signing_input(&self) -> [u8; 32]` and crate-internal `signing_input_over(&[u8])` helper shared by the chain verifier (which has only the canonical bytes) and the issuer (which has the typed entry). The chain-linkage `prev_hash` field continues to hash the raw canonical bytes (no tag) — chain hashes are for linkage only, not signatures, so they don't need domain separation.
9. **`Verifier::verify_disaster_issued` signature change** (C-2, H-1, L-2). New signature:
   ```rust
   pub fn verify_disaster_issued(
       &self,
       auth: &DisasterAuthorization,
       signed_officer_set: &Ed25519Envelope,
       signed_round_open: &Ed25519Envelope,
       now_ms: u64,
   ) -> Result<VerifiedDisasterClaim, VerifierError>
   ```
   Order of checks (cheap → expensive, cryptographic input authentication BEFORE quorum verification):
   1. Pin trusted root for `auth.site_did`.
   2. Verify `signed_officer_set` envelope sig against trusted-root Ed25519 pubkey, decode, check `officer_set.site_did == auth.site_did`.
   3. Verify `signed_round_open` envelope sig (domain-separated digest), check `entry_type == RoundOpen`, check `round_id == auth.round_id`. This is the disaster-declaration evidence (H-1 fix).
   4. Verify the inline `auth.site_root_sig` hybrid signature against trusted-root hybrid pubkeys.
   5. Temporal window.
   6. Officer quorum against the authenticated set.
   Disaster-mode flip is the LAST side effect, gated on full success.
10. **`VerifierError` variants added** (L11): `DisasterSiteRootSigFailed`, `DisasterOfficerSetSigFailed`, `DisasterOfficerSetSiteMismatch`, `DisasterRoundOpenInvalid { reason: &'static str }`. The old `DisasterSubjectMismatch` variant was renamed to `DisasterOfficerSetSiteMismatch` (the original name was misleading — it referenced "subject" but emitted for site_did mismatch on the officer set).
11. **`Verifier::sth_cache()` accessor replaced with crate-internal `flip_disaster_mode_after_verified_issuance()`** (M-2). Pre-follow-up, anyone holding `&Verifier` could drive the process-global flip via the read-only-looking accessor. The flip is now reachable only through `verify_disaster_issued` (which itself requires three signature verifications + a temporal check + quorum).
12. **`InMemoryDisasterLog::append_with_links` atomic primitive** (M-3). New trait method takes a closure of `(seq, prev_hash) -> (entry, envelope)` and holds the log lock across sampling-build-commit. Closes the TOCTOU window where two concurrent writers could observe the same `next_seq`. The bare `next_seq`/`last_canonical_hash`/`append` methods remain on the trait for read-only callers + restore-from-snapshot use, with rustdoc warning against composing them by hand. The issuer routes every append through `append_with_links`.
13. **`DisasterIssuerError::EmptyLog` discriminator** (L-1). `build_batch` against a never-opened log returns `EmptyLog` (no genesis to build from); against an open-but-not-closed log returns `RoundNotClosed`. The pre-follow-up code emitted `RoundNotOpen` for the empty case, which was misleading.
14. **Dead `DisasterIssuerError` variants pruned** (M-1). `WrongRound`, `SiteDidMismatch`, `AuthRoundMismatch` were never emitted by any code path (the issuer constructs every authorization's `site_did` and `round_id` from its own state). Removed per the L11 reverse-check.

## Consequences

- The pre-follow-up `verify_disaster_issued(auth, officer_set, now)` signature was a breaking change for the (zero) external callers of this surface; updated in `disaster_e2e.rs` to pass signed envelopes. The new tests `verifier_rejects_officer_set_envelope_signed_by_wrong_key`, `verifier_rejects_round_open_with_wrong_round_id`, and `verifier_rejects_authorization_missing_inline_site_root_sig` exercise the new failure modes.
- The disaster-mode flip is now substantially harder to drive: requires (a) a signed officer-set envelope against the pinned trusted-root pubkey, (b) a signed `RoundOpen` log entry against the same key for the same `round_id`, (c) the inline Site root hybrid signature on the authorization, and (d) a satisfying officer quorum.
- ADR-0020 §4, ADR-0021 §3.1, and ADR-0022 §3–4 are partially superseded by this ADR: the "domain separation via type discriminator only" argument made in each is replaced by explicit length-prefixed domain tags everywhere a key is shared (L15). The discriminator inside the CBOR remains as a defense-in-depth layer.
- `MAX_LOG_ENTRIES_PER_BATCH` dropped from 4096 to 160. Any future workload needing more than ~5 issuances/day for 30 days must split into multiple batches; conformance vectors at 160 boundary still need to be written (Phase 1C deliverable).

## Lessons

This is the second post-merge fix in two phases that boils down to "domain separation on shared-key signing inputs." Phase 1B.0–1B.2's `0a48252` and now Phase 1B.3–1B.5's `[this commit]` both fixed precisely the same pattern: a new signing flow shipped with a `"type"`-discriminator argument in its ADR, and a CHECKLIST run BEFORE merge would have caught it. The mitigations going forward:

1. The corollary in CLAUDE.md "Crypto + state-machine design discipline" should be sharpened from "domain separation + length prefixes on signing inputs" to "ANY signing input where the key is shared with another protocol MUST be prefixed with `b\"prudent-<purpose>-v<n>\0\" ‖ len_be(field) ‖ field` — the `\"type\"` discriminator inside CBOR is defense-in-depth, never the primary defense." (Update applied alongside this commit.)
2. The security-review checklist (`feedback_security_review_checklist.md`) already covers this — items 1 and 2. The miss is the checklist not being run; embedding it in the pre-PR self-review is the actual remediation.

Adding a Lessons-Learned entry to ROADMAP §2 for "domain separation via type discriminator alone is insufficient — always use the explicit tag" is appropriate but deferred to the next ROADMAP update (this ADR records the pattern recurrence).
