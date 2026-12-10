# ADR-0040 — Review follow-up: L15 structural lock + project-wide domain-separation hardening

**COSE profile/signing status: Superseded by [ADR-0090](ADR-0090-strict-standard-cose-profile.md).** Unrelated raw-signature rules remain in force.

**Status:** Accepted
**Date:** 2026-05-20
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0033 (cross-credential L25 helpers), ADR-0035 (snapshot signer L25), ADR-0038 (L25 queue close-out), ADR-0039 (`prudent_core::address` + `four_pubkey_ikm`)

## Context

Three commits — `2332e6e` (Phase 1D close-out), `3a9d70a` (L25 queue close-out per ADR-0038), `333a875` (Phase 2A.0 address module per ADR-0039) — went through code review. The review surfaced a small set of issues across two themes, plus several smaller hygiene fixes:

1. **The L15 structural claim was stronger than what landed.** ADR-0039's commit message stated that with `four_pubkey_ikm` in place, "drift in the [four-pubkey] concat order is now a compile-level impossibility." That overstated the structure: `PubkeyThumbprint::from_pubkeys` streamed the four pubkeys into `Sha256::update` directly via four `hasher.update(...)` calls (`identity/thumbprint.rs:202–207`), while `four_pubkey_ikm` (`identity/keyset.rs:127–134`) built the same concat into a `Vec<u8>` for HKDF/SHA-1 callers. Two parallel byte-concat paths. The runtime canary `typed_and_bytes_produce_identical_thumbprint` caught drift between the typed and bytes shapes, but nothing structurally enforced that the two concat paths produced the same bytes. A future contributor reordering one set of `hasher.update` calls would not get a compile error.

2. **The domain-separation discipline was implemented eleven times (now thirteen with ADR-0038), each as a nine-line hand-roll.** Every `*_signing_input` helper consisted of `Sha256::new() → update(tag) → update((len as u32).to_be_bytes()) → update(payload) → finalize() → copy_from_slice`. With thirteen instances of identical boilerplate, a contributor swapping the length-prefix shape (`u32 BE` → `u64 LE`) or refactoring one helper for "clarity" could silently desync the bytes in one signing path. Concentrating the shape into one helper makes the discipline structural rather than convention-by-repetition.

3. **The regression guards locked the cross-failure property but not the bytes.** Each existing `l25_domain_tag_is_load_bearing` test asserted bidirectional sign-with-bare / verify-with-domain mismatch — but did not pin (a) the domain-tag literal bytes nor (b) the `u32 BE` length-prefix shape. A future contributor renaming `b"prudent-rac-v1\0"` to `b"prudent-rac-v2\0"` (without intentionally bumping the spec version) or moving from `u32 BE` to `u64 LE` would still pass these guards. The review correctly framed this as a project-wide gap, not specific to ADR-0038's four new helpers.

4. **Smaller hygiene findings**: dead `let _ = ED25519_SIG_LEN` line in `issuer/rac/server.rs`; weak `ReAffirmChallenge` deferral comment that said "no in-tree verifier" when the actual safety argument is "consumed out-of-tree, freshness enforced by echo fields"; the `wrong-keyset-001` negative address fixture's harness check was one-sided (`derived(seed_A) != claimed_address(seed_B)` only, no positive check that `expected_address` actually matched `derive(seed_B)`); the CGA `nonmatching_counter_at_sec_one_returns_pow_failed` test used `if let Err(..)` and would silently pass on a 1/65536 coincidence; two `address/` doc nits.

## Decision

### 1. L15 structural lock — `PubkeyThumbprint::from_pubkeys` routes through `four_pubkey_ikm`

`identity/thumbprint.rs::PubkeyThumbprint::from_pubkeys` is rewritten to call `super::keyset::four_pubkey_ikm` and then `Sha256::digest(&ikm)`. The byte concatenation `ed25519 ‖ mldsa ‖ x25519 ‖ mlkem` now exists in exactly one code path (`identity/keyset.rs:127–134`). A future contributor reordering the concat in `four_pubkey_ikm` automatically reorders the thumbprint input too — drift between admission (thumbprint / VC subject / root election) and mesh (HKDF IID / ORCHIDv2 / CGA) is a single-helper change rather than a coordination problem across two implementations.

**Allocation cost:** one extra `Vec<u8>` of 2560 bytes per thumbprint computation. Thumbprints are computed at credential boundaries and at root-election rounds, not in hot loops; the allocation is dominated by the SHA-256 / HKDF / ML-DSA work that follows. The structural single-source-of-truth is worth the alloc.

**Test discipline:** `bytes_thumbprint_matches_locked_vector` (`PUBKEY_THUMBPRINT_ALL_ZERO_STAND_INS`, the L5 cross-language canary against `python3 -c "import hashlib; print(hashlib.sha256(b'\\x00' * 2560).hexdigest())"`) plus `typed_and_bytes_produce_identical_thumbprint` continue to pin the result; neither test relied on the internal implementation, so both pass under the new structure unchanged.

### 2. `prudent_core::codec::domain_separated::domain_separated_digest` helper

New module `prudent_core::codec::domain_separated` defines:

```rust
pub const DOMAIN_SEP_LEN_PREFIX_BYTES: usize = 4;
#[inline]
pub fn domain_separated_digest(tag: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(tag);
    h.update((payload.len() as u32).to_be_bytes());
    h.update(payload);
    let out = h.finalize();
    let mut a = [0u8; 32];
    a.copy_from_slice(&out);
    a
}
```

All thirteen single-payload `*_signing_input` helpers are rewritten as one-line calls to `domain_separated_digest(TAG, payload)`. Coverage:

| Helper (file) | Domain tag |
|---|---|
| `member_vc_signing_input` (`credentials/member_vc.rs`) | `b"prudent-member-vc-v1\0"` |
| `x_site_tc_signing_input` (`credentials/x_site_tc.rs`) | `b"prudent-x-site-tc-v1\0"` |
| `federation_group_signing_input` (`credentials/federation_group.rs`) | `b"prudent-federation-group-v1\0"` |
| `capability_delta_signing_input` (`credentials/capability_delta.rs`) | `b"prudent-capability-delta-v1\0"` |
| `rac_signing_input` (`credentials/rac.rs`) | `b"prudent-rac-v1\0"` |
| `offer_signing_input` (`credentials/offline_offer.rs`) | `b"prudent-offline-offer-v1\0"` |
| `psk_envelope_signing_input` (`credentials/meshcore_psk.rs`) | `b"prudent-meshcore-psk-v1\0"` |
| `status_snapshot_signing_input` (`status_list/snapshot.rs`) | `b"prudent-status-snapshot-v1\0"` |
| `status_list_bucket_signing_input` (`status_list/bucket.rs`) | `b"prudent-status-list-bucket-v1\0"` |
| `disaster_batch_signing_input` (`disaster/batch.rs`) | `b"prudent-disaster-batch-v1\0"` |
| `disaster_officer_set_signing_input` (`disaster/officer_set.rs`) | `b"prudent-disaster-officer-set-v1\0"` |
| `signing_input_over` (`disaster/log_entry.rs`) | `b"prudent-disaster-log-v1\0"` |
| `site_root_signing_input` + `officer_signing_input` (`disaster/authorization.rs`) | `b"prudent-disaster-auth-v1\0"` |

The multi-field signing inputs — `proof_signing_input` (`reaffirmation/mod.rs`, fields: `nonce ‖ ts ‖ vc_id ‖ site_did`) — remain hand-written because their multi-field shape needs explicit `u32 BE` length prefixes per variable-length field plus fixed-width big-endian encoding for u64 fields. The hand-written form follows the same discipline as `domain_separated_digest` and is byte-compatible.

### 3. Project-wide tag-bytes + length-prefix-shape pin

`codec::domain_separated::tests::project_wide_tag_and_length_prefix_pin` is a single test that locks all thirteen domain tags against externally-witnessed SHA-256 hex digests, computed via Python:

```text
python3 -c "import hashlib; tag = b'prudent-rac-v1\\x00'; payload = b'prudent-l25-pin\\x01'; \
  print(hashlib.sha256(tag + len(payload).to_bytes(4, 'big') + payload).hexdigest())"
```

What this pins:
- **The tag literal bytes** — `assert_eq!(TAG, b"prudent-...-v1\0")` per row.
- **The length-prefix shape** — `u32 BE` is the project invariant. Any move to `u64`, `LE`, or padded prefix changes every digest in the table.
- **The SHA-256 implementation** — drift in the dep (`sha2` crate) or its underlying primitives produces different digests.
- **Coverage** — thirteen rows; adding a fourteenth tag requires extending the table, making new tag additions a visible PR event.

Additionally, `codec::domain_separated::tests::external_witness_empty_payload_under_test_tag` pins the helper's shape against a Python-computed digest for the `(b"prudent-test-v1\0", b"")` input, so the helper itself has a cross-implementation canary independent of the per-tag table.

The original per-helper `l25_domain_tag_is_load_bearing` regression guards are retained unchanged — they continue to lock the bidirectional sign/verify cross-failure property and are the live "this helper participates in the L25 discipline" assertion at each call site. The project-wide pin adds the byte-shape layer underneath.

### 4. Small fixes

- **Dead code removed** — `crates/prudent-admission/src/issuer/rac/server.rs:208` `let _ = ED25519_SIG_LEN;` removed; the import is also removed because the const has no other use in this file.
- **`ReAffirmChallenge` deferral comment strengthened** — `server.rs:202–205` now spells out the actual safety argument: the envelope is consumed by an out-of-tree wallet (so the signature IS being checked, just not in-tree); freshness/replay-resistance comes from `challenge_id` + `nonce` + `site_timestamp` + `valid_until` echoes that the proof verifier (in-tree, in the same module) validates under the single-use challenge store and the domain-separated `RAC_PROOF` helper. The bare-payload signature does not participate in any security gate this server enforces. ADR-0038 §"Open issues" item 1 remains the tracked queue item.
- **Wrong-keyset negative fixture is now two-sided** — `spec/vectors/address/negative/wrong-keyset-001.cbor` gains a `wrong_seed` field carrying seed B (the keyset that `expected_address` was actually built from). The conformance harness at `crates/prudent-conformance/tests/address_vectors.rs::negative_wrong_keyset_does_not_match_derived` asserts both `derive(seed) != expected_address` (negative side, the wrong-keyset is rejected) AND `derive(wrong_seed) == expected_address` (positive side, the fixture is provably "correct for the wrong keyset", not just "anything random"). A contributor who replaces `expected_address` with random bytes now fails the positive half.
- **CGA `nonmatching_counter` test is deterministic** — `crates/prudent-core/src/address/cga.rs::nonmatching_counter_at_sec_one_returns_pow_failed` scans counters `0..=15` and asserts at least one produces `CgaPowFailed { expected_zero_bits: 16 }`. Probability all sixteen coincidentally satisfy is `(1/65536)^16 ≈ 10^-77`. The `if let Err(..)` silent-pass path is gone.
- **Address module doc nits** — `iid.rs::derive_address_rfc4193`'s layout docstring now uses the same arithmetic form (`1..1 + 5`, `1 + 5..16`) as the code. `orchidv2.rs::derive_address_orchidv2`'s post-loop comment is reduced to one line that states the invariant (leftmost 100 digest bits at address bits 28..128).

## Consequences

**Positive:**

- The "L15 single code path" claim now matches reality. The `four_pubkey_ikm` helper is the structural anchor for the four-pubkey concat order. Drift between admission and mesh becomes a one-line change in one helper rather than a coordination problem across two crates.
- The domain-separation discipline is enforced by structure (one helper) plus a single conformance table (thirteen tag-bytes + hex pins). A regression in any layer — tag bytes, length-prefix shape, SHA-256 implementation — surfaces in one test that's easy to read and triage.
- Adding a new domain tag now requires extending the project-wide pin table, which makes new tags a visible PR event and forces a fresh external-witness digest computation per addition. This is the right friction for security-relevant additions.
- The two small test improvements (CGA determinism, wrong-keyset two-sidedness) close two narrow false-pass paths the review surfaced. Both fail mode = "test silently passes when it should fail"; both are now deterministic.

**Negative:**

- `PubkeyThumbprint::from_pubkeys` now allocates a `Vec<u8>` of 2560 bytes per call where the previous implementation streamed into SHA-256. Allocation cost is dominated by the SHA-256 / HKDF / ML-DSA work that follows in any realistic call site; thumbprints are not computed in hot loops. The structural single-source-of-truth is worth the alloc. If a future profiler shows this is a measurable hot path, the fix is to factor a shared `fn stream_canonical_concat<H: Update>(...)` and call it from both `from_pubkeys` and `four_pubkey_ikm` — that's still one helper, just streaming.
- The `proof_signing_input` helper continues to hand-roll the `Sha256::update` sequence because its multi-field shape doesn't fit the single-payload signature of `domain_separated_digest`. The shape matches the convention (versioned tag + per-field `u32 BE` length prefix + fixed-width big-endian for u64 fields), and the helper's docstring documents the layout. A future "domain-separated multi-field digest" helper that takes a tag plus a slice of `(field_kind, bytes)` tuples could collapse this too; deferred until a second multi-field signing flow lands, to avoid premature abstraction.

**Residual risk** — none load-bearing. The thirteen domain tags are now triple-locked: by `assert_eq!` in the project-wide pin, by externally-witnessed hex digest, and by each helper's individual `l25_domain_tag_is_load_bearing` cross-failure guard.

## Alternatives considered

- **Augment each existing `l25_domain_tag_is_load_bearing` guard with a tag-byte assert + hex pin, no project-wide table.** Considered. Rejected for two reasons: (a) it duplicates the hex pin nine times (the existing guards live alongside the helpers) and risks drift between rows; (b) adding a new tag requires writing a new guard from scratch, with no central inventory of "which tags exist." The project-wide table makes the inventory explicit.
- **Move the `domain_separated_digest` helper into `prudent_core::crypto` instead of `prudent_core::codec`.** Considered. Rejected: the helper's purpose is to be the canonical signing-input *codec shape* (tag + length prefix + payload), not a crypto primitive. `codec::cbor` and `codec::cose` are its peers; `codec::domain_separated` reads naturally alongside.
- **Factor a streaming-style helper (`DomainSeparatedHasher::new(tag).field(...).finalize()`) and use it everywhere including `proof_signing_input`.** Considered. Rejected as premature: only one multi-field helper exists today; collapsing it into a stream builder would add an abstraction without removing a duplication. Reconsider if a second multi-field flow lands.
- **Skip the project-wide pin and rely on the individual guards.** Rejected — the review specifically called out that the guards lock the cross-failure property but not the bytes or the prefix shape. The pin closes that gap.

## Implementation notes

- New module: `crates/prudent-core/src/codec/domain_separated.rs` (~150 lines including tests + docstrings).
- Modified files (helper migration, one or two lines each plus an import swap): `credentials/{member_vc,x_site_tc,federation_group,capability_delta,rac,offline_offer,meshcore_psk}.rs`, `status_list/{snapshot,bucket}.rs`, `disaster/{batch,officer_set,log_entry,authorization}.rs`.
- Modified files (L15 structural lock): `identity/thumbprint.rs` (`from_pubkeys` body), `identity/keyset.rs` (docstring update).
- Modified files (small fixes): `crates/prudent-admission/src/issuer/rac/server.rs` (dead-line + comment), `crates/prudent-core/src/address/{cga,iid,orchidv2}.rs` (test + doc nits), `crates/prudent-conformance/tests/address_vectors.rs` (two-sided harness), `crates/prudent-core/examples/gen-address-vectors.rs` (`wrong_seed` field), `spec/vectors/address/negative/wrong-keyset-001.cbor` (regenerated).
- Three CI lanes green at this commit: workspace (`cargo test --workspace --release`), `--no-default-features` (L22), madsim multi-seed (ADR-0009).

## References

- ADR-0033 — cross-credential L25 domain separation (the original "every credential type needs a domain-separated signing input" decision; ADR-0040 hardens its enforcement)
- ADR-0035 — snapshot signer (L25 day-one for `StatusSnapshot`)
- ADR-0038 — L25 queue close-out (Rac + DisasterBatch + DisasterOfficerSet + StatusListBucket; ADR-0040 absorbs the "should pin tag bytes + length prefix shape" follow-up the ADR-0038 review surfaced)
- ADR-0039 — `prudent_core::address` module (the commit that introduced `four_pubkey_ikm` and the L15 structural-claim gap ADR-0040 closes)
- `feedback_domain_separation.md` — the memory rule that drove the original L25 helpers and now drives this hardening
- `feedback_no_security_rule_relitigation.md` — the meta-rule: if the discipline applies, implement it structurally rather than rely on "the discipline applies, trust me"
