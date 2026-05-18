# ADR-0014 — Phase 1A.0–1A.3 review follow-ups

**Status:** Accepted
**Date:** 2026-05-18
**Deciders:** Bobby Calderwood
**Related:** ADR-0010 (1A.0 scaffold), ADR-0011 (credentials), ADR-0012 (status list), ADR-0013 (did_resolver)

## Context

A code review of commits 5a7bcf1, b0b555f, f88610d, 8b3c924, c8a6918 surfaced one HIGH finding, three MEDIUM findings, several LOW findings, and a set of test-coverage gaps. The HIGH finding was load-bearing: a single shared `MAX_CREDENTIAL_PAYLOAD = 64 KiB` cap was being applied (via `credentials::open_map`) to every artifact including `StatusSnapshot`, which legitimately reaches ~600 KiB near the documented `MAX_BUCKETS_PER_SNAPSHOT`. The review also flagged the L15 cross-protocol binding check as deferred-only-in-prose (`MemberVC::decode_payload` accepted any `subject_pubkey_thumbprint` regardless of the embedded keyset).

This ADR records the follow-up commit that addresses all in-scope findings.

## Decision

Land a single follow-up commit that:

1. **Per-artifact L7 payload caps** (HIGH). Replace the implicit shared cap with explicit per-artifact constants threaded through a new `open_map_with_limit(payload, max_bytes)` helper. New constants:
   - `MAX_CREDENTIAL_PAYLOAD` = 64 KiB (unchanged; sized for the five credential shapes).
   - `MAX_BUCKET_PAYLOAD` = 64 KiB (`status_list::bucket`).
   - `MAX_SNAPSHOT_PAYLOAD` = 1 MiB (`status_list::snapshot`).
   - `MAX_MUTATION_PAYLOAD` = 1 KiB (`status_list::mutation`).
2. **L15 binding check at decode** (MEDIUM, moved out of "deferred to 1A.5"). `MemberVC::decode_payload` now recomputes `KeySetBytes::thumbprint(&subject_keys)` and rejects with `CredentialError::L15ThumbprintMismatch` if it disagrees with the field-supplied `subject_pubkey_thumbprint`. Verifier (1A.5) no longer has to remember this step.
3. **Per-field byte caps on every string/byte extraction site** (L7). Add `extract_string_capped(map, key, max_len)` and `extract_bytes_capped(map, key, max_len)`. Every prior `extract_string(...)` and `extract_bytes(..., None)` call site is migrated to the capped variant with a field-specific bound (`MAX_DID_URI_LEN` for issuer/subject DIDs, `MAX_BUCKET_URL_LEN` for status-list URLs, `MAX_TYPE_DISCRIMINATOR_LEN` for `type` discriminators, `MAX_STH_SIG_LEN` for STH signatures, `MAX_ROUGHTIME_PROOF_LEN` for the opaque Roughtime field).
4. **`DecompressedBucket` handle** (MEDIUM). `StatusListBucket::decompress() → DecompressedBucket` returns an owned handle with O(1) `is_revoked(index)`. The existing `is_revoked` method on `StatusListBucket` is retained as a convenience but now delegates through `decompress()` and is documented as a footgun for batch use.
5. **Self-issued X-Site TC rejected at decode**. `XSiteTC::decode_payload` rejects `issuer == subject` with `CredentialError::SelfIssuedXSiteTC` (verifier 1A.5 chain walker would otherwise loop on it).
6. **FederationGroup dedup + discriminated variants**. `member_sites` containing duplicates is rejected with `CredentialError::DuplicateGroupMember`; the prior "exceeds MAX_GROUP_MEMBERS" `WrongField` is replaced by a dedicated `CredentialError::TooManyGroupMembers(usize)` (L11 discrimination).
7. **`DidResolver::resolve_with_body` + stale-entry eviction**. Returns `(DidDocument, Bytes)` atomically rather than the racy `resolve` + `cached_body` two-call dance. Stale TTL entries are evicted before re-fetch so `cache_stats()` reflects real freshness. Two `#[cfg(test)]` helpers (`prime_cache_for_test`, `lookup_fresh`) make TTL expiry testable without sleeping.
8. **Cleanups**: drop `decode_keyset_at` clone (parameterise `decode_keyset(map, key)`); remove the two `let _ = ...` unused-import suppression hacks (`rac.rs`, `snapshot.rs`); remove the now-dead `.min(MAX_BUCKET_SIZE/8)` in `decompressed_bits`; rename `round_trip_preserves_seq_monotonicity_check` to reflect what it actually tests + add `gap_in_seq_is_visible_to_caller` for the verifier-contract shape.

### Test coverage added

prudent-core lib: 90 → 101 unit tests (+11). Added:
- `member_vc`: L15 thumbprint-mismatch, oversize STH sig, oversize issuer string.
- `x_site_tc`: self-issued rejection, three-link chain L8 subset.
- `federation_group`: duplicate-member, too-many-members.
- `status_list::bucket`: byte-boundary bits (idx 7/8, 63/64, 131_070/131_071), `DecompressedBucket` handle correctness.
- `status_list::snapshot`: oversize roughtime_proof, **decode at `MAX_BUCKETS_PER_SNAPSHOT`** (the HIGH finding's regression test).
- `status_list::mutation`: gap-visible contract for verifier consumption.

prudent-admission lib: 17 → 19 unit tests (+2). Added:
- `did_resolver::fetch`: TTL-expiry marks entry stale (synthetic past timestamp).
- `did_resolver::signature`: envelope wrapping payload between document-cap and envelope-cap verifies (locks the boundary).

## Consequences

**Positive.**
- L15 binding is enforced at the type/decode layer, not deferred. A malformed VC that lies about thumbprint no longer round-trips cleanly.
- The status-snapshot HIGH finding is gone: a regression test at `MAX_BUCKETS_PER_SNAPSHOT` is now in CI, locking the per-artifact cap discipline.
- L11 discrimination improves: every previously-generic `WrongField` for too-many/duplicate/self-issued cases now has a dedicated variant.
- `DecompressedBucket` eliminates the per-VC re-inflation footgun before 1A.5 builds a verifier that walks N-credential chains against the same bucket.

**Negative / residual.**
- `extract_string_capped` does not prevent allocation; it bounds it. The dcbor decoder still allocates the full string before the caller's cap fires. The outer per-artifact `open_map_with_limit` cap is the real allocation bound; per-field caps are L11 discrimination.
- CDDL-vs-Rust byte-equality (the L1 oracle) remains unwired — landing it is a separate workstream (`prudent-conformance` integration with the new CDDL files). The size caps still live only in Rust, which the CDDL files acknowledge.
- Status-list bucket long-validity exposure (a frozen bucket's Ed25519 sig has no spec-defined expiry) is not addressed here — it's a spec change that belongs in ADMISSION.md, not a code follow-up.

## Implementation notes

Files changed:

- `crates/prudent-core/src/credentials/mod.rs` — new caps, new error variants, `open_map_with_limit`, `extract_string_capped`, `extract_bytes_capped`.
- `crates/prudent-core/src/credentials/member_vc.rs` — L15 check; `decode_keyset` generalised; capped extractors throughout.
- `crates/prudent-core/src/credentials/x_site_tc.rs` — self-issued rejection; `decode_keyset_at` dropped.
- `crates/prudent-core/src/credentials/rac.rs` — capped extractors; unused-import hack removed.
- `crates/prudent-core/src/credentials/capability_delta.rs` — capped issuer extract.
- `crates/prudent-core/src/credentials/federation_group.rs` — dedup, `TooManyGroupMembers` / `DuplicateGroupMember`.
- `crates/prudent-core/src/status_list/bucket.rs` — `MAX_BUCKET_PAYLOAD`, `DecompressedBucket`, dead-min removed, `extract_bytes_capped` for bitstring.
- `crates/prudent-core/src/status_list/snapshot.rs` — `MAX_SNAPSHOT_PAYLOAD`, `MAX_ROUGHTIME_PROOF_LEN`, capped extractors, unused-import hack removed.
- `crates/prudent-core/src/status_list/mutation.rs` — `MAX_MUTATION_PAYLOAD`, test rename + gap-detection contract.
- `crates/prudent-core/src/status_list/mod.rs` — re-export `DecompressedBucket`, new constants.
- `crates/prudent-admission/src/did_resolver/fetch.rs` — `ResolvedDocument`, `resolve_with_body`, stale-entry eviction, test seams.
- `crates/prudent-admission/src/did_resolver/mod.rs` — re-export `ResolvedDocument`.
- `crates/prudent-admission/src/did_resolver/signature.rs` — boundary-locking test.

CI: all seven lanes green at the resulting commit.

## Alternatives considered

- **Make `extract_string` cap at `MAX_DID_URI_LEN` by default**, with an `_unbounded` variant. Rejected: silent default-cap is footgunny; every call site benefits from explicit per-field reasoning.
- **Replace `is_revoked` on `StatusListBucket` entirely with `decompress().is_revoked()`**. Rejected: keep the existing API for callers who only need one query, but redirect it to delegate through `decompress()` so the footgun is at least architecturally consistent.
- **Introduce a generic `Clock` trait for `DidResolver` TTL testing**. Rejected as over-engineered for one test; the `#[cfg(test)]` cache-prime helper is enough.
- **Move L15 thumbprint check entirely to 1A.5 verifier**. Rejected: type-system-level enforcement at decode is cheaper and prevents drift.

## References

- ADRs 0010 / 0011 / 0012 / 0013 — Phase 1A.0 → 1A.3 landings being patched.
- `ROADMAP §2` lessons **L7** (size caps at decode), **L8** (capability subset), **L11** (discriminated errors), **L15** (cross-protocol identity binding).
- `ADMISSION.md §3.2, §3.3, §3.5, §5.1, §8.1, §9, §11`.
