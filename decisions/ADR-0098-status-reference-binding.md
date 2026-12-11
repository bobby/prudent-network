# ADR-0098 — Bind status references to issuer and bucket identity

**Status:** Accepted
**Partially superseded by ADR-0101:** mandatory timed fetches, signed validity/generation and in-process rollback checks extend this reference binding. Durable restart/time policy remains open.

**Date:** 2026-12-11
**Related:** #80, #67, #57, #14, #72; ADR-0095, ADR-0096; L1, L2, L3, L5, L7, L9, L11, L12, L18, L22, L23

## Problem

At `bfe3b855`, signed credentials select status by URL and bit index. The
returned bucket carries a signed bucket number, but the reference has no
expected number to compare against it. A signature from the expected issuer
therefore does not establish that the bucket covers the selected credential.
A URL is a locator, not an authenticated bucket identifier; parsing a number
from its spelling would invent a binding absent from the signed credential.

The admission engine now binds bucket issuer per URL use, including cache hits.
The common RevocationPoller has a separate fetch/decompress loop that does not
perform this issuer binding. Reusing a cached URL must not erase either expected
issuer or bucket identity when different credentials use the same locator.

## Decision

Add mandatory u32 `bucket` to StatusListRef alongside `bucket_url` (at most 512
UTF-8 bytes) and `bucket_index` (u32). The credential's own authenticated issuer,
canonical list URL and number identify its bucket. List namespaces matter:
member, TC and Group lists can each have a bucket numbered zero. Add mandatory
`bucket_url` to the signed StatusListBucket payload and compare its exact full
string to the credential's reference as well. An issuer/number pair alone is
insufficient. The canonical logical URL stays fixed when a transport mirror or
file adapter changes physical delivery; changing that signed identifier requires
reissuing the credential/reference and is not an implicit cache migration. All MemberVC, X-Site TC and Federation
Group claims sign that reference. The constructor requires all three fields;
the strict decoder requires exactly those fields. Purge the old two-field
format and constructor rather than infer a number from a URL or default to 0.

Use one status-check helper in the verifier, common poller and configured RAC liveness checks. For every use:
validate reference bounds; fetch/authenticate once per URL for the current
operation; compare the returned issuer, signed canonical URL AND bucket number to the credential's
expected values; decompress within the bucket cap; query the selected index.
Retain issuer and bucket number with the cached bits and rebind on every hit.
The SignedStatusProvider also checks the requested canonical URL after signature verification, so direct fetch callers cannot accept a signed record for another list. A signed-but-wrong bucket is a discriminated StatusError, including in a chain
hop or Group failure. A malformed typed reference must not bypass the URL cap.
No index truncation or URL-filename parsing is used.

Preserve the poller's existing all-or-nothing failure posture. Validate status
for every registered member, including expired ones as before, before committing
active-set/delta/generation/channel state. A mismatch aborts that tick without
publishing partial results or consuming the previous state. One fetch and one
decompression per unique URL remain sufficient. Per-bucket isolation and bounded
last-good freshness require #57's separate ADR; this change does not choose that
policy by accident.

This is the reference-binding step of #80, not the completion of that issue.
The subsequent required work is signed freshness/time policy (nominal/disaster,
clock uncertainty and async source boundaries), durable monotonic update/known
revocation state across restart, cold-start provenance, rejected refresh and
production sources. A valid issuer/URL/number binding does not prove freshness or stop
same-bucket rollback. Do not claim those guarantees from this change or close
#80, #67, #57, #14 or #72.

## Verification and rollout

Use production Verifier and SignedStatusProvider tests for wrong buckets at
member, first/intermediate/tail link and Group positions, plus cache-hit binding.
Test poller foreign issuer/wrong bucket, mixed expectations at one URL, unchanged
last-good state on failure, successful recovery and one-fetch-per-URL behavior.
Keep temporal/log/signature constraints valid in those fixtures so they test the
intended gate. Lock old missing-number rejection witnesses with valid signatures;
validate actual claim schemas independently with CDDL. Update all generators and
compare other vector bytes. Run both runtime lanes, no-default/consumer features,
clippy/docs and the independent oracles before publishing the stacked PR.

The existing RAC API still makes its status source optional and does not recheck
status when consuming the proof. Its challenge consumption/secret-comparison flow
also needs the #63 state-machine work. Binding a configured source does not fix
those gaps or make that issuance path pilot ready.

No new private-key owner or primitive is introduced. Status signature algorithm
coverage remains #79; existing-session withdrawal and confidential carrier
disclosure remain separate milestone gates.
