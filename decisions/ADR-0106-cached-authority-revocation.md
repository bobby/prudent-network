# ADR-0106 — Recheck retained status before returning cached RAC liveness

**Status:** Accepted
**Date:** 2026-12-11
**Related:** #63, #80, #14, #72, #81; ADR-0100–0105

## Problem

`verify_rac` validates the cached membership context, exact credential binding,
signature and time ceiling but never consults current local status history.
It can therefore return liveness after another operation has already learned
that a member, TC, Delta or Group was revoked. Full authentication also reads
different buckets sequentially; a later fetch can overlap a newer observation
for an earlier bucket. Captured expiry alone cannot detect either change.

## Decision

Retain the complete issuer/URL/bucket/index references actually checked during
authentication, privately inside `AuthenticatedMembership`. Use a bounded,
immutable `KnownStatusReferences` type: 1–97 entries (VC + 32 TCs + 32 Deltas +
32 Groups), with every URL capped before storage/iteration. Its constructor
validates caller-built values; there is no mutable slice or empty/default form.
No new wire fields, CDDL, SQL schema, cryptographic construction or dependency
is needed: this query reads the existing authenticated local observations.

Require a `check_known` operation on every `StatusBucketProvider`, with no
default success or remote-fetch fallback. The stock signed provider queries
only its explicitly configured `StatusHistory`. Memory holds one history lock
for the complete batch. SQLite reads metadata and all requested observations in
one read transaction against the latest committed snapshot, not a stale process
cache. Cache decoded records only within that transaction. Reauthenticate
selected disk records with configured pins, at their original accepted times;
rebind full identities and indices. Check global observation-time floor and
selected-record consistency. Missing, corrupt, poisoned or unavailable history
is an error, never evidence of non-revocation. Existing bounded records, query
counts and byte caps apply before adversarial iteration/copying.

Known revoked bits deny even when their retained publications have expired.
A successful local query supplies only a restrictive `KnownStatusCeiling`:
the earliest selected retained status expiry. It does not authenticate a member
or renew any positive authority. After I/O the verifier requires current time
strictly before `min(original_authority, RAC_expiry, retained_status_ceiling)`.
A later record with a shorter expiry tightens the result; a refreshed record
cannot extend the original cached ceiling. Expired unrevoked local state cannot
be used to bypass this bound. Keep the original decision-clock floor as well.
The query is read-only: it does not manufacture a new publication/observation
time or update a member activity journal.

Run the retained-state check at the end of full membership authentication and
on every RAC verification before returning liveness. Keep `check_time()` a
pure temporal check; it is not a promise of continuing authorization or status
refresh. Add an async RAC-verification entry point that dispatches synchronous
history work to the blocking pool; madsim runs the same memory policy inline.
Capture injected time before dispatch, recheck after I/O and after join, and
return no expired result. Synchronous entry points remain for blocking callers.

The typed in-memory provider remains an explicit unauthenticated fixture and
checks its current injected buckets under one lock. Test wrappers must implement
or delegate the local query explicitly. A missing implementation cannot silently
fall back to network access or an empty volatile history.

## Verification and limits

Use real signatures/receipts, stock history and production verifier/RAC APIs.
Test all four authority types revoked after caching, sequential-source races,
unobserved remote updates, offline success within original bounds, shorter local
expiry, no extension by refresh, shared-list indices, errors/caps and async time
boundaries. Exercise actual SQLite independent connections, reopen, missing and
tampered rows, time floors and expired retained revocations. Demonstrate real
assertion failures when guards are removed and byte-identical restoration.
Keep all existing wire fixtures reproducible and run the complete local/CI lanes.

The query is a point-in-time local snapshot, not a lock on future revocations.
An update after its read point requires consumer renewal/withdrawal (#72).
Remote revocations never observed locally remain unknowable during a partition;
this does not complete outage policy, source completeness, restrictive-Delta
discovery, authenticated time/uncertainty, external restore anchors, key migration,
full Go credential semantics, independent review or the physical pilot. Protected
local storage assumptions from ADR-0102 still apply. #63/#80 and the milestone
remain open.

Lessons: L7–L12, L15, L18, L22–L28.
