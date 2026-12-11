# ADR-0101 — Signed status freshness and in-process rollback rejection

**Status:** Accepted; storage/constructor decision superseded by ADR-0102 (freshness and transition rules retained); time/publication API superseded by ADR-0103 (other rules retained)
**Date:** 2026-12-11
**Related:** #80, #63, #14, #57, #67, #72, #79; ADR-0098, ADR-0100

## Decision

Replace the pre-release status bucket with an exact ten-field map. Add mandatory
u64 `generation` and `valid_until`. Every publication, including expiry refresh,
increments generation without wrapping; an exhausted list requires a new
namespace/reference and credential reissuance. A generation identifies the entire canonical signed
payload. Require `issued_at < valid_until` and a signed interval of at most
86,400,000 ms. This enforces the existing <=24-hour single-algorithm exception;
freezing allocation does not freeze revocation or exempt a bucket from expiry.
No old map, inferred generation or unsigned receipt timestamp is accepted.

Require the expected issuer, complete StatusListRef and caller-supplied current
time on every provider fetch. The stock signed provider verifies the selected
COSE purpose and pinned key, binds issuer/canonical URL/number, validates the
signed interval at the supplied time, and bounds/decompresses before accepting
an observation. The verifier/poller recheck bounds, binding and time independently
for typed provider implementations too. Validity is half-open:
`issued_at <= now_ms < valid_until`. Future buckets and expired buckets fail;
fetching an old file again never refreshes its signed expiry. The synchronous
API requires the caller's time to be current for the operation; there is no
internal OS clock or automatic disaster-mode widening.

Within a stock signed-provider instance, atomically retain each accepted list's
latest generation, publication time, frozen flag, size, exact-payload digest and
all known revoked bits. Reject lower generations; same-generation payload
changes; publication-time rollback; size changes; unfreezing; and clearing any
known revoked bit. Identical replays are allowed only while signed freshness
holds. Compare and replace under one lock, so concurrent readers cannot both
commit incompatible updates. All checks finish before mutation. Rejected
refreshes preserve accepted state. Bound both record count (1024) and total
inflated history (16 MiB); exhaustion is an explicit error, never eviction.

Fetch returns a whole authenticated bucket; consumers range-check selected bits.
Expired poller members still fetch/bind the bucket without querying their bit,
preserving ADR-0098 and #57.

The expected issuer and reference are inputs to fetch, so signed-but-unrelated
evidence cannot consume rollback state. Provider clones share the same state
through Arc; reconstructing a provider does not restore it. This is explicit
**in-process** protection, not durable restart protection. The next required
#80 work must persist authenticated provenance and monotonic observations before
exposing accepted state, handle missing/corrupt/rolled-back stores and publisher
key epochs, and integrate the stock daemon's provisioning. Do not claim cold-start
rollback safety from this cache.

The membership authority ceiling also includes every status bucket's signed
expiry. A challenge or RAC cannot outlive the original or proof-time status
observation. This is a deterministic authority ceiling, not session withdrawal.

Preserve #57's all-or-nothing poller publication posture and last-good snapshot on
failure. Expired evidence cannot create fresh admission or a new poller snapshot;
consumer/session withdrawal at an expired last-good snapshot remains #57/#72.
Keep errors discriminated; the existing production poll-failure counters see
them. Do not silently select per-bucket isolation in this change.

A newer publication that has never been observed can still be withheld until
the accepted signed expiry. These checks do not prove the publisher has no
newer revocation or establish authoritative feed completeness (#14).

## Remaining time and disaster contract

This implements nominal signed freshness only. An exact `now_ms` remains a
caller assertion, not proof of trusted time. Bounded clock uncertainty,
post-I/O clock sampling/deadlines, durable clock floors, authenticated time
sources and restart/heal policy remain #63/#80/#14 gates. Uncertainty must not be
represented by silently resetting observation time or extending a signed expiry.
Disaster activation does not relax this bucket lifetime. The existing 30-day
outage goal requires separately authenticated, explicitly authorized disaster
snapshot/policy evidence; the current Ed25519 bucket alone does not supply that
PQ or outage guarantee. Resolve its algorithm coverage in #79 before claiming
30-day protected status. No sensitive-pilot readiness is claimed.

## Evidence required

Production signed-provider, verifier, RAC and poller tests for future/expired
buckets, exact boundaries, old/overlong wire intervals, same-generation changes,
revocation resurrection, frozen/size/time rollback, rejected-refresh recovery,
concurrent observations and state caps. Keep other signature/receipt/credential
gates valid. Independently verify signed shape/semantic witnesses, regenerate
vectors without unrelated drift and run all workspace/feature/runtime lanes.

Lessons: L1–L3, L5, L7, L9, L11, L12, L18, L22, L23, L25, L26.
