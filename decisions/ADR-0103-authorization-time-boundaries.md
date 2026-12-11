# ADR-0103 — Recheck time at authorization publication boundaries

**Status:** Accepted
**Date:** 2026-12-11
**Related:** #63, #80, #14, #57, #72; ADR-0100, ADR-0101, ADR-0102

## Problem

An injected timestamp is a snapshot, not a clock for a blocking operation. The
current verifier, RAC issuer, revocation poller and mesh admission exchange can
start with fresh evidence and publish a successful result after source/storage
I/O or a peer exchange crosses its expiry. Queueing a blocking worker does not
refresh the timestamp. Checkpoint caches also classify future observations as
zero-age and do not export the deadline of the evidence actually consumed.

## Decision

Introduce a shared per-operation decision clock backed by the existing injected
`Clock`. Sample before dispatch and after blocking work. A shared atomic floor
rejects regression between samples, including cloned decision contexts. No
internal wall clock, environment or randomness enters policy code. A decision
clock is a caller assertion of time, not authenticated time or an uncertainty
bound. `SystemClock` remains an explicit production boundary; deterministic
fixtures supply `FixedClock`.

Require live injected clocks at membership-verification, RAC issuance and peer
admission entry points; remove raw timestamp-only authorization overloads.
Retain timestamped pure evidence-query APIs, whose output is not an application
grant. Each authorization pipeline accumulates the earliest consumed authority
deadline: VC, TC, Group, Delta, status bucket and checkpoint freshness. Require
current time strictly before that deadline before publishing a result. Preserve
all original signature, reference, capability and rollback checks. Start-time
validity checks plus non-regression protect not-before bounds.

Return private validity state with authenticated membership/application results.
After async peer-result exchange and queued admission work, recheck that state
before making the peer usable. Do not extend a result by rereading a newer file
or checkpoint after the original proof was verified. Existing-session renewal
and effective withdrawal remain #72; this is the fresh-admission boundary.

Checkpoint lookup exports the specific half-open freshness deadline alongside
the authenticated checkpoint. Future observations and overflowing deadlines
fail closed, visibly. Normal and already-selected disaster TTLs remain distinct;
this does not authorize disaster entry or authenticate a file receipt timestamp.
Apply the captured checkpoint deadline to every consumed membership/path receipt.

RAC request/proof rechecks current membership and time after blocking work and
signing. Challenge redemption checks time under the store's atomic consumption
boundary, after any preceding I/O, before consuming the exact snapshot. An
expired/regressed request at that boundary preserves the challenge. Suppress an
expired response even if a valid redemption committed before a delayed response;
never resurrect a committed single-use token as compensation. Initial and
current authority/challenge deadlines still cap the signed response.

The poller run loop supplies its configured live clock; direct ticks require an
explicit decision-clock context. It validates the consumed status
deadline and end-time expiry filtering before atomically publishing state. Failed
checks publish nothing and preserve the last-good state (#57). Serialize commit
accounting/generation and reject publication time regression. Keep blocking
source work off the async executor and keep identical policy under madsim.

## Contracts and remaining gates

These are local API/state-machine changes, not new inter-node encodings. Existing
CDDL and wire fixtures remain unchanged. Cached state and time results contain
no new membership/event journal. Do not add raw-time compatibility authorization
paths or silently create an exact/frozen clock for production callers.

External monotonic anchors, authenticated time/uncertainty, suspend/reboot clock
continuity, authorized restore/key migration, operation-specific outage policy,
known-local-revocation overrides, authoritative publication completeness and
session withdrawal remain #63/#80/#14/#72. A per-operation floor is not durable
whole-store rollback protection. No flag extends a status bucket's signed expiry.

## Validation

Use production APIs with injected clocks advanced by source/store callbacks or
controlled peer exchanges. Prove denial when status, member, path, Delta, Group,
checkpoint, challenge or RAC authority expires during work; reject clock
regression and exact expiry. Prove no failed poll publication or prematurely
consumed challenge, and a valid retry when appropriate. Include successful
progress within the window and both synchronous/async production paths. Run
tokio and checked simulation seeds, consumer feature/no-default/parser/no-std,
lint/docs, locked-fixture regeneration, independent Go/CDDL and security gates.

Lessons: L7–L12, L15, L18, L22–L28.
