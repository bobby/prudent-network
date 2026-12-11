# ADR-0099: Bounded, validate-before-redeem RAC challenges

**Status:** Accepted; time/publication API superseded by ADR-0103 (other rules retained)

**Partially superseded by ADR-0100:** full membership evidence replaces the raw
registry/optional source and supplies content binding and authority ceilings. Its
wire/profile revision replaces the old proof input. Bounded snapshot redemption
and exact nonce/ID retention remain in effect. The remaining-gate inventory below
records the state at ADR-0099, not current completion.
**Date:** 2026-12-11
**Deciders:** Prudent maintainers (implementation review)
**Related:** ADR-0018, ADR-0098, #63, #80

Partially supersedes ADR-0018's challenge-store, replay and Bloom-filter decisions.
Tracks #63. Depends on ADR-0098 for configured status-reference binding.

## Problem

The RAC server removed a challenge before checking proof echoes, time, member
lookup or signature. Rejected proofs could therefore consume a legitimate
member's challenge. The cache also overwrote duplicate IDs, grew without a
bound, compared secret nonces with ordinary equality, and panicked on mutex
poisoning. Documentation described a nonce Bloom filter that no longer existed.

## Decision

Use a non-consuming lookup, validate the proof and prepare the signed response,
then atomically redeem the exact lookup snapshot. Each insertion has a checked,
monotonically increasing revision. Redemption compares the ID, revision and all
cached fields and changes only an active record to redeemed. Concurrent valid
proofs release at most one response. A stale snapshot cannot redeem a replacement,
including a byte-identical replacement after expiry and eviction. Store failure
or a losing redemption releases no response. Remove the consuming `take` API.

Retain redeemed records until their original challenge expiry. Reject both
duplicate IDs and duplicate nonces among all retained records. This exact bounded
set replaces the earlier proposed Bloom filter; it has no false positives and
does not depend on internal randomness. A bounded linear table avoids internally
randomized hash seeds and ordinary hash-key equality on secrets. Nonce/ID
equality and snapshot checks use `subtle::ConstantTimeEq`; record lookup as a
whole is not claimed to be constant-time. Cached secret material is
redacted in Debug and zeroized on drop.

The in-memory backend retains at most 4,096 fixed-size records, including
redemption tombstones. Operators can select a smaller positive capacity. Reject
capacity exhaustion without overwriting any record; eviction is explicit and
returns its count. All store operations report lock poisoning as typed errors.
Revision exhaustion fails closed without modifying existing state. Production
backends must provide the same atomic snapshot/redemption, uniqueness and
resource-bound contract in their transaction implementation.

Accept proofs only for `site_timestamp <= now < valid_until`. Evict at
`valid_until <= now`; exact expiry is consistently invalid. Use checked addition
for challenge and RAC deadlines; reject overflow before insertion or redemption.
The caller still supplies time and entropy (L18/L26). This local time check is
not a trusted-clock or restart-rollback solution.

## Scope and remaining gates

This changes local state-machine semantics and the Rust store API, with no wire
format or signing-input changes. There is no legacy consuming-store adapter.
The existing raw proof signing-input defect (missing timestamp length prefix
and challenge-ID/content binding) needs its own schema/vector revision; this
ADR does not approve an exception to L25.

This is not complete RAC authorization or offline readiness. The optional
status source, missing base-credential validity/content binding, mandatory
request/proof-time authenticated membership validation (including cross-Site
TCs/Groups), atomic member-replacement authorization, signed freshness, durable
anti-rollback state and deployment outage policy remain #63/#80 gates. A
signature-only chain walk does not establish cross-Site authorization. The
separate member registry and challenge store do not provide an atomic
authorization transaction; no claim to that effect is made here.

## Validation

Exercise production request/proof APIs for rejected-proof non-consumption,
one successful redemption, duplicate IDs/nonces, bounded capacity, expiry and
clock regression, deadline overflow and store failures. Exercise stale snapshots
and concurrent redemption against the actual in-memory backend. Deterministic
actor scheduling covers concurrent workers under both tokio and madsim; retain
a real-thread stress check in the tokio lane. Run the full repository lane set.

Lessons: L7, L10, L11, L12, L18, L22, L23, L25, L26.
