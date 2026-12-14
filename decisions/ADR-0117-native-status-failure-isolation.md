# ADR-0117 — Isolate unavailable status evidence during native withdrawal

**Status:** Accepted

**Date:** 2026-12-11

**Deciders:** Prudent maintainers

**Related:** ADR-0101, ADR-0102, ADR-0114, ADR-0115, ADR-0116, #14, #57, #63, #72, #80

## Context

A native session poll currently uses the same atomic publication API as
configuration-producing adapters. An unavailable bucket prevents every
withdrawal during that poll, including revocations established through
other buckets. The daemon already applies early withdrawal to an exact
live connection and enforces its original authority deadline separately.

## Decision

The native daemon consumes a negative-only result. It checks each
distinct issuer, URL and bucket independently using authenticated fresh
status, caching successful checks and failures for this invocation. It
applies each confirmed revoked bit to the specific connection that
consumed that reference. A failed lookup neither authorizes a new
connection nor extends established authority. It does not suppress a
confirmed withdrawal through another bucket or through another
reference of the same connection.

Count unavailable or invalid status buckets and invalid reference reads
without member identifiers. An observed clock regression aborts the
poll. A revocation confirmed against fresh evidence remains a negative
finding if that bucket expires later during the monotonic poll. The
original authority deadline remains independent.

## Consumer policy

The positive `RevocationPoller::tick` publishes an active-member snapshot
only after the complete check succeeds. A failed tick keeps the prior
generation and observation time. The previous snapshot carries its original
authority bounds. A recovery tick can publish a new generation after all
required checks succeed.

The separate withdrawal scan checks each distinct issuer, URL and bucket
independently. It returns confirmed withdrawals, unavailable bucket counts
and invalid reference counts. Consumers can apply those denials during a
partial failure without treating the scan as an active roster. Observation
of a clock regression aborts the operation. [Retention of authenticated denials](ADR-0127-retained-revocations-for-session-withdrawal.md)

| Consumer | Positive refresh | Withdrawal and failure |
| --- | --- | --- |
| Native Mesh | Fresh admission requires the complete verified authority path. A live session keeps its captured deadline. | A confirmed withdrawal retires the affected connection even while an unrelated bucket is missing. Count unavailable buckets once per scan and invalid reference reads separately. |
| Nebula | New issuance manifests require a complete verification. Previously issued certificates keep their absolute deadlines. | Partial reconciliation can publish confirmed denials. A failed source is visible through aggregate failure counts and does not by itself generate a removal marker. The receiver must apply and acknowledge the publication. [ADR-0155](ADR-0155-nebula-partial-status-withdrawals.md) |
| Private L2 | The deployed bench uses a static roster. The live feed in #50 must use the atomic positive snapshot to publish membership. | When implementing #50, apply authenticated denials independently of a partial positive refresh. Preserve the captured deadline for unaffected members and exercise epoch and data-plane enforcement before accepting the live feed. [L2 design](ADR-0084-prudent-l2.md) |

The pilot's longer outage and trusted-time decisions remain in #63. The
live L2 integration and its hardware validation remain in #50.

## Verification

The native runtime admits a valid synthetic federation path and carries
IPv6 traffic. With the member bucket unavailable, the same still-valid
connection continues to carry traffic. A subsequently revoked trust link
from another bucket closes it. The aggregate missing-bucket counter
records the partial source failure. A common-poller test starts with an
acknowledged positive roster, then removes a sibling bucket while a revocation
arrives through the healthy bucket. The withdrawal scan still returns the
denied member, counts the sibling failure once, and separately counts an
invalid reference. The failed positive tick leaves the exact prior
publication intact. Once the sibling recovers and the invalid reference
is resolved, the next successful tick advances one generation and drops
the revoked member. The pinned Nebula drill verifies the corresponding
publisher and receiver behavior. [Poller tests](../crates/prudent-admission/src/agents/common/poller.rs)
· [Nebula drill](../dev/federation-testbed/README.md#simplex-over-nebula-with-signed-withdrawal)
