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

Fresh admission still requires the complete verified path. The shared
snapshot API keeps its atomic contract for adapters that consume active
member sets. Each retained adapter still needs its own applied freshness
and failure policy before #57 can close for the pilot.


## Verification

The native runtime admits a valid synthetic federation path and carries
IPv6 traffic. With the member bucket unavailable, the same still-valid
connection continues to carry traffic. A subsequently revoked trust link
from another bucket closes it. The aggregate missing-bucket counter
records the partial source failure. A common-poller test verifies
deduplication of repeated missing buckets and preserves the snapshot
API's atomic behavior.
