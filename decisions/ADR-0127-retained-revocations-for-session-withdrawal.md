# ADR-0127 — Enforce recorded revocations after status expiry

- Status: Accepted
- Date: 2026-12-11
- Applies to: #57, #63, #72 and #80
- Lessons: L7, L9, L11, L12, L18 and L23

An authenticated status publication may revoke a member after admission
and expire before the next native session poll. Status history already
rejects a later publication that clears a recorded revocation. The
poller uses that retained evidence to close affected sessions even when
the current status source cannot supply a fresh bucket. Membership and
ordinary directory publication still require fresh status.

For a failed current lookup, the poller can consult the last observation
in authenticated history. It checks the exact issuer, canonical URL,
bucket number and local time floor. The HTTPS provider also checks the
configured catalogue. The lookup reads local history without a network
request or a history write. It exposes only the revocation bits for
withdrawal. A clear bit confers no authority.

Each poll shares one current lookup and, if needed, one retained lookup
among members with the same full bucket identity. A failed current
lookup still contributes to the unavailable-bucket count. Where retained
evidence confirms a revocation, the native daemon closes the physical
connection associated with that admission. Other buckets can still
produce independent withdrawals. Existing authority deadlines continue
to apply.

The production-path test observes a newly signed withdrawal through a
separate durable history handle, advances time to the signed expiry,
and checks that a pair of connected peers disconnect and stop carrying
packets. The poller test also checks that expired evidence cannot
publish a current directory.
