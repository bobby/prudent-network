# ADR-0166 — Authenticated time observations

**Status**: Proposed

## Decision

Evaluate [RFC 10049](https://www.rfc-editor.org/rfc/rfc10049.html) as a source
of time evidence for ADR-0141. A probe selects one independently configured
version-1 server key and carries a fresh caller-supplied nonce. Use the RFC
packet format directly. Bound request and response sizes before parsing.
Verify the delegation and its interval, the signed response, and the inclusion
of the complete request in the signed root. Use one outstanding request per
probe object.

Expose two bounds on a successful probe. The first describes the instant at
which the configured source processed the request. The second describes the
receive instant, adding the measured upper limit on round trip to the upper
bound. The caller supplies elapsed-time evidence and the accepted radius and
round-trip ceilings. Neither an observation nor its signed time is written
into the host clock.

## Holdover and authority checks

A verified observation can seed an injected interval clock at the original
elapsed-clock receipt reading. Advance its bounds by the elapsed duration,
rounded outwards to include clock resolution and the configured frequency
error. Reject a backwards elapsed reading and stop using the observation
when the age or uncertainty width exceeds policy. A previously observed
expiry survives clock regression within the process.

Authority checks use the earliest endpoint to establish that an authority
window has started and the latest endpoint to enforce its exclusive deadline.
Point-clock APIs reject bounded sources so the caller cannot silently discard
uncertainty.
A later sample may not move an operation's lower endpoint backwards after
its earlier not-before checks. This keeps those checks valid across I/O.

## Multi-source measurement

Follow RFC 10049 §8.2 with two sequential rounds through three pinned keys
in the same order. Source selection and fresh entropy come from the caller.
Each later nonce binds the entire preceding response packet and new entropy.
Verify each response before continuing. Compare each authenticated processing
interval's upper endpoint with the greatest lower endpoint in all earlier
responses. A contradiction invalidates the measurement locally.

Use the elapsed clock and its frequency error bound to limit each round trip
and to project all six receipt intervals to the final receipt. Use the smallest
interval enclosing those projected bounds. If any one source is honest and
the elapsed clock meets its bound, that interval still contains the true time.
A large disagreement can make the result too wide to use. Age is measured
from the oldest response so a long measurement spends part of its holdover
budget before issuance can use it.

## Remaining deployment policy

Select independently operated time sources and approve delay, uncertainty,
holdover and restart limits before enabling a trusted-time source for a Site.
Configure the stock services to require and consume the approved source.
The process continuity check from ADR-0141 keeps its separate role. Network
polling, retry scheduling, and binding the measurements to the configured
Site sources remain deployment work. The measurement requires no external
reporting or modification of the host clock.

Lessons L1, L7, L9, L12, L18 and L26.
