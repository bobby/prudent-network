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

## Membership verification and checkpoints

Membership verification accepts bounded time for member credentials, trust
chains, federation groups, and capability deltas. It uses the lower endpoint
for activation and observes the exclusive deadline of every contributing
credential, signed bucket, and transparency receipt at the upper endpoint.
A locally observed checkpoint must already exist at the lower endpoint.
New checkpoints record the lower endpoint as the first observation, so
time uncertainty cannot extend their freshness. Receipt-specific refresh
checks the upper endpoint again after fetching and verifying the proof.

A verified claim retains its clock and the earliest applicable expiry. Its
interval check revalidates that time evidence and the retained Site root.
Callers that use the point-only check must select a point clock explicitly.

## Enrollment service

The Linux Site enrollment service accepts exactly three configured TCP
addresses with distinct pinned keys. It randomizes their order for each
measurement and bounds TCP connection and response time, framed response
size, measurement age, and interval width. A failed attempt preserves the
last usable measurement and triggers exponential retry backoff. Conflicting
consecutive measurements are rejected while the preceding one is usable.
The poller emits local diagnostics about refresh and causal conflicts.
It sends only Roughtime requests to the configured sources.

The service waits for new evidence after each restart and ages observations
with a suspend-inclusive Linux clock. The operator route and both wallet
routes use the same authenticated interval source. HTTPS status refresh
checks both endpoints before adopting signed status. History uses the lower
bound as the durable observation-time floor. The enrollment authority clock
and point-clock continuity mode are mutually exclusive configuration choices.
TLS certificate verification continues to rely on the host clock.

## Nebula projection

The Linux operator can pass the enrollment service's private Unix socket
to the stock Nebula projection command. A local HTTP endpoint shares the
authenticated measurement's original receipt bounds, boot-clock readings,
and holdover policy. The recipient verifies the time namespace and
reconstructs the original authority. Transferring an observation cannot
reset its age or uncertainty budget. The endpoint is absent from the
public wallet socket and has no member-specific request or response fields.

Projection applies the interval to Site history floors, signed status,
membership, checkpoints, and the manifest's publication deadline. It
computes the certificate lifetime cap from the earliest possible time and
checks publication against the latest possible time.

The Nebula inventory signer can read the same private socket. It carries
one observation through signing, the inventory transaction, and release.
It persists the earliest time as the signer floor and requires that the
entire interval precede certificate expiry. Nebula stamps certificates
with its host clock. The inventory signer checks that clock against the
observation before calling Nebula and checks the resulting certificate's
signed interval before release. The roster keeps certificates that might
still be active at the earliest possible time. Withdrawal recording has
no clock requirement.

## Nebula receivers

Run a time-only poller on each Linux receiver with its own approved source
configuration. It shares time through the same private observation format
without access to issuer keys. The systemd guard reports readiness and feeds
its watchdog only while the host clock lies within the authenticated interval
and the original observation projects far enough to cover a 2.5-second stop
margin. Time refreshes and receiver checks run independently. A missed
publication can leave the previous observation usable within its original
bounds. A disjoint replacement interval or unusable clock stops the guard.

The receiver unit binds its lifetime to the guard and limits its stop timeout
to one second. Once the guard stops, an operator restores approved time and
starts the receiver through its retained withdrawal startup checks. Stock
Nebula still uses the host clock for individual certificate validation. The
gate bounds operation of the entire receiver while its clock is usable.

Site operators still select and approve the independent sources and operating
bounds and measure shutdown and restart on the deployed receivers. Native Mesh
authenticated time and field evidence remain open. See the [Site enrollment
service configuration](../docs/site-enrollment-service.md).

Lessons L1, L7, L9, L12, L18 and L26.
