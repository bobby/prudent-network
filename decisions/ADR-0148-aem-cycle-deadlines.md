# ADR-0148 — Bound the lifetime of reconciliation attempts

**Status:** Accepted for implementation
**Related:** #70, ADR-0055, ADR-0066, ADR-0145. L7, L11, L12, L13, L18, L26.

The engine limits simultaneous reconciliation attempts, but a cycle that
receives no usable reply can retain its slot indefinitely. An overdue
in-flight peer can also win the scheduler scan and prevent it from reaching
due work for other peers.

Use 30 seconds from the initial attempt as the deadline for both PinSketch
and its Negentropy fallback. A reply at the deadline expires the attempt
before decode. The periodic tick also expires unanswered attempts and
releases their slots. Until expiry, an in-flight attempt does not compete
for baseline scheduling. On timeout, the runner removes that peer's
unfinished Negentropy state and increments an aggregate counter. Backoff
applies to advertisement-triggered retries as well as scheduled retries.

The duration matches the reconciliation interval and is a local scheduling
choice. The scheduler takes caller-supplied time. This change carries no new
wire data. Coordinating the two fallback peers, correlating replies to
attempts on the wire, and applying verified membership differences remain
#70 work.
