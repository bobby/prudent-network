# ADR-0132 — Minimize native admission and connection diagnostics

- Status: Accepted
- Date: 2026-12-11
- Applies to: #61, #72 and #81
- Lessons: L1, L2, L7, L11, L12, L23 and L28

The versioned admission result contains a five-byte canonical map
with the decision and version. Detailed errors stay local. A peer
cannot supply a string through the result to the daemon logs, and a
malformed presentation receives the same rejection map as a
credential that fails verification. Local and remote outcomes
remain distinct in aggregate counters.

The daemon uses counts for native negotiation, connection lifecycle
and bootstrap failures. It omits persistent peer identifiers,
transport endpoints, Site DIDs, granted scopes and remote error text
from routine records in those paths. Failures without an existing
counter retain fixed messages.

The corpus records both decision values and rejects the earlier
result with a diagnostic field. A real QUIC test reads the acceptor's
five-byte rejection after sending a malformed presentation.

The presentation still carries credential evidence before mutual
admission. Recipient selection and confidential disclosure remain
open, along with application telemetry, retention and pilot
measurement.
