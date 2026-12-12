# ADR-0126 — Refresh HTTPS status independently of admissions

- Status: Accepted
- Date: 2026-12-11
- Applies to: #14, #57, #61, #63, #72, #80 and #81
- Lessons: L7, L9, L11, L12, L18, L22, L23 and L26

This supersedes the request-on-admission behavior of ADR-0118 for the
pre-release HTTPS mode. The configured snapshot defines a catalogue of
canonical URLs and pinned, signed bucket identities. The daemon validates
the catalogue at startup. The catalogue's contents cannot become positive
status authority in this mode.

One background worker refreshes the entire catalogue immediately after
startup and waits 15 seconds after each sweep before starting another.
Up to 16 HTTPS reads run concurrently, with the existing per-request
limits. Signed observations commit serially through durable history.
An unavailable or rejected publication leaves that bucket's last
observation intact. Other buckets can still advance.

Admission and session polling read the same committed local records.
Each selected record is authenticated and bound to the exact configured
issuer, URL and bucket before use. Its original signed interval must
cover the current decision. The polling path can enforce confirmed withdrawals from current local buckets.
ADR-0127 extends that withdrawal path to retained revocation evidence.
Missing, invalid, or expired records deny new admission for the affected
bucket. An empty history can boot so the worker can populate it.
A restart during an outage can use current retained state.
HTTPS mode draws no authority from the embedded snapshot contents.

Neither a presented credential nor a connection or packet initiates
an HTTPS status request. Routine reads expose the configured aggregate
catalogue and request timing to publishers. Local reads cause no
per-admission history writes. Local reads reject time regression against
the process observation floor and the durable publication floor.
This policy applies to nominal signed
freshness only. It leaves trusted time, adversarial storage rollback,
offline issuance and prolonged partition policy open.

The publication-to-enforcement delay includes sweep processing and the
local session poll interval. The selected pilot still needs to measure
that delay against its requirements.
