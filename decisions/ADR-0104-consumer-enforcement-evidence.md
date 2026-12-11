# ADR-0104 — Separate consumer enforcement from poller observation

**Status:** Accepted
**Date:** 2026-12-11
**Related:** #71, #72, #76, #78, #81; ADR-0025–0029, ADR-0084, ADR-0088

## Problem

An admission result, emitted configuration and effective traffic denial are
different events. The federation testbed's apply scripts only log filenames;
its measurement reads the poller's `revoked_this_tick`. It cannot prove an
upstream reload, denied handshake or existing-session eviction. Nevertheless
its generic `gate_pass` and runbook describe a federation exit gate.

The current measurement also infers participating Sites from files present,
omits missing observations and matches thumbprints anywhere in a log line.
A synthetic run with only one of five Site logs returns `gate_pass: true`.
Repeated revokes and restore/revoke cycles can reuse the wrong observation.
Historic smoke results therefore cannot establish complete observation or
consumer enforcement. Preserve the original artifacts as historical evidence.

## Decision

Publish the consumer-specific contract in `docs/consumer-enforcement.md`:
admission boundary, full identity/key binding, application authorization,
session encryption, new-access denial, existing-session handling, stale state
and the evidence still required for each retained consumer. Adapter outputs
remain experimental until their actual upstream apply/traffic contract passes.
No consumer or data plane is retired and no first pilot consumer is selected.

Replace the testbed's grep-based measurement with a deterministic stdlib-only
Python reader, invoked by the existing shell entry point. Require an explicit
expected Site roster (defaulting to the five Compose Sites, not files found).
Parse JSON fields, use the first matching `revoked_this_tick` at or after each
effective revoke and before its next restore, and record every event/Site pair,
including missing observations. Repeated revoke requests while already revoked
are counted as no-ops, not new revocation decisions. Reject malformed input,
wrong-Site lines, regressed timestamps, ambiguous same-time restore boundaries
and resource-cap violations visibly. Never use another JSON field as evidence.
The example records the poller's final publication time from `AgentState`, not
a timestamp sampled before dispatch/source work. That is still an observation
timestamp, not a downstream apply or traffic-denial timestamp.

Emit the versioned local JSON report defined by
`dev/federation-testbed/observation.schema.json` before implementing the reader.
Use `measurement: poller_observation`, `enforcement: not_measured` and
`observation_gate_pass`; delete the generic `gate_pass` output. Passing requires
nonzero effective events, every expected Site log, every expected observation,
no input errors and nearest-rank p95 strictly below the configured target.
Retain latency records for missing outcomes as nulls. Errors overwrite a prior
passing summary with an explicit failed report; do not leave a stale success.
Bound line length, event/log counts, Site count and retained observations.
Publish the summary last using atomic file replacement. The report is a local
test instrument, not a protocol message or application authorization grant.

Stop the smoke's chaos producer before its final collection, allow the target
observation window to drain, and label success as an observation smoke only.
A one-hour or seven-day observation run does not satisfy the real-consumer
release gate. Fixture clocks are from log inputs; no host-time reads in the
measurement policy. Add a cheap CI job for the actual shell/CLI report path.

Correct the Nebula removal-marker claim: deleting an issuer-side certificate
does not invalidate a retained client certificate. A deployer must maintain all
issued fingerprints across renewal/CA overlap, distribute receiver-side
`pki.blocklist` updates, confirm application and test new/existing traffic.
The current agent implements none of that acknowledgement/distribution path.
Do not implement a partial blocklist and call #71 complete. Likewise, Yggdrasil
peering lists are not service authorization, and Tor's zero-authorized-client
configuration requires an explicit deny-all solution before pilot use.

## Validation and remaining requirements

Exercise the shell entry point with complete and missing Sites/observations,
empty and malformed logs, stale prior success, repeated revokes, restore/revoke
cycles, unrelated matching JSON, wrong-Site lines, time regression, p95 edges,
input limits and path collisions. Successful observation reports must still say
enforcement is not measured. Mutating completeness/correlation/report checks
must produce actual assertion failures. Check shell syntax, documentation links
and Rust docs after comment changes; do not change runtime wire formats,
dependencies, fixtures or authorization semantics.

Run the actual Rust example with a temporary synthetic roster and source,
wait for its successful initial projection, revoke a member, and feed its
original JSON output into the real shell/CLI reader. Include that check in
the Rust Tokio lane so invented log fixtures cannot hide emitter/parser drift.

#71/#72 remain open for durable certificate/key mappings, transactional apply,
actual upstream binaries, retained-credential/traffic probes, existing-session
eviction, restart/failed apply/recovery, enforcement acknowledgements and measured
decision-to-denial completeness. #63/#80 trusted-time/outage/source requirements,
#60 pilot scope, #77 independent review and #78 the physical pilot remain gates.

Lessons: L7, L9, L11, L12, L15, L18, L22–L24, L27, L28.
