# ADR-0115 — Enforce the original authority deadline on native mesh sessions

**Status:** Accepted
**Date:** 2026-12-11
**Deciders:** Prudent maintainers
**Related:** ADR-0103, ADR-0111, ADR-0114, #63, #72, #80

## Context

Admission combines the credential, authority path, capability evidence,
status, checkpoint and any disaster-snapshot deadlines into one verified
decision. The native daemon records its deadline in the member view, but that
view reaches session teardown only through a successful status poll. A failed
or absent provider can keep a session active past an already-established
deadline. Reading fresher status alone cannot extend the authenticated decision.

## Decision

Attach the admission decision's time validity to the exact physical
connection before registry publication. Every native send and received-frame
dispatch samples that validity. At the deadline or on observed clock
regression, the daemon stops new dispatch and closes the connection. Concurrent samples
use the greatest observed value so a slow earlier sample cannot erase a
newer observed deadline or turn ordinary concurrent progress into a
regression. The existing connection owner cleans up indexes and publishes
PeerDown. Checks use the live injected decision clock established at admission.

Check idle connections independently of source I/O with a bounded timer.
The timer waits at most one second between samples. An idle check may lag
a clock adjustment by that cadence plus scheduling delay. Application
dispatch always samples the clock when processing traffic. Bytes dispatched before the authority failure
can still be in flight. No signed authority deadline is extended by a fresh
status response, poll failure, or a reconnect attempt. Reauthentication
creates a new decision for its own connection. Open TOFU has no admission
decision to attach.

The deadline carries already-authenticated evidence into the live path.
Trusted time, signed outage policy and checks for authority revoked before
the original deadline remain separate requirements.

## Evidence required

Using an injected live clock and real daemon connections, demonstrate
successful traffic before expiry and closure at the existing decision's exact
expiry with no status source. Include a failing source and advance past the
deadline without awaiting source recovery. Verify that previously scheduled
control work checks its authority before dispatch, and reuse the ownership tests
for displaced-handle cleanup. Exercise the no-admission feature lane.
