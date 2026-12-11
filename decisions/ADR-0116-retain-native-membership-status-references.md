# ADR-0116 — Recheck all status references behind native membership

**Status:** Accepted

**Date:** 2026-12-11
**Deciders:** Prudent maintainers

**Related:** ADR-0095, ADR-0096, ADR-0105, ADR-0106, ADR-0114, ADR-0115, #14, #57, #67, #72, #80

## Context

Initial authorization collects the status references of every credential
the verifier relies on. Native session polling previously projected a
successful authorization to the leaf member view, losing the references
for its Site trust path and group authorization.

## Decision

Retain the verifier's bounded status references with the authorization
and the connection that consumed it. Native reconciliation registers the
verified claim with the common poller. Each successful poll checks every
retained reference, including the member and any trust link, Group or
Delta it relied on. The poller binds each reference to its issuer, URL,
bucket number and bit. It fetches and inflates each URL once per tick.
The existing member and issuer limits account for the complete evidence.

An inactive result closes only the physical connection checked by the
poll. Issuer or registration limit errors take the existing native
registration failure path. Absent or failed source evidence keeps the
existing atomic publication policy. The original authority deadline
still applies independently. Existing consumers that register member
views continue to poll the leaf reference supplied by their caller.

This is an internal retention and enforcement change. The native
presentation carries member, trust path, and Group evidence. No new Delta
carrier, inter-node encoding, source provider or outage policy is added.


## Verification

With signed synthetic status updates, the native runtime delivers IPv6
traffic through a transitive admission path and then closes the live
connection when any one of three links or the Group is revoked. The
member status and clock remain unchanged. Re-admission through the same
path fails. The common poller separately exercises both additive and
restrictive Deltas using the shared verifier. The daemon binary still
provisions only within-Site presentations and one Site pin. Deployable
cross-Site source and presentation configuration remains #14.
