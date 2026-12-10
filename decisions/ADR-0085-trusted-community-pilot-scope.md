# ADR-0085 — Trusted-community pilot scope

**Status:** Proposed
**Date:** 2026-12-10
**Deciders:** Project maintainer
**Related:** Milestone 1, issues #60–#81, ADR-0078, ADR-0084; L12, L15, L18, L23

## Context

The required outcome is private, identity-attested communication over internet
connections and a physically connected local network during internet outages.
Surveillance is an anti-goal. Library completeness, routing convergence, and
configuration emission alone do not demonstrate this outcome.

## Decision under consideration

Select one first application and its supported client devices, authority model,
and network integration before committing the pilot to every data plane. The
maintainer is being asked whether the first application is private messaging and
file sharing, the existing ATAK/HaLow deployment, or both, and whether sites share
an authority or independently federate. Those choices are pending; this document
does not approve retiring a protocol or adopting a new identity system.

Regardless of those choices, the pilot must demonstrate:

- Two sites and a few dozen real devices, including required mobile clients.
- Witnessed enrollment and application verification of a correspondent's current
  authorized key, including clients behind authenticated routers.
- Conversation content unavailable to relays, issuers, and administrators unless
  they are explicit recipients; minimal operational metadata.
- Lost-device removal, device/key replacement, and operator recovery with real
  consumer enforcement and an explicit existing-session policy.
- Local communication during internet loss using actual local links and power,
  plus restart, clock uncertainty, partition, and recovery drills.
- Independent security review/retest and Rust–Go conformance for frozen contracts.

## Scope disposition required before acceptance

| Work | Current disposition |
|------|---------------------|
| Shared parser, credential, trust-chain, status and log repairs | Required for all retained consumers |
| Privacy and bounded offline-trust policies | Required |
| Existing routing plus admission versus custom L3 routing | Await application requirements and measured gaps |
| L2 multicast and HaLow hardware gates | Required if unmodified multicast applications are selected |
| MLS identity/application integration | Required if selected conversations use this channel |
| KERI | Research candidate in #59, no adoption decision |
| Larger scale, new transports, tree replication | Require measured pilot demand before expansion |

The accepted ADR must name the application and versions, devices, underlays,
administrative boundaries, workflows, and evidence for each exit criterion. It
must disposition each conditional item in #81 explicitly. Pending that decision,
security repairs independent of application choice proceed.

## Implementation and evidence

[Issue #81](https://github.com/bobby/prudent-network/issues/81) is the delivery
tracker. Completion requires inspected artifacts and test/deployment evidence;
an implementation commit does not prove hardware operation or independent review.
No sensitive-data deployment is approved by this proposal.
