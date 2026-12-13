# ADR-0085 — Trusted-community pilot scope

**Status:** Accepted for pilot planning
**Date:** 2026-12-10
**Deciders:** Project maintainer and participating Site operators
**Related:** Milestone 1, issues #60–#81, ADR-0078, ADR-0084, ADR-0104, ADR-0141, ADR-0142, ADR-0146; L12, L15, L18, L23

## Required outcome

Members can communicate privately with verified correspondents over the internet
and over a physically connected local network when the internet is down.
Surveillance is an anti-goal. Enrollment, verified correspondent identity, and
conversation membership are separate decisions. Test both personal messaging
and the existing field-network use case. Record a result for each before making
a pilot readiness claim.

## Scope decision

The project maintainer approved the scope in #60 on 2026-12-12. Plan the
first messaging trial around Prudent Admission, self-hosted SimpleX, and
self-managed Nebula. Use the plain LAN as a control and native Prudent Mesh as
a lab comparison. The separate synthetic ATAK/HaLow exercise informs the
multicast decision. Participating Site operators still approve the actual
deployment, versions, and operating bounds before any field trial.

## Deployment plan

Use two physical sites and 24 enrolled endpoints, with five iOS devices, five
Android devices, and two Linux endpoints per site. The Linux endpoints provide
repeatable test clients. The phones and tablets exercise the member workflow.
Place at least one device at each site behind a separate router to verify that a
router credential grants no application identity. Inventory actual client and
OS builds, gateway and radio revisions, and signed software hashes before the
drill.

Each site has a local Ethernet/Wi-Fi network, a locally reachable relay host,
local name resolution, and battery or UPS power for its router, access point,
and relay during the drill. Test both sites joined by ordinary internet service
first. Disconnect both uplinks and cellular fallback while leaving each LAN
powered. Test LAN-only delivery even after a client and relay restart. When the
sites have no physical path between them, the expected outcome is local
delivery and a verifiable pending or failed state for unreachable recipients.
Test reconnect both with and without a usable alternate local path.

### Private messaging and file exchange

Evaluate foreground SimpleX Chat for one-to-one and small-group text and file
exchange. Use fresh test profiles with the two sites' self-hosted SMP and XFTP
services, each available through its own local network and reachable from the
other site while the approved path is up. Bind receivers on each site to locally
reachable queues for the local-only drills. Verify the selected queues and file
relays for every existing test connection. Disable public relay presets, public
directory use, and push notifications. Enforce the allowed destinations on the
pilot network. Foreground delivery is the acceptance condition because platform
background execution and push delivery can depend on outside services. Verify
these behaviors with the pinned apps and record attempts to contact any external
service. [Server configuration](https://simplex.chat/docs/guide/app-settings.html) · [SMP relay](https://simplex.chat/docs/server.html) · [XFTP relay](https://simplex.chat/docs/xftp-server.html) · [Notifications](https://simplex.chat/docs/guide/notifications.html)

Candidate releases for the first lab run are SimpleX Chat v7.1.7, SimpleXMQ
v6.5.0 for SMP/XFTP, upstream Nebula v1.12.0, and Mobile Nebula v0.12.0. Record
the binaries actually installed and their provenance, including the embedded
Nebula version on each phone. The candidate list gives the lab a reproducible
starting point. Review the exact versions before field use. [SimpleX Chat](https://github.com/simplex-chat/simplex-chat/releases/tag/v7.1.7) · [SimpleXMQ](https://github.com/simplex-chat/simplexmq/releases/tag/v6.5.0) · [Nebula](https://github.com/slackhq/nebula/releases/tag/v1.12.0) · [Mobile Nebula](https://github.com/DefinedNet/mobile_nebula/releases/tag/v0.12.0)

Use Prudent Admission with a self-managed Nebula baseline for routed access to
pilot services. Start with pre-provisioned local discovery addresses and test
with remote discovery unavailable. Limit receiver firewall policy to required
services and apply that policy at every reachable ingress. Keep a plain LAN
control for the app and run the same app workload on native Prudent Mesh
through test gateways. Use the same outage, ingestion, and removal probes.
Choose custom L3 for field use only if the comparison identifies a requirement
that the existing routing baseline fails and native Mesh demonstrates. The
Nebula blocklist and effective session withdrawal are prerequisites for using
that consumer in the pilot. [Static discovery](https://nebula.defined.net/docs/config/static-host-map/) · [Receiver PKI and blocklists](https://nebula.defined.net/docs/config/pki/) · [Prudent consumer contracts](../docs/consumer-enforcement.md)

### Local field-network exercise

Run the existing ATAK/HaLow use case as a separate synthetic field exercise.
Use at least three HaLow nodes and Android ATAK-CIV clients behind different
nodes. Measure local multicast and unicast with fictional map markers, no live
positions, and no uplink. Compare stock batman-adv with the candidate L2 shim
and compare against the existing CoT gateway's unicast fan-out. Pin the client,
radio firmware, and kernel versions on the actual bench inventory. Decide from
that evidence whether native multicast is required for this workload. Keep the
field map, traffic, and logs isolated from messaging. The exercise cannot count
toward private identity-attested communication using only a shared layer-2
key or a gateway assertion. Any later private field deployment requires an
endpoint application that authenticates senders and protects content from
non-recipient relays. [Hardware design](../hardware/DESIGN.md) · [L2 boundaries](ADR-0084-prudent-l2.md) · [Existing gateway](../dev/hardware-bench/debian/cot-gateway/README.md)

### Authority and correspondent verification

Run the same topology first under one Site authority to isolate local
availability from federation. Repeat the authority exercises with independent
Site roots, a scoped bilateral grant, and refusal of an unapproved third
authority. Site operators control their own publications and recovery decisions.
Enrollment witnesses identify the person and confirm possession of the device
key. Network operators apply signed decisions, and authorized auditors inspect
issuance evidence under access controls. Keep conversation keys on endpoints.

The app trial must demonstrate a private binding from the witnessed Prudent
device enrollment to the current application correspondent key. Verify the
app's security code against the enrolled device in person or over an already
verified independent channel. Both users confirm the result. Treat the app's
code UI as a candidate proof of current app-key possession. A maintained
binding and visible response to key changes are required under #62/#73.
Test a valid member with a substituted app key, an admitted outsider to the
group, and a lost device with an old session. If the candidate app and its
integration cannot enforce these outcomes, record the gap before selecting
it for field use. [App verification workflow](https://simplex.chat/docs/guide/privacy-security.html) · [Prudent privacy model](../THREAT_MODEL.md)

## Field exit evidence

| Outcome | Required evidence |
| --- | --- |
| Ordinary communication | In both network modes, every endpoint completes an enrolled send/receive check. Cross-site communications complete while a path exists. Each retained local receiver verifies the same synthetic text and file hash with uplinks removed. Record foreground delivery and failure counts, time to deliver, and outage state. |
| Enrollment and recovery | Witness and verify both initial devices and a replacement, including a client behind a router. Revoke a lost device. A new application key requires visible verification. Restore the authority and relay from their tested backups without disclosing member conversation keys or restoring blocked access. |
| Enforcement | Probe new access and already established traffic using all still-valid credentials of the removed device. Check network receivers and future group delivery separately. Include renewal overlap, failed apply, restart, and a retained control. Record decision, applied generation, effective denial, and missing outcomes per expected receiver using synthetic identifiers. |
| Offline authority and heal | Record operation deadlines before starting. Exercise a short outage within approved status bounds, their expiry, clock uncertainty, and a withdrawal published while isolated. On heal, apply and verify the withdrawal before allowing affected grants. Test a clean restart and restoration from earlier state. ADR-0141 proposes the bounds and recovery policy. |
| Privacy and operability | Inspect relay and operator logs, state and data access using synthetic traffic. Check that an issuer, relay, unrelated enrolled peer, and operator cannot read conversation content or silently substitute a correspondent. Limit telemetry to aggregate operating health and restrict authority audit evidence. Have a second administrator perform the deployment, rollback, and recovery from the written runbook. |

Before the drill, approve the outage duration, acceptable delivery and effective
denial times, and exact stale-authorization cutoff. Derive them from the selected
hardware and authority policy. Failed or missing receiver evidence fails the
affected criterion. Freeze retained protocols only with Rust–Go byte equality
and independent verification. A sensitive-data pilot requires independent review,
retest, and completed field acceptance. [Delivery tracker](https://github.com/bobby/prudent-network/issues/81) · [Field acceptance](https://github.com/bobby/prudent-network/issues/78)

## Milestone disposition

| Work | Treatment |
| --- | --- |
| Shared parsing, credential and trust semantics, status/log production sources, privacy, identity, bounded time, source isolation, enforcement and review (#14, #57, #61–#63, #66–#69, #72, #74–#80) | Required for the corresponding retained surfaces. Keep #59 as an identity comparison and settle it before choosing a migration. |
| Nebula withdrawal (#71) | Required on the selected Nebula pilot path. Validate on the actual consumer and application traffic. |
| Native routing and authentication (#7, #64, #65, #70) | Keep the native implementation a reference and compare it in the lab. Make its routing and link-authentication gates pilot exit criteria only if it is selected. Endpoint application confidentiality is required on every path under #64. |
| Hardware multicast and L2 enforcement (#30, #49, #50, #58) | Run the isolated bench comparison. Before selecting L2 for private field use, require the hardware gates, live admission feed and monotonic generation. Require the TT gate for client-behind-node unicast. |
| Application trust and groups (#73) | Require endpoint identity, independent group membership and effective removal on the chosen app. Enable the Prudent MLS implementation gates if it is selected. Keep tree replication, additional transports and scale expansion behind measured needs. |

Record participating Site approvals and any subsequent changes to the selected
paths in #60. Track acceptance of the selected paths in #81 and retain the
two-Site field acceptance and independent review requirements.
