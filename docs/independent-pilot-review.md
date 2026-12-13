# Independent review of the trusted-community pilot

The review supports the deployment decision in issue #77. The selected first
path uses Prudent Admission with Nebula for network access and SimpleX for
conversation privacy. The native Prudent Mesh comparison remains a separate
candidate. The review mandate follows the approved scope in #60, including
any conditional paths retained for that pilot. The lab uses synthetic
identities and non-sensitive traffic.
[Pilot scope](../decisions/ADR-0085-trusted-community-pilot-scope.md)
· [Review gate #77](https://github.com/bobby/prudent-network/issues/77)

## Reviewer assignment and baseline

The repository owner commissions reviewers with protocol cryptography and
deployed network experience. Assign an independent reviewer to each of those
areas and record the overlap and potential conflicts. Reviewers need access
to the source, lab commands and synthetic fixtures for the exact candidate
under review. They should have a private reporting channel and time for
retesting. Record the approved scope, reviewer roles, consent to any public
attribution, and the review start and retest dates.

Pin the candidate commit and the versions and hashes of Rust, Go, upstream
clients, relays, installers and firmware actually used. Record the approved
configuration revision, intended device classes and timeout policies. Use
synthetic site and participant labels in shared evidence. A source, dependency,
trust configuration or device change that affects a finding must be assessed
against the earlier review and retested where it changes the result.
[Reproducible software gates](readiness.md)
· [Lab assets and commands](../dev/federation-testbed/README.md)

## Required review coverage

| Boundary | What the reviewer should establish | Starting points |
| --- | --- | --- |
| Identity and live authentication | Trace the human enrollment decision through device keys, the authenticated peer and the application's correspondent code. Check certificate/delegation purpose, peer binding, proof of possession, renewal, relay handoff, trust recovery and the algorithm profile in each selected consumer. | [Threat model](../THREAT_MODEL.md), [TLS delegation](tls-key-delegation.md), [identity lifecycle](scoped-identity-wire.md), [consumer profiles](consumer-cryptography.md) |
| Credentials and logged issuance | Verify that both signature legs and the expected purpose/context protect the whole credential. Check exact issuer and log pins, checkpoint consistency, receipt privacy, canonical decoding and resource bounds on nested evidence. Distinguish withheld or stale log data from revoked membership. | [Admission contract](../ADMISSION.md), [wire contracts](../spec/cddl/credentials), [Rust and Go conformance](../crates/reference-impl-go/README.md) |
| Federation and authorization | Follow chain links, Group authorization and Deltas through effective scope decisions. Check revocation and expiry at every authority link, role withdrawal for established connections, and the limits of gateway-based admission for devices on shared LANs. | [Federation coverage](../crates/prudent-mesh/tests/federation_carriers.rs), [cached authority](cached-authority.md), [Delta policy](delta-revocation.md), [consumer enforcement](consumer-enforcement.md) |
| Time, partitions and restore | Examine the source of trusted time, wall-clock uncertainty, persisted observation floors, stale authorization windows, and behavior after restoring old files or losing an authoritative source. Verify how bounded connectivity loss and status decisions interact with ongoing sessions. Review emergency issuance and round closure if the pilot enables them. | [Authorization time](authorization-time.md), [status history](status-history.md), [outage policy](../decisions/ADR-0141-bounded-outage-policy.md), [lab outage cases](../dev/federation-testbed/README.md) |
| Actual application access | Observe sender and recipient outcomes on the upstream binaries. Confirm renewal overlap, existing access and fresh denial after restart, and continued access for unaffected participants. Exercise group authorization while the removed device retains normal connectivity, and check pending messages when access returns. | [Nebula and native application probes](../dev/federation-testbed/README.md), [evidence in #78](https://github.com/bobby/prudent-network/issues/78) |
| Endpoint and administrator privacy | Review content access and metadata visible to issuers, federation administrators, routers, relays, application peers, operators and backups. Check whether operators can infer group or peer relationships from state or routine logs, and whether participant-directed verification or recovery exposes contact keys. Verify device/key recovery and application group sender authentication. | [Threat model](../THREAT_MODEL.md), [privacy requirements in #61](https://github.com/bobby/prudent-network/issues/61), [pilot procedure](../decisions/ADR-0085-trusted-community-pilot-scope.md) |
| Release and operating controls | Review the origin of binaries and configuration, key rotation, update and rollback behavior, operator privileges, retention and report redaction. Retest the exact approved operations with a second operator and representative devices. | [CI checks](../.github/workflows/README.md), [dependency policy](../security/README.md), [operator runbook](pilot-operator-runbook.md), [physical pilot #78](https://github.com/bobby/prudent-network/issues/78) |

For each retained provider and construction, record the expected property,
the observer or adversary, the trusted inputs, and what signals a failure.
Check both a permitted operation and the corresponding denial at the
application boundary. Report the identities and links covered, deliberate
configuration assumptions, areas deferred by the scope decision, and the
evidence the reviewer actually ran. A synthetic log checkpoint and a
bounded local lab measurement support the scope they exercised. Production
issuer, checkpoint and device workflows require their own evidence.

## Findings, remediation and publication

Keep the full finding and supporting evidence in the private advisory or
another access-controlled channel agreed with the reviewer. Record a finding
ID, affected commits and configurations, impacted guarantee, assumptions,
severity with rationale, remediation owner, status and verification steps.
Use Critical, High, Moderate or Low with severity tied to impact and
prerequisites in the approved pilot. Treat credible unauthorized admission,
conversation access, sender substitution or loss of the promised
withdrawal boundary as blockers until triaged. Record every scope reduction
or residual-risk acceptance by the pilot owner and reviewer.

A remediation record includes the fixed commit, regression evidence through
the affected production or upstream interface, the tested deployment
configuration and the independent retest outcome. Track open and accepted
findings explicitly. A sensitive-data pilot requires all blockers to be
fixed and independently retested, the physical and operational acceptance
criteria to pass, and the final approved scope to be signed off by the pilot
owner.

Publish a redacted record with the candidate versions, review scope and
dates, the number of findings by severity and status, and authorized
advisory references. Share limits and unresolved risks without publishing
member identities, keys, internal addresses or unreviewed exploit material.
Coordinate any advisory publication privately with the reporter and
maintainer.
[Reporting policy](../SECURITY.md)
