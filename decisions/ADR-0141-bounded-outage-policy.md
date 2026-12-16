# ADR-0141 — Bounded outage admission policy

**Status:** Proposed
**Date:** 2026-12-11
**Deciders:** Project maintainer and pilot Site operators
**Related:** #57, #58, #60, #62, #63, #72, #79, #80, ADR-0062, ADR-0065, ADR-0101–0103, ADR-0114, ADR-0127, ADR-0140. L8, L11, L12, L18, L23, L26.

## Context

The pilot must support private, identity-attested communication over local
links during internet outages. An isolated verifier learns a remote withdrawal
only when authenticated evidence reaches it. Each Site needs to decide how
long it accepts that exposure and which operations it permits during it.

The stock native daemon can use retained signed status and checkpoint evidence
while sources are unreachable. The status provider needs current evidence for
a new decision, and known retained revocations can terminate native sessions
even after the publication expires. An installed session keeps its original
deadline. Signed status validity is at most 24 hours in the stock profile and
may be shorter. Operation clocks detect regression within a decision, and
certain stores retain their own accepted-time floors. A Linux daemon with
`[authenticated_time]` configured uses bounded intervals from the pinned
Roughtime sources, including during holdover. A refresh must overlap usable
holdover and must preserve both time bounds already published by the process,
including after holdover expiry. A regressing refresh leaves the existing
observation in place. These clock bounds last for the process lifetime.
Persistent authority stores retain their own floors across restart. Other
configurations use the host wall clock. Emergency Site rounds require separate
authorization. The library disaster issuer and programmatic mesh mode exist
separately from this daemon configuration.

## Proposed deployment policy

A Site provisions its policy before losing connectivity. The policy identifies
its active authority and officer set, the deployment and network to which it
applies, accepted time sources, and an explicit maximum age for evidence per
operation. For the first pilot, propose a maximum of 24 hours for retained
status in ordinary or degraded communication, with no grace after any signed
expiry. Set privileged administration and ordinary enrollment to require
current purpose-specific authority and successful access to their required
sources. Start with emergency issuance and any longer communication window
disabled. Enabling either later requires an explicit Site decision, the
controls below, and evidence from the selected deployment.

"Existing member communication" includes reconnecting a previously admitted
device using its current keys and a new authorization check. A running session
has its own original deadline. An old session, a RAC, or a device's presence
on the local network cannot by itself establish current membership.

| Condition | Existing member communication | Enrollment or device replacement | Privileged administration |
| --- | --- | --- | --- |
| Normal | Verify current membership, keys, status and required checkpoints. Apply the earliest authority deadline. | Use the ordinary witnessed workflow and current issuance, status and log evidence. | Use current explicit role and authority evidence. Keep the normal quorum and scope checks. |
| Degraded connectivity | Keep an existing session through its original deadline while its authority remains usable. Accept a reconnect only with current retained evidence and a complete fresh decision. Apply authenticated local withdrawals immediately at the consumer's enforcement boundary. Isolate missing evidence to affected references per #57. | Perform ordinary enrollment only where its required sources and approval path remain available. Otherwise defer it. | Allow actions that reduce access through an authenticated local control path. Defer grants, role expansion and ordinary trust changes when required sources are missing. |
| Prolonged partition | Deny after any required evidence expires under the first pilot policy. A future authorized round may allow local ordinary peer communication with a separately defined, signed evidence profile and finite ceiling. | Defer ordinary enrollment and replacement when evidence is unavailable. A future enabled emergency path may grant local ordinary peer access after witnessed enrollment and a recorded per-device quorum decision. | Keep authenticated local withdrawal available. Defer privileged grants, federation expansion, root rotation and recovery that re-enables access. |
| Clock uncertainty | Continue only when a trustworthy current-time interval still proves every relevant authority check. Otherwise retire affected sessions and deny reconnects. | Pause issuance and redemption when validity cannot be established. | Permit authenticated local actions that only remove access and whose authentication does not depend on the uncertain clock. Defer grants and state recovery. |
| Reconnect and reconciliation | Keep each affected authority under its prior ceiling until authenticated updates reconcile. Enforce newly discovered withdrawals before new admission and withdraw affected sessions. | Resume ordinary issuance for reconciled authorities. Emergency credentials require ordinary re-enrollment to gain ordinary or federated authority. | Resume grants only after the relevant authority, time and recovery checks pass. Keep unresolved identities or epochs unavailable for expansion. |

For every decision, use the earliest of the signed credential, status,
checkpoint, trust-chain, locally configured freshness, and applicable round
deadlines. Evaluate an age limit from the time of the authenticated evidence
itself. Cached reads, restarts, retries and round activation cannot reset that
age. A refresh allows a new decision within new evidence's limits. It does not
extend an old decision or reinstall a retired session. The stock status
profile's signed limit still applies during any future round. The existing
30-day figure in Admission §8 is an absolute design ceiling for separately
authorized emergency evidence. Its use requires selection and implementation
of that evidence profile, including its algorithm policy under #79.

### Site authorization and local issuance

Connectivity loss changes which evidence is available. It cannot activate a
round or widen privileges. Where deployment policy enables emergency operation,
the configured Site root and current officer quorum authorize opening or
closing a named Site-local round. Bind decisions to the deployment, Site,
network, current authority and officer-set generation, round identifier,
permitted scope and absolute time bounds. Persist activation before using it.
Expiry, verified withdrawal of the round or its authority, and an
authenticated local stop remove emergency access even if a quorum is
unavailable to sign a formal close.

For each emergency issuance, the same policy requires the current quorum and
Site root to authorize the witnessed subject keys and precise scope. Record
issuance in the local authenticated log before returning a credential.
Intersect the approved grant with the local round's ceiling and the issuing
authority's own scope. Keep the grant local to the designated deployment
partition, time-bounded, and ordinary-peer only. It conveys no route
administration, federation, or signing authority. The ordinary peer scope may
remain `mesh.peer` as in ADR-0065, provided the emergency authorization path
enforces those additional restrictions. An offline offer redemption record
proves single use within its store. It cannot stand in for the Site or officer
decision or prevent independent disconnected stores from redeeming the same
offer. Use one authoritative store per configured issuance path until a protocol
explicitly handles partitioned redemption.

### Time, persistence and reconciliation

- Represent trusted current time as an interval `[earliest, latest]`. Require
  `earliest >= valid_from` and `latest < valid_until`. Use the latest bound
  when checking maximum age. Reject unbounded uncertainty or an interval that
  overlaps a required boundary. Use a pinned time-authority policy and account
  for transport delay, holdover drift and suspend. A signed timestamp packaged
  with evidence can support when the evidence existed. A fresh challenge and
  response can help bound current time under that time source's trust
  assumptions. See [RFC 10049 §§3–4](https://www.rfc-editor.org/rfc/rfc10049.html#section-3)
  for Roughtime as a candidate. Select sources, acceptable uncertainty and
  holdover limits for the actual devices before enabling time-dependent
  emergency grants.
- Persist monotonic accepted state keyed by authority and deployment. Retain
  authenticated status generations, known withdrawals and checkpoint ancestry
  using the existing history designs. Persist the active round, its verified
  authorization and round floor before promoting it to an authority source.
  Reuse #58 for L2 generations if that plane is selected. An accepted-time
  floor constrains recovery. It supplies neither elapsed time nor a current
  upper bound after reboot. With no trustworthy reboot continuity, obtain new
  time evidence before reactivating time-dependent authority.
- Distinguish ordinary crash recovery from restoring an older disk image. A
  local store and its copy can share the same identifier, so a protected local
  database alone cannot detect whole-store rollback. Require an independent
  continuity anchor for unattended recovery from that threat. If continuity
  cannot be established, keep affected authority closed until an authorized
  recovery re-establishes time, authenticated state and required floors. A
  recovered process creates new decisions and cannot resume prior sessions.
- Reconcile by authorized lineage per subject and issuer. Apply authenticated
  withdrawals before accepting new grants, and preserve them through stale
  data and restart. Accept a higher membership or key epoch only when the
  authorized successor relationship verifies under #62. Quarantine conflicting
  successors, equal-generation divergence and incompatible checkpoint histories
  for the affected authority. Wall clocks and sequence numbers alone cannot
  settle forks. A durable, authenticated recovery decision must resolve the
  conflict before affected grants resume.
- On heal, submit the private emergency batch commitment and reconcile local
  rounds and member/key decisions. Log inclusion records what happened.
  Conversion to ordinary authority requires an ordinary eligibility decision
  and normal publication. Keep audit records scoped to authorized auditors
  and publish aggregate operational state without member activity histories.

### Site issuer clock continuity

The Site enrollment service may require a configured maximum difference
between wall time and elapsed time from the original process anchor. Each
checked wall sample is bracketed by elapsed-time readings. Both ends of
the possible displacement must agree within the configured allowance
before the issuer or status refresher uses the sample. A rejected sample
does not advance the accepted wall-clock floor. Restoring agreement still
leaves the original offer, token, and publication deadlines in force.

This check enforces continuity within one process. Its startup anchor
inherits the host's clock authority. The separate trusted-time profile
must establish the initial interval, continuity across restart, and the
approved treatment of suspend and holdover.
[ADR-0166](ADR-0166-roughtime-observations.md) records the proposed
authenticated interval source and how the enrollment issuer checks it.

## Verification before activation

Exercise both acceptance and denial through the selected production consumer.
Run the same admission policy and evidence transitions over tokio and
deterministic time where supported. If a real transport is unavailable under
madsim, exercise policy over the common runtime boundary there and demonstrate
transport effects on tokio. Record each outcome, the applicable deadline,
and the measured enforcement delay.

1. Lose publisher access while two enrolled devices are exchanging synthetic
   traffic. Reconnect using current retained evidence. Verify that retries
   and refresh failures preserve the original ceilings, that an unrelated
   bucket stays available, and that expired authority stops traffic.
2. Withdraw a member remotely during isolation. Confirm the partition's
   bounded exposure, import authenticated withdrawal on heal, deny reconnect
   and evict the affected installed session. Verify that an older observation
   cannot reactivate it.
3. Exercise the emergency decision path with and without authorized round,
   quorum, witnessed enrollment, fresh time and durable commit. Verify local
   ordinary-peering scope and rejection of privileged and federated use.
4. Cross validity boundaries under clock uncertainty. Regress the clock
   between decisions and across restart. Exercise suspend, a failed continuity
   check, and recovery from a verified anchor. Verify no old claim becomes
   usable again.
5. Restart during an active round. Preserve deadlines and known withdrawals.
   Reconcile competing key successors on heal and confirm that unaffected
   authorities continue within their existing limits.

The policy values in this proposal are for maintainer and Site review.
Selected hardware and applications, clock and continuity mechanisms,
emergency evidence, epoch reconciliation, and measured consumer outcomes
remain implementation and pilot gates.
