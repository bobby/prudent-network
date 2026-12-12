# ADR-0142 — Scoped membership and device identity lifecycle

**Status:** Proposed
**Date:** 2026-12-11
**Deciders:** Project maintainer and pilot Site operators
**Related:** #59, #60, #61, #62, #63, #64, #73, #74, #79; ADR-0085, ADR-0087, ADR-0141. L1, L7–L10, L12, L15, L18, L23, L25.

## Context

The existing member credential, mesh address, routing key and peer advertisement
bind to the same four public keys. This gives a verifier a precise device-key
binding. The same tuple in another network exposes a stable thumbprint even
when its IPv6 address differs. Generating a replacement tuple changes the
thumbprint and address. The protocol currently offers no client-facing proof
that the replacement device serves the same person. A router's credential also
provides no proof of the identity of someone using a client behind it.

## Proposed decision

Keep L15 as a per-device, per-network invariant. Have the issuer attest human
membership and device authorization separately. Keep a member's name and any
cross-realm account mapping in the responsible attester's access-controlled
records. Allocate independent random identifiers and key material for each
network or application trust domain. A domain is a configured audience within
which a relying party deliberately accepts identity correlation. Network and
application domains are distinct even when administered by the same Site.

| Identifier | Scope and interpretation |
| --- | --- |
| Site issuer DID and authority epoch | Identifies the issuing authority selected by a verifier's policy. One issuer can attest multiple domains if the policy explicitly authorizes it. |
| Member ID | Random opaque identifier allocated per domain. Identifies a membership record with its own eligibility and withdrawal state. It appears only in authorized presentations and records for that domain. |
| Device ID | Random opaque identifier allocated per member and domain. Remains stable through a planned rotation of the device's keys. A replacement for a lost device gets a new device ID. |
| Routing thumbprint and address | Derived as today from the full network-device keys and configured GID. Recomputed when the tuple rotates. Router and user endpoints receive independent identities. |
| Application device keys | Generated at the application endpoint, separate from the routing keys. Bound by the application-domain attestation to an exact public-key representation and applicable suite. |

A verifier authenticates the exact scoped device, issuer and lifecycle state,
then evaluates capability and status separately. Shared capability labels are
usable only inside the selected domain. Federation can carry a credential to
more than one Site inside the same explicitly authorized domain. Crossing a
different domain uses a new audience-specific credential and separately
generated keys. Logging, directory distribution and routing advertisements
use only fields needed by their own consumers. Public log entries remain
private commitments under Admission §3.4. A Site holding enrollment records
can correlate the enrollments it administers. Local routing observers can see
operational device identifiers and traffic metadata.

W3C's DID privacy analysis describes the same limitation on pairwise
identifiers when the underlying keys or other fields are reused.
[W3C DID Core §10.2](https://www.w3.org/TR/did/#did-correlation-risks)

### Enrollment and transitions

- **Initial enrollment.** The Site's authorized attester witnesses the
  member by the selected community process. The new device generates keys
  locally and proves possession in a single-use challenge bound to issuer,
  domain, requested action and exact new keys. The issuer records its
  witnessed decision, creates the scoped member/device records, and issues
  the corresponding device credential and purpose-specific status reference.
  A device private key never moves between devices.
- **Adding a device.** Require the same new-device proof and authenticated
  member approval using a previously verified distinct device or configured
  member recovery authority. Require the Site's current eligibility check.
  Issue a distinct device ID and status reference. Applications require their
  own device/contact authorization before using it for private conversations.
- **Planned rotation.** The recorded current device authorizes its successor
  keys and the new keys prove possession. An authorized issuer checks the
  exact preceding state, records the approved successor, and changes status
  under one authoritative state-machine transition. Verifiers accept the
  successor only at its agreed cutover and withdraw prior authority at that
  boundary. Connections and application devices reauthenticate. For network
  key changes, compute the new address from the new tuple. Software must
  update endpoints or rediscover them rather than assign the old derived IP
  to the new keys.
- **Lost device.** Handle a lost-device report through a previously enrolled
  device, configured recovery authority, or a witnessed Site process that
  can remove access. Withdraw the old credential and remove its client from
  applicable application sessions or MLS groups. A new device uses fresh
  keys, a new device ID and its own status record. Disconnected consumers
  learn withdrawals under the limits in ADR-0141.
- **Member recovery.** Enrollment records one or more member-controlled
  recovery authorities scoped to the selected application and domain. An
  authorized recovery requires the configured recovery proof, the Site's
  witnessed decision and new-device proof of possession. If those recovery
  proofs are unavailable, a Site may issue fresh membership after witnessed
  enrollment. Known correspondents must explicitly reverify out of band
  before treating the new keys as the same contact. Ordinary routing keys
  cannot authorize replacement of a previously verified application key.
- **Site root replacement.** Bind the issuer DID, exact prior authority
  event, successor keys and new authority epoch in a logged transition.
  Require successor proof of possession and approval by recovery authorities
  pinned before replacement. A scheduled transition also uses the current
  root when it remains trusted. A compromised root cannot approve its own
  recovery. During uncertain or disconnected recovery, deny use of new
  authority until the required proofs reach the relying parties. Update
  federation trust, issuer key pins, and consumer state under the same
  cutover rules.

Record distinct issuer, membership and device counters. The member record
changes on membership withdrawal or recovery; ordinary rotation changes one
device's sequence and does not grant authority to other devices. Bind every
successor to the exact predecessor event, approved scope, and authority epoch.
If two valid-looking successors conflict, stop authorizing grants from that
affected lineage until authenticated recovery resolves it. Keep durable
withdrawals and sequence floors through restart. A higher sequence or later
timestamp alone supplies no authority. Keep one authoritative writer per
lineage until a replication protocol can preserve those rules. See ADR-0141
for partition reconciliation and full-store recovery.

### Application identity

Display a name as an attester-backed label. Verify the underlying scoped
correspondent identity, exact device key and its current authorization. First
contact uses the selected witnessed or out-of-band trust flow. For a known
contact, use a locally pinned authorization, a verified transition from that
authorization, or explicit out-of-band reverification. Show a recovery or
unverified key change before sending new private content. A valid Site
credential by itself cannot silently replace the key of a known correspondent.

An application behind a gateway authenticates its remote counterpart end to
end. If the selected application uses MLS, bind each LeafNode's actual
signature key and current authorization under the application credential
profile. Keep network admission, the application's contact pin, a group's
membership decision and its encryption state as separate checks. Carry out
device removal with actual group and consumer enforcement.
[RFC 9420 §§5.1–5.3](https://www.rfc-editor.org/rfc/rfc9420.html#section-5.1)

### Suite and schema migration

The pilot has a configured minimum suite for each operation and consumer.
An issuer attests the permitted suite and canonical key representation. The
verifier checks them against its own authenticated policy and the keys that
proved possession. A wire value or peer offer cannot reduce the minimum.
Unknown suites, extra signature algorithms and mixed key layouts fail closed.
A planned suite change uses a verified transition and new device keys. If
the predecessor suite is no longer trustworthy, use the independently pinned
recovery path. L15 still requires both sides to agree on the exact full
network-device binding for each supported suite. For a different key layout,
define a new registry entry, type and address derivation profile before any
overlap. The current four-key derivation remains exact for the current suite.
Pre-release deployments replace old artifacts at the selected cutover.
Any later overlap needs explicit retirement times, consumer support and
downgrade tests under #79.

Before implementation, specify CDDL for the audience-bound Member VC, scoped
application device authorization, member/device transitions, and Site authority
transition. The field contract and cross-network inventory are in
[Scoped identity wire and test plan](../docs/scoped-identity-wire.md).
The identities, predecessor and suite are signed fields. For artifacts signed
with network- or service-shared keys, bind the receiver's expected context in
standard COSE under ADR-0087, or use the literal tagged and length-prefixed
input for raw signatures. Freeze the context and its vectors with the schema.

## Alternatives and KERI evaluation

| Model | Strengths | Costs and disposition |
| --- | --- | --- |
| Fixed four-key identity everywhere | Small identity surface and direct address/key verification. | Keeps rotation tied to the same identity and exposes a shared identifier across domains. Keep the binding for individual network devices. |
| Scoped issuer assertions and explicit transitions | Reuses admission, status and private receipts. Member and device continuity can be app-private and separate from addresses. | Requires durable authority state, operational recovery, subscriber pinning and consumer enforcement. Proposed for the first pilot. |
| KERI AIDs and key event logs | Stable self-certifying identifier through permitted key rotation. Separates signing and rotation authority with next-key commitments. Witness receipts provide evidence about event histories. | AID control still needs a Site attestation to establish human eligibility. A reused AID reveals linkage across domains. Witness and recovery policy, key-history distribution during outages, crypto/suite support, storage and client conformance add deployment work. Defer KERI for the first pilot. |

KERI's separation between everyday signing and offline rotation authority is
worth retaining as a design principle. Reconsider an interoperable KERI adapter
if the selected deployment needs portable, holder-controlled continuity across
independent issuers. Require evidence for scoped correlation, partitioned
history delivery, conflicting witness views, algorithm support and recovery
with the actual clients. Verify those properties against Prudent's existing
issuer, revocation and application policies before selecting it.
[Trust Over IP KERI specification](https://trustoverip.github.io/kswg-keri-specification/)

## Verification

The first application and authorities remain choices in ADR-0085. Before
activation, exercise device enrollment, replacement and known-contact recovery
through that client, including a client behind a router. Verify withdrawal and
routing reachability after rotation and cutover. Test branch conflicts,
restart, stale authority and heal using the verification plan linked above.
The proposal has no wire or runtime effect until the relevant profile is
accepted and implemented.
