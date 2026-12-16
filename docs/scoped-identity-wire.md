# Scoped identity wire and test plan

[ADR-0142](../decisions/ADR-0142-scoped-identity-lifecycle.md) proposes
separate membership and device lifecycles. This plan records the wire
changes required for that design. The current schemas remain authoritative
until the corresponding changes, Rust and Go decoders, and vectors land.

## Proposed claim changes

Use exact deterministic CBOR and the current COSE profile. These proposed
CDDL fragments describe common claims, with references to the existing
bounded DID, status and timestamp types. Complete and validate the schema
for each affected artifact before its implementation.

```cddl
identity-scope = bstr .size 32
scoped-member-id = bstr .size 32
scoped-device-id = bstr .size 32
identity-epoch = 1..18446744073709551615
identity-event-ref = bstr .size 32
identity-suite = 1..65535

identity-lineage = {
  "scope": identity-scope,
  "issuer": did_uri,
  "issuer_epoch": identity-epoch,
  "member_id": scoped-member-id,
  "member_epoch": identity-epoch,
  "device_id": scoped-device-id,
  "device_sequence": identity-epoch,
  "suite": identity-suite
}
```

Scopes and member/device identifiers are random opaque values. The receiver
selects the expected scope from independently authenticated network or service
configuration. Interpret the suite only through the configured registry.
A scope does not authorize a capability by itself. Document each key type's
canonical encoding and exact length in its suite. Represent the current
network keys using the existing four fixed-width fields and verify the exact
full thumbprint. No unbounded opaque key blobs or unregistered suites.

| Artifact | Required changes |
| --- | --- |
| Network Member VC | Include the identity lineage in the hybrid-signed credential, the intended routing network, the exact tuple and thumbprint, current validity, scope-limited capabilities and the current status reference. Continue content-bound detached receipts. |
| Application device authorization | A distinct COSE purpose binds the application-domain lineage, the exact application signing key and suite, validity and status. Reference the current authorized lifecycle event when there is a predecessor. Give cross-application links independent scope and identifiers. Carry the assertion inside the selected authenticated application protocol. |
| Device transition | Bind exact predecessor event, action, successor sequence, successor key representation, scope, applicability times and all changed authority references. Encode initial device enrollment without a predecessor as a distinct claim case. Use separately labeled approval evidence for member approval, issuer authorization, and successor proof of possession. |
| Member lifecycle transition | Bind prior membership event and epoch, successor epoch, scoped member and authorized recovery context. Authenticate withdrawal and recovery through the claims and pinned roles required by the selected policy. Keep each device transition pointed at exactly one authorized member epoch. |
| Site authority transition | Bind prior issuer epoch and event, successor epoch and full replacement keys, scope and recovery policy/configuration reference. Include proofs appropriate to ordinary rotation or recovery, a cutover time and the private log receipt. |
| Persisted current state | Key by authority, domain, member and device as applicable. Store floors and exact accepted event digests, including withdrawals and conflict marks needed for restart and reconciliation. Persist grants and source updates transactionally. Use separately selected continuity anchors for restored-state detection under ADR-0141. |

Give new signed purposes explicit registry entries before encoding them.
Select an unambiguous, domain-separated content commitment for predecessor
references over the canonical claims representation. Include issuer, scope,
artifact purpose and suite in the reference contract. Exclude detachable
proofs whose refresh does not change those claims. Require the predecessor
digest and event sequence for each successor. Verify the exact prior accepted
authority, distinguish genesis from rotation, reject overflow, and cap
transition and proof chain length before decoding or iterating. Do not
truncate the identifiers when authorizing an operation.

## Site root transition claim

The [version 1 CDDL](../spec/cddl/credentials/site-root-transition.cddl)
fixes the issuer, scope, prior authority epoch and exact event, successor epoch
and full key set, recovery policy reference, transition kind, cutover, and
exclusive deadline. The successor epoch advances by exactly one. The event ID
is SHA-256 over the literal bytes `prudent-site-root-transition-event-v1\0`,
the canonical payload's eight-byte big-endian length, and the canonical payload.
The transition kind is part of those bytes.

The Rust codec and independent Go witness check the
[locked scheduled and recovery claims](../spec/vectors/site-root-transition/).
Before accepting an event, a relying party must compare the issuer, scope,
prior event and recovery policy with its trusted state. The successor must
prove possession. A scheduled transition also requires the still-trusted
predecessor's approval. Both kinds require the independently pinned recovery
authority and the content-bound log receipt specified in ADR-0142.

The successor signs the full canonical claim. The predecessor and recovery
authorities sign a [canonical 32-byte event ID](../spec/cddl/credentials/site-root-transition-approval.cddl).
The three signing purposes are `site-root-successor`, `site-root-predecessor`,
and `site-root-recovery`. Their standard COSE external AAD uses the relying
Site's configured scope as its binding. The receipt commits to the successor
envelope under that same context and the configured log. Recovery transitions
carry no predecessor approval.

A locally pinned recovery policy specifies a threshold and an ordered list of
up to 16 approver key sets. Its identifier is SHA-256 over the literal
`prudent-site-root-recovery-policy-v1\0`, followed by length-prefixed fields
for the one-byte threshold, one-byte approver count, and each approver's full
canonical key concatenation in configured order. Lengths are eight-byte
big-endian integers. Approval indices are one-based and strictly increasing.
Reject shared Ed25519 or ML-DSA signing keys between recovery approvers
or between an approver and either root.

The verifier authenticates the evidence against the retained issuer, scope,
prior event, epoch and recovery policy. It accepts within the cutover window
and caps the verified result by the authenticated checkpoint deadline. The
[verifier tests](../crates/prudent-admission/tests/site_root_transition.rs)
check both modes, wrong scope and role, duplicate recovery proof indices, and
an unauthenticated checkpoint.

The [durable lineage store](../crates/prudent-admission/src/verifier/root_lineage.rs)
records a verified replacement under a SQLite write transaction. It compares
the verified predecessor with the exact retained event, full root keys and
log pin. The stored clock floor advances with the transaction. Competing
verified successors to the same predecessor quarantine the lineage and
preserve the previously accepted event for audit.

Initialize from locally authenticated genesis configuration. Store the
current epoch, event ID, clock floor and any conflict marker independently
of the lineage database before activating the replacement. Opening a
database and loading active authority both require the exact independently
retained floor. A missing or mismatching floor requires operator recovery
with the lineage disabled. A restored database at an earlier epoch cannot
reactivate its keys. The operator restores databases while all writers are
stopped.

The [proof bundle](../spec/cddl/credentials/site-root-transition-bundle.cddl)
carries the logged successor, the scheduled predecessor approval, and ordered
recovery approvals. Rust bounds the whole bundle at 64 KiB, the logged
successor at 12 KiB and each approval at 4 KiB. A receiver can submit those
bytes to the lineage store. It selects the retained predecessor, authenticates
the proofs, and commits or quarantines under the same predecessor checks.
The independently retained floor still gates activation.

The admission verifier can load one Site anchor from the independently
retained floor through `Verifier::from_site_root_lineage`. Its signed status
provider must pin the active root's Ed25519 key. Member, delegation and RAC
decisions under a retired floor fail when checked. The lineage read uses
protected local storage. Asynchronous callers should use the blocking
verification entry points and run subsequent lineage checks on blocking
workers.

After committing a transition and retaining its new floor, rebuild the
verifier with the matching signed status provider. The cutover regression
uses new member and federation credentials and confirms rejection of the
previous root's evidence. Native Mesh retains the admission authority checks on an
established connection. Its connection monitor schedules local authority
checks at intervals of up to one second, including when idle, and retires the
connection when a check fails. Packet dispatch checks the deadline directly.
Provisioning other consumers and authorized recovery from quarantine
remain open.

### Native Mesh daemon provisioning

Use an admission-enabled daemon with a configured admission snapshot and
protected checkpoint and status histories. In lineage mode,
`site_root_pubkey_path` pins the genesis key set permanently. The daemon
uses the accepted active key set for signed bootstrap directories and
admission, including file-backed and HTTPS status.

```toml
[site_root_lineage]
path = "/var/lib/prudent-mesh/site-root-lineage.sqlite"
scope = "1111111111111111111111111111111111111111111111111111111111111111"
genesis_epoch = 1
genesis_event = "2222222222222222222222222222222222222222222222222222222222222222"
recovery_threshold = 2
recovery_key_paths = ["/etc/prudent-mesh/officer-a.cbor", "/etc/prudent-mesh/officer-b.cbor"]
active_epoch = 1
active_event = "2222222222222222222222222222222222222222222222222222222222222222"
time_floor_ms = 0
```

- Set the scope, genesis event, and ordered recovery keys from independently
  authenticated Site policy. The example uses placeholder digests. Store the
  configuration floor independently of the lineage database and its backups.
  Provision the initial database with `prudent-meshd init-site-root-lineage
  --config <file>`. Normal startup opens existing state and rejects an
  absent database, a different floor, quarantine, or a clock below the floor.
- Stage successor-signed bootstrap and admission artifacts. Advance the
  configured private-log checkpoint so it covers the successor receipt,
  then run `prudent-meshd apply-site-root-transition --config <file>
  --proof <bundle>` while the proof is current. The command commits the
  verified transition, then prints the three new floor fields. Protect and
  retain those fields before putting the new configuration into service.
  A failed command or incomplete cutover leaves startup subject to the exact
  independently retained floor. SIGHUP probes the files. Restart applies
  changes to the trust and status sources.
- The new status source must pin the successor's signing key. Retained bucket
  rows signed by the predecessor are authenticated with their configured pins
  on open, so repointing an old database at a new signing key can fail. Stage
  separately provisioned successor state and its fresh signed publications.
  Preserve independently retained status continuity for any unchanged
  federated issuers across the cutover. Migration of their retained status
  between stores remains open.


## Proposed Admission audience profile

Provision an opaque, nonzero 32-byte audience independently at each issuer and
relying verifier. A Nebula pilot deployment uses its full approved deployment
identifier as the Admission audience. Sites that deliberately federate into that
deployment share that audience. Separate deployments have distinct audiences
even when both trust the same issuer keys. Native Mesh's routing GID and an
application's correspondent identity each have their own role.

For a native daemon configured with an admission snapshot, set
`native_admission_audience` to the approved audience as 64 lowercase
hexadecimal digits. Native peers check their received membership and
federation evidence against this value. Configure it independently of the
routing GID and stage freshly signed credentials and receipts before
starting the daemon. Changing the audience requires a restart. Nebula
projection uses its explicit deployment argument.

```cddl
admission-audience = bstr .size 32
```

For Member VCs, Cross-Site Trust Credentials, Federation Groups and Capability
Deltas, use the raw audience bytes as the binding in the operation-selected
COSE context. The purpose labels and CBOR payload schemas stay as registered.
The exact external AAD is the literal `prudent-cose-v1\0`, the 8-byte
big-endian purpose length and purpose bytes, then the 8-byte big-endian
binding length and all 32 audience bytes. The same context enters the private
transparency commitment for each artifact. Rust and Go check the
[shared context vectors](../spec/vectors/cose/admission-audience.tsv).
Status signatures and public
checkpoint signatures stay tied to their own publishers. The verifier matches
status and receipt evidence to the already authenticated claims.

Both the issuer and the relying service derive their context from local
deployment policy. The relying service checks the entire presented path
against one expected audience and applies its existing trust anchors,
capabilities, status checks and log requirements. A proof for a different
audience, a mixture of audiences, or a proof signed with empty binding fails
under this profile. The relying verifier does not derive its expectation from
the signed artifact, a sender-supplied identifier or the DNS name.

Roll out the profile by provisioning the audience, issuing fresh credentials
and federation objects, and updating wallets, issuers and consumers together.
A verifier in this profile cannot fall back to empty binding. The existing
wire encodings remain the same shape. Old signatures and their receipts
cannot be reused in this profile. Use separate device keys across audiences
to avoid correlating a device by its public keys in both deployments.

For federation provisioning, use `prepare_x_site_tc`, `prepare_federation_group`
and `prepare_capability_delta` with the audience provisioned at the issuing
Site. Submit the pending request to the configured content log and use the
returned detached carrier. Serve the exact carrier bytes used in presentations.
For a Site's X-Site Trust Bundle, `encode_x_site_publication` checks each
carrier's issuer, audience, and inclusion against the Site's configured keys
and authenticated checkpoint history before producing the bytes for the
existing HTTPS publication endpoint. The receiving service still checks
publication, authority, validity and status. A Site publishes only trust
links in this bundle. Member credentials stay on their separate delivery path.

Use the Site's existing `prudent-enrollmentd` config and independently
maintained checkpoint history to stage the complete replacement bundle.
When the Site config specifies authenticated time, the command reads it from
the Site's private operator socket.

Prepare issuance from the canonical, unsigned credential payload approved
by the Site operator. For a cross-Site trust link, pass the approved
issuer-side parent scopes and cite the subject Site's independently
authenticated key snapshot in the claim. Use `federation-group` or
`capability-delta` for the corresponding claims, with their own allocated
status entries and approved scope. Only `x-site-trust` takes parent scopes.

```sh
prudent-enrollmentd federation-prepare \
  --config "$site_config" --kind x-site-trust \
  --claim "$approved_link_claim" --parent-scope mesh.peer \
  --out "$private_pending"
prudent-enrollmentd federation-submit \
  --config "$site_config" --kind x-site-trust \
  --pending "$private_pending" --out "$retained_logged_trust_link"
```

Use absolute paths in private directories for pending requests and issued
carriers. Repeat `--parent-scope` for each approved parent scope. If
submission fails, retry `federation-submit` with the same pending file to send
the identical blinded request. Keep the pending file private. Update the
independently maintained checkpoint history before staging inclusion evidence
that it has yet to authenticate.

```sh
prudent-enrollmentd federation-bundle \
  --config "$site_config" \
  --checkpoint-history "$checkpoint_history" \
  --carrier "$retained_logged_trust_link" \
  --out "$new_bundle"
```

Repeat `--carrier` for every trust link that should remain in the
publication. Omitting the flag stages an empty publication. The command
writes a new output file and leaves the bundle currently served over HTTPS
in place. Install the completed bundle through the Site's existing publisher
at the DID service URL.

This profile covers the logged membership authority set. A selected
deployment also needs explicit issuer, wallet, federation publication and
verifier provisioning, plus independent Rust and Go enforcement. Enrollment
proofs, reaffirmation challenge and response, application authorization and
offline issuance have separate entries in the inventory below.

## Adding a device at one Site

The current device hybrid-signs a distinct device-addition approval under the
configured Admission audience. The approval binds the digest of its exact
signed Member VC to the new device's full thumbprint and exact target status
reference. Both bounds of the Site's decision time must fit within the
approval's signed interval of at most ten minutes. The Site independently
witnesses the new keys and verifies the approving membership against the
current status and independently retained checkpoint history. Only direct
membership in the same issuing Site and deployment can approve an additional
device through this path.

The requested new capabilities must be a subset of the approving membership.
The new credential's expiry cannot exceed the approving credential's
expiry. The Site checks that the approving device's status remains current
and unrevoked through offer redemption and credential release, bounded by
the original approval and authenticated membership deadlines. The exact
unused status slot is reserved durably before releasing the offer. That slot
provides the approval's single-use identity, including across restart. The
stock wallet proves possession of its independently generated new keys in
its own bound enrollment challenge.

The approval and approving credential remain with the devices and private
operator workflow. They are absent from the issued Member VC, wallet offer,
and public log. The Site's approval gives network enrollment authority for
that device. Application contact trust still follows the selected app's
witnessed procedure.

[Device addition CDDL](../spec/cddl/credentials/device-addition.cddl)

## Planned device rotation at one Site

The still-enrolled device signs a rotation approval for the exact successor
key set and unused status reference. The signed member digest identifies
the exact predecessor credential. Use the same canonical claim fields and
ten-minute maximum approval interval as device addition. Use the distinct
`device-rotation` COSE purpose and the verifier's configured Admission
audience. Neither action's approval validates for the other action.

At preparation, the Site must verify the current direct membership, exact
target reservation, approval interval, and effective capability ceiling.
The pending transition must retain the predecessor and successor, its
authority deadline and ceiling across restart. Only one transition may
reserve a successor for a device. A staged approval cannot issue a grant.
The successor must prove possession of its own keys. The Site must verify
authenticated withdrawal of every predecessor slot before offering successor
authority, and it must withhold issuance while authority is uncertain.
An expired approval requires a new approval while the predecessor can still
authorize a rotation, or witnessed recovery after withdrawal. Keep
transition records private and require separate correspondent reverification.

Use the [Site rotation commands](site-enrollment-service.md#rotate-a-witnessed-device)
to prepare and complete this transition. Preparation reserves one successor
and blocks further enrollment of the prior device under this Site and
deployment. Current credentials continue under their status policy until
withdrawal. The protected reservation records the authority and credential
deadlines and the digest of the approved Site root and grant scope. The Site
checks that configuration again at cutover. Completion issues one offer and
retains the committed reservation across restart. The same authority deadline
applies through token exchange and credential release. The Site can cancel a
prepared reservation even with unavailable time or status. Cancellation
keeps the target slot and keys unavailable and clears the predecessor's
reservation without changing its signed status. An offer may have left the
Site once committed, so recovery requires authenticated withdrawal of the
committed successor before witnessed replacement.

## Witnessed device replacement at one Site

The stock Site operator can authorize replacement of a lost device in the
current issuer, deployment and status bucket after independently witnessing
fresh device keys. The operator identifies the exact prior device
thumbprint and one assigned slot. The Site checks the original audience and
full device thumbprint against its private enrollment reservations. It
requires one authenticated, current bucket view showing revocation of every
slot reserved for that device in the selected audience. It allows one
distinct successor for the device, regardless of which prior slot was named.
Subsequent offers in that namespace and audience refuse the replaced keys.
The new device uses the normal witnessed enrollment proof for fresh keys.
The reservation does not reestablish application contact trust or move keys.

The Site stores one [117-byte record](../spec/cddl/local/enrollment-reservation.cddl)
per reserved index in the existing Site, status URL, and bucket namespace.
The record contains the Admission audience, full device thumbprint,
predecessor slot, and rotation state and limits. An all-ones predecessor
denotes enrollment without a predecessor. The reservation consumes its index across all
audiences served by the namespace. The private namespace lock and one
atomic durable record prevent concurrent successor forks. The supervised
state fingerprint includes the exact reservation contents, keyed by index
and ordered ascending. No device identifiers, predecessor links or human
details are added to the offer, public log entry, or Member VC.

Hold the protected slot records and independent state fingerprint through
restart and restore. A reservation can remain after unsuccessful delivery.
Do not recycle a slot or authorize a second successor for the same device.
The [operator procedure](site-enrollment-service.md#authorize-a-witnessed-replacement)
reads one device's reservation list under the namespace lock and keeps the
report private. A Site authorizes resolution using its witnessed enrollment
process and retains the audit trail. This operator flow covers same-Site
replacement in a single status bucket; separate application reverification
and receiver withdrawal apply to the pilot.

## Signed scope inventory

The expected binding for an operation comes from the verified request,
configured authority, selected current peer or authenticated group context.
A verifier never learns its expected binding solely from the incoming object.
Signed fields and external AAD may each carry context. Required values must
agree wherever both are present. Preserve a portable issuer object only when
its consumer checks the separate audience-bound access evidence.

For witnessed enrollment in a provisioned deployment, `oid4vci-proof` uses a
96-byte external binding. Concatenate the approved Admission audience, the
full witnessed device thumbprint, and SHA-256 of the normalized HTTPS issuer
base URL, including its final slash. The existing proof payload authenticates
the issuer DID and the nonce for the current access token. The proof purpose
and credential configuration select the issuance action. The issuer derives
its expected binding from local policy and the witnessed keys. It verifies
the proof before the credential request can consume the token, check current
status, or submit an issuance to the log.
The standalone native phone signer requires the approved deployment and
canonical issuer-base digest. It derives the full device thumbprint from its
local keys and produces the same proof bytes as the HTTPS wallet. The
Rust issuer, Rust HTTPS wallet and Go conformance issuer require an explicit
deployment audience. The issuer also binds the signed Member VC and its
private log commitment to that audience.

The inventory covers the current closed `CosePurpose` registry. A proposed
binding is an implementation requirement for the corresponding retained path.
Existing native routing and L2 bindings stay in their own layer. Configure
different GIDs and L2 group IDs for separately isolated routing domains that
share authority, and keep the full configured audience ID for admission.
Consumers that do not implement a required scope check cannot claim that
isolation.

| Purpose | Scope disposition |
| --- | --- |
| `oid4vci-proof` | Check the issuer endpoint, issuance session, intended audience, requested action and exact new device keys. Bind the challenge to the same request and consume it only after verification. |
| `reaffirmation-challenge` | Bind the selected Site, relying domain, challenge session and previously verified member/device. Expire and consume against that exact session. |
| `member-vc` | Require the selected issuer, audience and device binding. A deliberately shared federation audience is portable across its authorized Sites. An independently configured network or service uses its own credential. |
| `x-site-trust` | Require the configured issuer/subject pair, authorized federation audience and effective delegation scope. An explicit common federation policy can authorize multiple Sites. |
| `federation-group` | Bind the authorized federation audience and exact group under the configured authority. Check membership and capability ceilings on the receiving path. |
| `capability-delta` | Bind to the exact audience, issuer, target credential or lineage and authorized authority epoch. Changes cannot exceed the checked parent policy. |
| `reaffirmation` | Bind the expected Site and audience, subject device and original authenticated membership ceiling. Treat this as reaffirmation of a key for that scope. A service still checks access authority. |
| `device-addition` | Verify the configured Admission audience, direct approving membership, exact successor keys and target status slot. Recheck the approving membership status through issuance. |
| `device-rotation` | Bind the exact predecessor credential, successor keys and slot to the expected Admission audience. Require current authority at preparation and authenticated withdrawal before cutover. |
| `offline-offer` | Use the approved audience as the COSE external binding. Authenticate the embedded logged Member VC under the same audience and issuing Site, and match the expected device before claiming redemption. |
| `meshcore-psk` | Require the pinned Site key, exact group, full recipient and independently approved rotation ID before releasing key material. |
| `status-bucket` | Keep publisher-scoped portability. Check the pinned issuer and exact canonical URL, bucket and index from already audience-authorized evidence. A valid bucket grants no standalone access. |
| `status-snapshot` | Bind the pinned publisher and independently provisioned status catalogue. A catalogue can supply status across authorized deployments that share the same bucket namespace. |
| `status-mutation` | Bind the pinned publisher and status catalogue in both the signature and the log commitment. Apply revocation only to an authorized reference in that catalogue, with per-catalogue sequencing. |
| `did-document` | Bind the configured Site DID and current full root thumbprint. Offline verification requires the independently approved body revision. A verified document supplies discovery metadata under the pinned authority. |
| `site-root-successor` | Bind the relying Site scope and sign the full canonical transition claim with the replacement keys. |
| `site-root-predecessor` | Bind the relying Site scope and exact transition event under the still-pinned predecessor keys. |
| `site-root-recovery` | Bind the relying Site scope and exact transition event under the independently pinned recovery quorum. |
| `disaster-officer-set` | Bind Site and officer generation. Keep sets issuer-scoped only where every actual round additionally binds its authorized deployment and network. |
| `disaster-log-entry` | Bind Site, deployment/network, round, authority epoch and predecessor. Verify before interpreting issuance or round changes. |
| `disaster-batch` | Bind the same Site, deployment and round when checking the original entries and private log commitment. The batch supplies audit evidence. Authority continues to depend on the policy for each issuance. |
| `root-announcement` | Retain verification against the locally configured GID under ADR-0137 and require the current full sender identity and role. |
| `peer-advertisement` | Retain verification against the locally configured GID under ADR-0137 and require the current full identity, route scope and applicable role. |
| `bootstrap-list` | Retain the configured Site context and independently check the expected GID and freshness per ADR-0136. Keep discovery separate from admission. |
| `l2-boot-nonce` | Retain the configured 16-byte group context under ADR-0138. Require current membership and the applicable generation/replay rules. |
| `l2-group-epoch` | Retain the configured group context under ADR-0138. Check issuer role, recipient and durable group epoch policy. |
| `l2-pairwise-init` | Retain configured group context under ADR-0138. Check full participant identities and current key-establishment context. |
| `l2-pairwise-response` | Retain configured group context under ADR-0138. Check the matching initiation and participants before accepting keys. |
| `tls-key-delegation` | Retain explicit checks of the configured GID, expected certificate role/key, full four-key binding, derived address and validity. A valid delegation still requires live proof of possession and applicable admission. |

Reaffirmation requires a configured deployment and uses the full Admission audience
in the challenge and RAC COSE external bindings. The member signs the
authenticated challenge fields and pinned Site key, followed by the
length-prefixed audience, under the literal `prudent-rac-proof-v3\0` tag.
The Site keeps each challenge with its issuing Site, signing key, and
audience and checks them before redemption. The verifier checks the RAC under the
currently authenticated membership's policy and original authority ceiling.

An offline offer for a provisioned deployment carries the complete logged
Member VC. Use the deployment's retained authenticated status and checkpoint
sources. Verify the offer and device binding before consuming the issuer's
offer ID. Each Site allocates offer IDs uniquely across its deployments, so
the issuer and offer ID remain the single-use key. Recheck the trusted
interval and authenticated credential deadline before and after committing.

### Deployment-scoped disaster issuance

The operator provisions the nonzero 32-byte Admission audience, 5-byte
network GID, Site DID, current Site key set, expected officer generation and
active round identifier independently of presented evidence. The generation is SHA-256 of the complete
canonical `DisasterOfficerSet` payload. The authenticated, Site-signed roster
must match that exact generation. The 133-byte binding is the concatenation
below. Every component has a fixed width.

```text
admission_audience[32] || network_GID[5] ||
SHA-256(UTF-8(Site_DID))[32] || Site_root_key_set_thumbprint[32] ||
officer_generation[32]
```

Use the full binding in the COSE external AAD of each original log entry and
of the reconciliation batch, including its private content-log commitment.
The round identifier, timestamps and predecessor remain in the signed entry
payload. The raw role inputs use the literal tags
`prudent-disaster-officer-v2\0` and `prudent-disaster-site-root-v2\0`.
Each tag is followed by the RFC 8949 deterministic claim used by ADR-0143,
preceded by its u64 big-endian byte length. Append the u64 big-endian binding
length and the full binding. The signed claim covers the exact round,
issuance, device key set, capabilities and validity. Deployment-scoped
issuance requires exactly `mesh.peer`. The existing Site-scoped roster
signature stays portable across rounds that explicitly pin that generation.

The local SQLite schema version 2 stores the binding beside the Site root
and round pins. The empty floor still denotes a freshly provisioned store.
For a nonempty scoped floor, start the hash with the literal
`prudent-disaster-log-recovery-v2\0` followed by the length-prefixed binding,
then the original sequence of root thumbprint, round, length-prefixed Site
DID and exact length-prefixed signed record bytes. A separately retained
floor and authoritative local policy are required at restart. A closed
round denies recovered peer access. SQLite schema version 1 files require
fresh provisioning before use with this pre-release implementation.

### Other retained signatures

The current AEM control frames use the direct network-bound QUIC peer.
ADR-0145 retires the unused PinSketch failure signing input. #79 tracks the inventory and conformance of raw signing inputs,
including the remaining digest-based inputs. ADR-0143 specifies the literal
inputs for the two disaster authorization roles and ADR-0144 for RAC proofs. An adapter consuming a credential or an MLS/application signing
operation must have a separate expected context. Check certificate,
allowlist, group or service mappings in the selected production consumer. A
passing Prudent signature test cannot establish an adapter's behavior.

## Evidence before rollout

- Produce Rust and Go byte-equality vectors for each retained new or changed
  artifact, including canonical claim bytes, COSE protected fields, exact
  external AAD, predecessor reference and verification result. Use independently
  prescribed COSE inputs where applicable.
- Use two domains with intentionally reused roots and device keys as a
  verifier negative. Verify each scoped proof through its actual receiving
  operation. Include the wrong domain with an otherwise authorized issuer, a
  valid credential in the intentionally shared federation audience, and an
  issuer status object that remains valid for exact authorized references.
- Verify rotation, wrong predecessor, rollback, conflicting successor,
  withdrawal, root replacement, unsupported and downgraded suites. Preserve
  unrelated members' validity. Exercise restart and recovery with the same
  production policy through tokio and deterministic simulation where supported.
- Present a known contact with an issuer-signed but unapproved replacement key.
  Verify that the client withholds private content until there is a validated
  transition or explicit out-of-band reverification. Exercise device removal,
  a client behind a router, and group rekeying on the selected application.
- Inspect public discovery output, logged commitments, exported diagnostics
  and normal peer presentations. Verify that public and cross-domain output
  lacks shared per-member identifiers, shared device keys, or contact records.
  Verify actual address cutover and old-key withdrawal on the selected network
  consumer.
