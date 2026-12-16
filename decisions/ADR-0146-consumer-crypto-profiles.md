# ADR-0146 — Cryptographic claims and pilot profile selection

**Status:** Proposed
**Date:** 2026-12-11
**Deciders:** Project maintainer and selected pilot operators
**Related:** #60, #61, #62, #63, #64, #65, #72, #73, #77, #78, #79, #80; ADR-0085, ADR-0108, ADR-0109, ADR-0141–0145. L4, L9, L10, L12, L15, L16, L23, L25.

## Context

Prudent Admission attests an authorized device key. It does not select the
peer protocol or application cipher that a downstream consumer runs. The
[per-consumer inventory](../docs/consumer-cryptography.md) records where
confidentiality ends, which keys authenticate a live session, and what
revocation, trusted time and recovery evidence is required.

## Proposed pilot policy

Use synthetic traffic while evaluating any classical path. A selected
classical consumer may carry already protected application ciphertext if
its network authentication and other visible metadata fit the pilot threat
model. The application's endpoint keys, authentication and recovery must
independently meet the claimed profile. A network operator or relay should
learn no conversation plaintext merely by holding a network role. No
classical-only path counts toward active-PQ human identity, membership
authorization or encrypted communications evidence.

Before claiming active-PQ authorization, every freshness and control input
that can grant, extend, or restore access must be independently authenticated
under that profile, in addition to the peer's live proof. Prioritize a hybrid
status publication and a hybrid authority over the exact checkpoint used for
positive admission. Prefer an additional, independently pinned checkpoint
attestation if the upstream log format cannot supply the required evidence.
Define the scope, receipt/consistency relationship, time bounds and local
generation floor before changing its CDDL or wire format. Retain existing
withdrawals through any profile migration. A publisher that can only provide
classically signed hints can signal a retry or support conservative denial
under an explicit availability policy. Such hints cannot clear a retained
withdrawal, refresh status authority or advance a positive decision's floor.

The current RAC path can supply optional classical liveness during
evaluation. Keep it out of decisions that require active-PQ liveness until a
stronger proof is specified and implemented. Keep emergency issuance disabled
in the proposed first pilot profile until round and quorum authorization
meet its threat model. A Site countersignature and an officer quorum are
independent requirements. A hybrid Site signature cannot add a PQ
requirement to officers whose individual proofs are classical.

Use application key continuity under ADR-0142. Native link ML-DSA-44 and the
experimental MLS provider are candidates for separate deployment boundaries,
subject to review and real consumer evidence. The existing MLS provider's
private-use codepoint, Basic Credential and application lifecycle need
dedicated integration review. Ordinary opaque ciphertext carriage can use a
standard network tool without importing its identity keys into Prudent.

### Suite changes and rollback

1. Define one authenticated policy per audience and operation. Record the
   allowed suite IDs, minimum permitted profile, canonical key encoding,
   trusted issuer and update authorities, and activation/retirement dates or
   epochs. Bind these to the expected deployment context. Peers can agree on
   a suite only within the policy. Unknown suites, omitted required signature
   legs and unsupported policy generations fail closed with an aggregate
   diagnostic. Never retry with a weaker profile as a side effect of failure.
2. Preserve the current native TLS constraints under ADR-0108/0109. The
   application and admission layers verify their own allowed profile in
   addition to live TLS authentication. For a selected external consumer,
   pin the binary, configuration and actually negotiated path before assigning
   its profile. Check mixed-version peers and both connection directions.
3. Install a new profile through an authenticated software and configuration
   update with its own recovery controls. Check the digest of the installed
   release and the applied configuration. Persist the accepted update and
   authority epochs using the chosen continuity mechanism. Restore earlier
   software only through an authorized recovery whose policy still enforces
   the active floor. Never handle an unsupported suite by lowering a trust
   boundary at restart.
4. For a new network identity suite, generate fresh keys and apply the
   predecessor or recovery proof under ADR-0142. Derive the new address
   from the newly authorized suite's full key material. Update pins and
   discovery separately from human identity, withdraw old credentials and
   force consumer reauthentication. Pre-release deployments cut over together
   and replace old artifacts. An overlapping release requires an explicit
   scope, cutoff and denial tests on each actual consumer.

### Shared-key signing audit

| Path | Current disposition |
| --- | --- |
| Standard Prudent COSE claims and TLS delegation | Use RFC signing structures with operation-selected purpose/context under the approved COSE-only rule. The independent Go oracle checks exact signing structures for its covered corpus. The audience audit is tracked separately in [the scoped identity plan](../docs/scoped-identity-wire.md). |
| Native TLS CertificateVerify and X.509 | Use the dedicated ML-DSA-44 TLS key with the standard transcript/key semantics. A separate hybrid COSE delegation authorizes that TLS key. Keep the TLS key outside application and issuer signing APIs. |
| Deployment enrollment | The [OID4VCI proof](../crates/prudent-core/src/oid4vci.rs) uses standard Ed25519 COSE. Its payload starts with `prudent-oid4vci-pop-v1\0` and frames the nonce and Site DID with big-endian u32 lengths. The deployment context binds the audience, witnessed device thumbprint and issuer base digest. |
| RAC raw member proof | The [scoped helper](../crates/prudent-core/src/reaffirmation/mod.rs) uses `prudent-rac-proof-v3\0` and ten fields with big-endian u32 lengths, ending with the pinned Site key and the audience. ADR-0144 records the earlier signing rule. |
| Deployment-scoped disaster authorization | The [officer and Site helpers](../crates/prudent-core/src/disaster/authorization.rs) use `prudent-disaster-officer-v2\0` and `prudent-disaster-site-root-v2\0` respectively. Each frames its payload and the [deployment binding](../crates/prudent-core/src/disaster/scope.rs) with big-endian u64 lengths. The Site signs the collected officer signatures as part of its payload. See [round and roster checks](../docs/scoped-identity-wire.md#deployment-scoped-disaster-issuance). |
| MLS | The built-in client generates dedicated MLS signature keys and hands them to `mls-rs` for MLS signature contexts. The GroupFrame wrapper contributes authenticated metadata to MLS. Keep those keys separate from the member's four-key identity and test that an authorized credential binds the actual MLS leaf key before activation. |
| Pinned C2SP log | Verify the standard checkpoint note with a dedicated log pin. Keep the log key separate from Site/member signing keys. Test installation and migration policy for cross-purpose key reuse. |
| Witnessed Nebula enrollment | [ADR-0159](ADR-0159-nebula-host-key-authorization.md) requires a separate host key. The member authorizes it using standard hybrid COSE under `nebula-host-key`. The deployment and full member thumbprint bind the proof. [Pilot checks and limits](../docs/consumer-cryptography.md#nebula-host-keys-on-the-selected-pilot-path). |
| Other integrations | Preserve standard formats at their own key boundaries. The current Yggdrasil adapter projects the member Ed25519 key and therefore leaves key sharing across protocols unresolved. Require distinct audience-specific consumer keys before approval, linked through a verified assertion under ADR-0142. The generic Nebula `manifest_for` helper and the Tor adapter project the member X25519 key. Treat that KEM/identity reuse as an independent key-separation and correlation requirement. |
| PinSketch failure | ADR-0145 retires the unused raw helper. Live control is bound to the authenticated direct peer and current routing connection. |

## Evidence required for profile approval

- Pick the application, devices, underlay and operable authority policy under
  ADR-0085. Publish the complete profile, including key availability,
  confidentiality termination points, time holdover, trust on failure, and
  what the software/configuration updater is allowed to change.
- Use the actual selected clients, hosts and policy entry points to verify
  positive access and reject stripped signatures, wrong purpose/scope, borrowed
  keys, older epochs, invalid or absent freshness evidence, and unsupported
  suites. Inspect which algorithms and authorities were used. Record effective
  update and session withdrawal with retained credentials and an established
  connection. Exercise an authenticated correspondent behind a router.
- Exercise loss of a key or epoch, restoration of the approved state, and a
  partition handling decision under ADR-0141. Verify an authorized revocation
  survives a restart, a weaker peer cannot make a valid session, and only
  appropriate fresh keys restore future access. Confirm what application
  plaintext remains visible to relays and participating group recipients.
- Complete independent review and retest of the retained deployment boundaries.
  Preserve the Rust–Go byte-equality gate for frozen protocol contracts. Keep
  test inputs and findings scoped to the claims actually exercised.

ADR-0085 records the subsequent selection of self-hosted SimpleX over
Nebula with a plain-LAN control. The
[SimpleX cryptographic inventory](../docs/consumer-cryptography.md#simplex-on-the-selected-pilot-path)
ties the synthetic profile observations to the pinned Linux binaries.
Both Site operators must approve the concrete deployment profile, and the
independent review and field acceptance gates apply before sensitive use.
