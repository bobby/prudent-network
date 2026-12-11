# Capability Delta revocation (ADR-0105)

Allocate a revocation entry for each issued Delta, just as for a member VC or
federation credential. Include the canonical status URL, explicit bucket number
and selected index in its signed `status_list_ref`. Publish authenticated status
under the Delta issuer's configured key. Credential validity does not replace
status freshness; neither the base VC's status nor a similarly named foreign
list is evidence for a different Delta reference.

The verifier validates every presented Delta's identity, base VC and issuer,
hybrid signature, validity, content receipt and own status before applying it.
It uses the shared bounded provider/history path and checks a cached bucket's
selected bit independently for each reference. Revoked additions **and removals**
reject the decision; they are not silently dropped. A status failure is exposed
as `DeltaStatusFetch`, `DeltaStatusBucket` or `DeltaRevoked`, carrying the Delta ID.

Membership, scope verification and RAC request/proof use the same policy. The
earliest consumed Delta status expiry joins the existing VC/TC/Group/Delta and
checkpoint ceilings. A failed proof-time refresh or revocation does not consume
a legitimate RAC challenge. Observing a revocation prevents replay of an older
publication through the signed provider's memory/durable history. Durable mode
requires the provisioning in [status-history.md](status-history.md).

The old claim without `status_list_ref` is rejected. This is an incompatible
pre-release field addition with no optional/default reference or fallback parser.
Regenerate signed fixtures with `gen-credential-vectors`; the five positive
Delta files and the two signed old-shape negatives are intentional. The CDDL
oracle validates the actual COSE-carried claims, while verifier tests exercise
signature, reference, time, rollback and single-use behavior.

This does not discover a restrictive Delta omitted by the presenter. Complete
authoritative Delta feeds and mandatory deployment policy remain #14/#63/#72.
ADR-0106's retained-status check includes the Delta references originally used
by cached membership, so a newly observed local Delta revocation rejects later
RAC verification without a remote fetch. Existing-session withdrawal, trusted
time/uncertainty, complete outage policy, restore/key migration, full Go credential semantics, independent review
and the physical pilot remain separate milestone requirements.
