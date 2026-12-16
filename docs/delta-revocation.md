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

## Witnessed Nebula enrollment

For every issuance and renewal, the issuing Site checks its own issuance
records for the exact logged member credential. Collect every applicable
logged Delta in issuer order, including restrictions. Arrange the approval
window so it ends no later than the next scheduled change. Use Unix
milliseconds, with a positive interval of at most 86,400,000 ms, shortened
to the approved local limit. If a change is pending or the set is uncertain,
stop issuance until the Site can establish the current set.

On the issuer's trusted system, fingerprint the original logged member
bundle and active Delta files. The following example has two Deltas.

```sh
prudent-meshd nebula-delta-fingerprint --deployment "$deployment_id" \
  --member "$issued_logged_member" \
  --delta-issued-at-ms "$delta_start" --delta-valid-until-ms "$delta_end" \
  --delta "$first_logged_delta" --delta "$second_logged_delta"
```

If the Site confirms there are no active Deltas, replace both `--delta`
options with `--empty`. The command checks structure and limits. It prints
a SHA-256 fingerprint and grants no access. Keep it private. Supply the
current approved fingerprint through the independent authenticated operator
channel. Never derive the expected value from the device's submission or
from a restored copy of the files being checked.

At the projecting Site, use that value as `--expected-delta-fingerprint`
with both time arguments and the exact same ordered `--delta` files on
`project-nebula-enrollment`. For an approved empty set omit all `--delta`
options on projection. The fingerprint and both time arguments are still
required. Upgrading an earlier script requires these arguments even for
direct enrollment. Replace a private withdrawal record with a fresh file
for each changed set and retain prior records through certificate retirement.

The projector admits at most 32 logged Deltas with distinct IDs, at most
64 KiB per artifact and 512 KiB across membership evidence. It checks
the complete decision against the Site roots, status and checkpoint
sources. For the pilot, pass the approved retained authority age as
`--status-max-age-ms`. The approval expires at the earlier of its
declared end and its start plus this age. Freshly fetched status cannot
extend that deadline. The approval deadline can shorten certificate validity. It cannot
extend membership or status. On a new restriction, stop using any preceding
approval and withdraw affected existing certificates through the inventory
and receivers. Waiting for the next presentation cannot enforce a change
against a live tunnel. After restore, re-establish the current approval
independently of status and checkpoint recovery.

[Fingerprint definition and operating limits](../decisions/ADR-0168-nebula-delta-set.md)
