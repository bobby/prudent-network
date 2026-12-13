# Two-site pilot field acceptance

Use this record for a supervised dry run with synthetic identities, messages,
files, and map markers. Record observations and evidence for the actual
devices at both sites. Complete the [pilot scope](../decisions/ADR-0085-trusted-community-pilot-scope.md)
and [independent review](independent-pilot-review.md) sign-offs before relying
on the pilot for sensitive communications.

## Before the drill

Have both Site operators complete and approve this record. Follow the
[operator runbook](pilot-operator-runbook.md) for setup and recovery. Keep the full
inventory and configuration in restricted operator storage. Use labels such as
`site-a` and `a-ios-01` in shared results.

| Record | What to capture |
| --- | --- |
| Candidate | Prudent commit, app/relay/Nebula/OS builds, embedded mobile Nebula version, firmware, artifact hashes, configuration revision, and previous known-good revision. |
| Endpoint roster | Five iOS, five Android, and two Linux endpoints at each site. Include at least one client behind a separate router per site. Record each endpoint label, client path, and expected local queue/file service. |
| Local services and power | Site-local SMP and XFTP services, local name resolution and pre-provisioned discovery, power for router/AP/relay, and how operators will confirm uplink and cellular disconnection. |
| Authority and responsibility | Site operators, enrollment witnesses, application participants, evidence reviewers, and a second administrator to execute recovery. Record independent Site roots and the permitted bilateral scope for the federation exercise. |
| Approved limits | Planned outage length, foreground delivery deadlines, actual access-denial deadline, signed status expiry and stale-authorization cutoff, and maximum clock uncertainty. Agree the observation window for missing delivery and the conditions for stopping the drill. |
| Recovery baseline | Candidate and fallback binaries, backup references, restore verification steps, and access to the local consoles during an uplink outage. Document any signing-key operation independently from the application relay restore. |

First validate the existing [federation testbed](../dev/federation-testbed/README.md)
on the pinned candidate. On each physical device, provision only the pilot
queues and file relays. Check destination restrictions, public directory and
relay presets, and disabled push notifications. Verify that an ordinary restart
can resolve and reach local services with public discovery unavailable. Confirm
the initial retained device can send and receive before beginning removal or
failure drills.

Use `--egress-check` in the
[SimpleX lab](../dev/federation-testbed/README.md#disconnected-simplex-application-control)
as a rehearsal for watching TCP and UDP destinations when local relays fail.
At each Site, verify the allowed destinations on the actual clients and relays
during ordinary use, loss of the configured relays, and recovery. Check DNS,
OS notification services and alternate interfaces on mobile devices. Keep
destination evidence restricted and retain aggregate counts for reporting.

## Verify the correspondent at the device

1. Have an enrollment witness identify the member and confirm possession of the
   device key used for the current enrollment. Record the witnessed decision in
   the Site's restricted enrollment record. A client behind a router completes
   this step on its own device.
2. Have the intended correspondents open the contact on their respective
   enrolled devices. Compare the current SimpleX security codes in person or
   over an already verified independent channel. Both users confirm the contact
   in their own app. Record only the synthetic device labels, the verification
   result, and how they confirmed it in the shared pilot evidence.
3. Repeat with a different app profile for the same synthetic member. Require
   users to identify the previous verification as inapplicable and verify the
   replacement independently before using it. Record what each app actually
   shows. Check what happens to pending messages and group access on the old
   device separately.

The [SimpleX verification guide](https://simplex.chat/docs/guide/privacy-security.html#security-code-verification)
describes the app's code comparison. The witness step ties that comparison to
the pilot's human and device enrollment.

## Record one result per expected receiver

Record the case, synthetic actor and receiver labels, network mode, expected and
observed outcome, elapsed time, relevant applied generation or key change,
result (pass, fail, or missing), and the reference to restricted evidence. For
application files, record the synthetic fixture hash at the sender and receiver.
For revocation, record the issuer decision, per-receiver application of that
decision, and first observed sustained denial. Use an external observer or a
monotonic elapsed timer for measurements during clock-change exercises.

| Case | Pass evidence |
| --- | --- |
| Online messaging | Every endpoint sends and receives verified foreground text and files. Test across sites, from behind each separate router, and with the plain-LAN control. A sample of one device per platform does not cover the roster. |
| Witnessed enrollment and correspondent key | Both participants verify the app key for the witnessed enrolled device. Substitute an app key on a valid network member and verify that the change is visible and requires verification. Repeat for a new and a replacement device. |
| Admission and group removal | Use the withdrawn device's still-valid and overlapping credentials against fresh and established traffic. Delay one receiver, force a failed apply, then restart it. Measure sustained denial and confirm an unaffected control still works. Separately remove the device from a group while it stays online and verify that it cannot send to or receive new content from that group. |
| Local-only communication | Cut both internet uplinks and cellular fallback while local services stay powered. Verify local text and matching file hashes after client and relay restart. Observe unreachable cross-site deliveries through the agreed window and record their pending or failed states. Repeat where an alternate path is available. |
| Outage bounds and reconciliation | Exercise a short outage, signed-status expiry, and approved clock uncertainty. Record which operations succeed before the cutoff and which are denied after it. Publish a withdrawal while isolated and verify effective denial when reconnecting. Test a restart and restoration from older state. |
| Authority and recovery | Exercise the single-root topology first, then the scoped two-root topology and refusal of an unapproved third authority. Rotate an issuer key, revoke a lost device, and have the second operator restore authority and relay state. Recheck the withdrawal and the current app key after recovery. |
| Privacy and operability | Check logs, stored state and emitted destinations for unexpected content or identifiers. Use synthetic traffic to test whether issuers, relays, operators and unrelated enrolled devices can read conversations or change the verified correspondent. Inspect who can access restricted audit records. Have the second operator repeat deployment, rollback and restore using the pinned instructions. |

## Record privacy and retention at each Site

Before testing, have both Site operators approve the expected destinations,
metadata fields, audit readers, and retention limits for the deployed
configuration. Use the [joint threat model](../THREAT_MODEL.md#0-trusted-community-privacy-requirements)
to agree which fields each role may observe. Capture one restricted result for
each applicable row at each Site.

| Boundary | Record and verify |
| --- | --- |
| Admission and audit | Identify the issuer, witness, and reviewer roles allowed to read enrollment and recovery records. Use a permitted reviewer and a separate ordinary account to verify that access follows the approved role policy. Check that routine authority diagnostics contain only approved operating fields. |
| Nebula and local routing | Inspect normal operator diagnostics and observe destinations during a synthetic exchange. Record exposed endpoint, timing, and routing metadata. Check that deployed telemetry has the approved destinations and that centrally collected data excludes member communication histories. |
| SimpleX SMP and XFTP | Confirm that intended endpoints receive synthetic direct and group messages and matching attachments. Inspect operator-visible relay logs, state, and queued-file paths for the plaintext markers. Record any visible timing, queue, or transfer metadata and compare it with the approved inventory. |
| Clients and backups | Record enabled application diagnostics, backup destinations, and which roles can read the resulting data. Check the deployed settings after a restart and the documented rollback. |

For each in-scope store, record its approved readers, maximum retention, and
observed deletion behavior. When local incident diagnostics are enabled, include
their configured byte and age limits and verify automatic deletion with an
eligible synthetic record. Record the deployed setting, inspection time, outcome
and restricted evidence reference. Mark unobserved deletion or uninspected
surfaces as missing. Keep contact codes, credentials, contents and raw captures
in authorized local storage. The shared result uses synthetic labels, field
categories, outcomes, and opaque evidence references.

The [isolated SimpleX and Nebula drills](../dev/federation-testbed/README.md#simplex-over-nebula-with-signed-withdrawal)
provide a starting point for selecting plaintext markers. Run the privacy checks
against the actual deployed configuration before recording a field pass.

## Check foreground delivery coverage

The [delivery checker](../dev/federation-testbed/scripts/check-pilot-delivery.py)
compares operator-recorded text and file results against the approved route
plan. Before the drill, save the plan and retain its exact SHA-256 separately
with the operators' approval. Keep the plan and observations in restricted
storage. Use the same plan for all results from that run.

The plan is a JSON object with these four fields.

| Field | Content |
| --- | --- |
| `version` | `1` |
| `endpoints` | Objects such as `{"id":"a-ios-01","behind_router":false}`. Use `a` or `b` for Site, `ios`, `android` or `linux` for platform, and two digits for the synthetic endpoint number. |
| `deadlines_ms` | Positive integer `text` and `file` deadlines for each delivery mode. For `outage-isolated`, provide the minimum `observation` window. Use milliseconds. |
| `routes` | Objects such as `{"mode":"nebula-online","sender":"a-ios-01","receiver":"b-ios-01"}`. Include every device as a sender and receiver in each delivery mode. Include both directions across Sites in `outage-isolated`. |

Use `nebula-online` for online Nebula, `plain-lan` for the same-Site LAN
control, and `outage-restarted` for same-Site delivery after both uplinks and
cellular fallback are disconnected and the client and relay have restarted.
Include an online Nebula route to and from the other Site for each endpoint
marked as behind a router. Use `outage-isolated` for expected cross-Site
non-delivery during complete isolation. Use the planned window to observe both
the sender and receiver before restoring connectivity or enabling an alternate
path. Record the alternate path and recovery separately.

Save observations in a JSON object with `version: 1`, the approved digest in
`plan_sha256`, and an `observations` array. Each observation includes the exact
planned `mode`, `sender`, and `receiver`, plus the following fields.

- For a completed observation use `"outcome":"observed"`, an opaque
  `"evidence":"ev-0001"` reference, a boolean `text_matches`, and monotonic
  elapsed `text_ms` and `file_ms`. Record `sent_sha256` and `received_sha256` as
  lowercase SHA-256 hex strings of the synthetic file.
- For `outage-isolated`, a completed observation uses `"outcome":"observed"`
  and a restricted `evidence` reference. Record the monotonic `observation_ms`,
  both sender states as `text_sender_state` and `file_sender_state` using
  `pending`, `failed`, or `delivered`, and both receiver observations as
  booleans `text_received` and `file_received`. A pass requires the full
  approved window, no received content, and both sender states pending or
  failed.
- For an observed failure use `"outcome":"failed"` and the evidence reference.
  For a missing observation use `"outcome":"missing"` and an evidence reference
  or `null`. Omitted planned routes also count as missing.

```sh
python3 -B dev/federation-testbed/scripts/check-pilot-delivery.py \
  --plan "$private_plan" --approved-plan-sha256 "$approved_plan_digest" \
  --results "$private_observations" > delivery-summary.json
```

The command returns 0 when every planned delivery and isolation observation
passes, 1 for incomplete or failing results, and 2 for invalid input. The
summary reports delivery counts and maximum times for complete delivery modes.
It counts isolation outcomes separately, including unexpected delivery and
short observation windows. Shared output contains aggregate results. Continue
recording correspondent verification, effective withdrawal, authority recovery,
privacy, and operator sign-off using the field cases above.

## Check effective Nebula withdrawal

Approve a withdrawal plan alongside the delivery plan and retain its SHA-256
with the two Site operators. Use restricted evidence storage for the plan,
results, the mapping of synthetic labels to certificates and receivers, and
the verified signed publication and receipt check. Preserve the actual
observations for review. Use the
[receiver acknowledgement checker](../dev/federation-testbed/scripts/nebula-check-acknowledgements.py)
to verify the signed withdrawal generation and reported receiver application.

The withdrawal plan contains the following fields.

| Field | Content |
| --- | --- |
| `version` | `1` |
| `receivers` | Every receiver where the retired device could reach protected services, using labels such as `a-r01` and `b-r01`. Each object contains an `id` and the approved array of `cases`. Include `ordinary` for every receiver, `delayed-apply`, `failed-apply` and `restart` for at least one receiver, and `older-restore` for at least one receiver. |
| `credentials` | Synthetic labels such as `cred-01` for every still-valid certificate of the withdrawn device, including the original and overlapping renewal. Confirm coverage against the issuance inventory. |
| `limits` | One object per case, with positive integer `deadline_ms` and `watch_ms`. Set the deadline for observed denial and the observation window for sustained denial. |

Record one result for every receiver, case and credential in the plan. Use
a JSON object with `version: 1`, `plan_sha256`, the authenticated publication's
`withdrawal_generation`, and an `observations` array. Each row has
`receiver`, `case`, `credential`, `outcome`, and an opaque `evidence`
reference such as `ev-0001`. A failed probe uses `"outcome":"failed"`.
A missing probe may be omitted or recorded with `"outcome":"missing"` and
either an evidence reference or `null`.

For `"outcome":"observed"`, include these additional fields.

- Record `baseline_allowed` from the pre-withdrawal traffic check with that
  certificate and `control_delivered` from the unaffected client's traffic
  after denial. For live cases also observe the connection carrying traffic
  before withdrawal. Record `credential_valid_for_ms`, a conservative
  lower bound in milliseconds from the case's elapsed-time origin to the
  earliest the tested certificate could expire at the receiver. Use the
  certificate's expiry, the receiver's time at that origin, and the
  approved clock uncertainty. Record zero if the certificate may already
  have expired. Keep the underlying clock and certificate evidence in the
  restricted record. The bound must extend beyond the end of the watch.
- Record `applied_generation` and monotonic `apply_ms` at the receiver's
  acknowledgement or confirmed recovery of the already acknowledged
  generation. Record `fresh_denial_ms` at the first observed sustained
  rejection of fresh access. For `ordinary`, `delayed-apply` and
  `failed-apply`, also record `established_denial_ms` for the connection
  that was already carrying traffic.
- Use the issuer decision as the elapsed-time origin for `ordinary`, restored
  publisher reachability for `delayed-apply`, the retry for `failed-apply`,
  and startup of the recovered receiver for `restart` and `older-restore`.
  Keep the complete decision-to-denial timeline in restricted evidence. Test
  fresh access against the running receiver after startup.
- Record `watch_started_ms` from the same elapsed-time origin. Start the
  watch after all required denial outcomes and record its measured duration
  as `sustained_ms`. Exercise both the denied path and retained control
  throughout that window.

```sh
python3 -B dev/federation-testbed/scripts/check-pilot-withdrawal.py \
  --plan "$private_withdrawal_plan" --approved-plan-sha256 "$approved_withdrawal_digest" \
  --results "$private_withdrawal_observations" > withdrawal-summary.json
```

The checker returns 0 for complete passing observations, 1 for failed or
incomplete coverage, and 2 for invalid records. Its summary contains counts
and the maximum observed application and denial times for complete passing
cases. Receiver and credential labels, raw receipts and evidence references
stay in restricted storage. The checker evaluates recorded observations.
The reviewer still checks field captures, publisher and receiver receipts,
group removal and outage limits.

## Return to baseline and sign off

Return each site to its approved baseline after testing. Verify the retained
device can still communicate, the withdrawn device remains denied, and the
restored relay configuration uses only the approved destinations. Record any
exceptions and rehearse incident escalation with the Site operators.

Use the separate [ATAK/HaLow hardware comparison record](halow-field-comparison.md).
Missing receiver observations fail the affected criterion. Record failed or
missing cases against [the field acceptance issue](https://github.com/bobby/prudent-network/issues/78)
with a restricted evidence reference. Obtain independent review and retest under
[issue #77](https://github.com/bobby/prudent-network/issues/77) and record final
operator sign-off. Shared results should contain synthetic labels and aggregate
measurements. Keep actual device identifiers, private keys, contacts, raw logs
and credentials out of shared reports.
