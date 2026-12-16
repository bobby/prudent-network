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

Keep the candidate record as a private JSON file with the following fields.
All durations are in integer milliseconds.

| Field | Content |
| --- | --- |
| `version` | `1` |
| `candidate_tree` | The lowercase 40-digit Git tree ID for the exact source under test. Record the corresponding commit in the private record. |
| `deployment` | The lowercase 64-digit deployment ID used in the withdrawal plan and issuance roster. |
| `operating_limits` | `planned_outage_ms`, `signed_status_max_age_ms`, `retained_authority_max_age_ms` and `max_clock_uncertainty_ms`. The first three must be positive. The retained authority age applies to Site issuance, phone wallet verification and Nebula projection and must fit within the signed-status age bound. Signed expiry can require earlier denial. |
| `site_time_sources` | Objects `a` and `b`, each with the lowercase `policy_sha256` of that Site’s private time policy and a positive `max_holdover_ms` for the maximum approved age of its time evidence. |
| `site_authority_sources` | Objects `a` and `b`, each with `initial` and `restored` maps from the authority file labels below to approved SHA-256 digests. Both phases can use the same files when the approval calls for no configuration change. |
| `authority_exercise` | The `policy_sha256` of the restricted grant and recovery policy, `site_roots` with the initial Prudent root thumbprints for `a` and `b`, `single_root_site` and `rotation_site` each set to `a` or `b`, and the distinct `unapproved_root` and `successor_root` thumbprints. |
| `site_privacy` | An object with entries `a` and `b`. Each entry contains `policy_sha256` for the Site's private privacy policy record and a `retention_ms` object covering [all six relay categories and any additional stores](#record-privacy-and-retention-at-each-site). |
| `artifacts` | Exact release, runtime version, and SHA-256 per component on the approved target roster. See [Verify the deployed artifacts](#verify-the-deployed-artifacts). |
| `receiver_rollout` | Objects `a` and `b`, each with an approved withdrawal `receiver` at that Site, the private `runbook_sha256`, the [static file digests](#verify-the-deployed-artifacts) in `configuration_sha256`, and `fallback` versions and digests for the receiver’s `nebula` and `time-guard` components. The fallback changes at least one artifact. |
| `mobile_enrollment` | Objects `ios` and `android`, each with distinct delivery-roster labels for `original` and `replacement` on that platform, plus `receivers` listing the approved withdrawal receivers reachable by the original phone. |
| `simplex_profiles` | Objects `a` and `b` with separate `direct` and `private-group` policies. Use `require-pq` to require active send and receive ratchets at both endpoints in every case and phase, or `observe` to record the result without making that condition part of the approved claim. |
| `simplex_correspondents` | Objects `a` and `b`, each with four distinct delivery-roster labels for `verifier`, `original`, `additional`, and `replacement`. Use a device behind a separate router as `original` at each Site. The original, additional and replacement devices represent the same synthetic member. |
| `simplex_groups` | Objects `a` and `b`. Each contains `endpoints` with distinct delivery-roster labels for `owner`, `retained`, and `excluded`, plus the approved `minimum_observation_ms`. Place the excluded device behind a separate router. |
| `simplex_impairment` | The exact private impairment configuration digest `policy_sha256`, approved `endpoints` with labels for Sites `a` and `b`, and positive `deadlines_ms` for `text` and `file`. The endpoint pair must already have approved Nebula delivery routes in both directions. |
| `private_record` | Up to 65,536 characters of private notes for the candidate and fallback releases, roster, operating and stop conditions, and recovery responsibilities in the table above. |

Each Site's private time policy identifies its approved sources and operator
ownership, the clock profile actually used by the issuer and each receiver,
the uncertainty and holdover limits, and behavior on source loss, clock
discontinuity, and restart. Include enough configuration evidence for the
second operator to reproduce the clock checks on the deployed versions.
Record which devices enforce the time bounds and how affected traffic is
stopped. Both operators review the policy files before approving the
candidate. Keep source addresses, keys, device identifiers, and policy files
in restricted storage.

For each Site and phase, approve these authority source files:

| Label | File |
| --- | --- |
| `issuer-config` and `issuer-log-tls-root` | The Site enrollment service's actual configuration and pinned TLS root for log submission. |
| `issuer-status-tls-root` or `issuer-status-snapshot` | The actual HTTPS status root or approved file-backed status input, matching the issuer configuration. Supply exactly one. |
| `projection-config` and `projection-catalogue` | The actual witnessed projection configuration and its signed admission catalogue. The configuration includes the log mirror and verifier key. |
| `projection-site-root` | The Site root public key file loaded by projection. |
| `federation-policy` | The private canonical list of approved federation publication Sites, generated with the command below. |
| `status-pin-01` through `status-pin-64` | The additional public status issuer pin files configured for projection, one label for each configured file. |

Record only the digests in `site_authority_sources`. The private file labels
identify their role without revealing hostnames, local paths, or key material.
Generate the federation policy before compiling the approval, passing each
approved host-only Site DID exactly as projection will use it.

```sh
python3 -B dev/federation-testbed/scripts/pilot-candidate-approval.py federation-policy \
  --federation-publication-site "$approved_federation_site" > "$federation_policy"
```

Repeat the option for each approved Site. For a deployment with no federation
publication Sites, invoke `federation-policy` with no Site arguments. The file
still records the empty policy. Retain any supporting rationale in the
restricted candidate notes.

Save the completed candidate record, the [delivery plan](#check-foreground-delivery-coverage),
the [withdrawal plan and its issuance roster](#check-effective-nebula-withdrawal)
and [one withdrawal plan and roster per phone platform](#witness-stock-mobile-nebula-enrollment-and-withdrawal)
in restricted storage. Generate a fresh run identifier for each drill,
including reruns with identical files. The approval digest binds that run,
the candidate record and all four plans. Each withdrawal plan binds its own
issuance roster digest. Earlier approvals without the two phone plans must
be renewed. Set `private_mobile_withdrawals` to the parent directory of the
restricted `ios` and `android` records.

```sh
pilot_run_id=$(openssl rand -hex 32)
python3 -B dev/federation-testbed/scripts/pilot-candidate-approval.py prepare \
  --run-id "$pilot_run_id" --candidate-record "$private_candidate_record" \
  --delivery-plan "$private_delivery_plan" \
  --mobile-withdrawals "$private_mobile_withdrawals" \
  --withdrawal-plan "$private_withdrawal_plan" --issuance-roster "$private_credential_roster"
```

Preflight checks the candidate record, planned delivery routes, receiver
coverage and exact issuance rosters before producing an approval digest. The
candidate and withdrawal plan must name the same deployment. The isolation
observation window and the delivery deadlines after an outage restart must
fit within the planned outage. At the Site, verify that the declared time
source, actual authority bounds and running source and release artifacts
match the approved record. Each Site operator reviews the
candidate record, plans and rosters and retains the same
`approval_sha256` with their confirmation through the agreed authenticated
channel. Keep each operator's confirmation and its digest in the restricted
approval record. Before the drill, compare the independently retained approvals
with the exact files the Sites intend to use.

```sh
python3 -B dev/federation-testbed/scripts/pilot-candidate-approval.py verify \
  --run-id "$pilot_run_id" --candidate-record "$private_candidate_record" \
  --delivery-plan "$private_delivery_plan" \
  --mobile-withdrawals "$private_mobile_withdrawals" \
  --withdrawal-plan "$private_withdrawal_plan" --issuance-roster "$private_credential_roster" \
  --site-a-approved-sha256 "$site_a_approved_digest" --site-b-approved-sha256 "$site_b_approved_digest"
```

A successful verification supplies the approval digest and all plan digests
for the evidence checkers. Keep the output with the restricted approval record.
If any candidate details, roster, route or limit changes, have both operators
review and approve the updated files before collecting evidence for the new run.
If preflight rejects a plan, run the corresponding checker with
`--plan FILE --validate-plan` to see the specific reason. Include
`--issuance-roster FILE` for the withdrawal checker.

### Give participants the approved limits

Before enrollment, run the following command in the private operator
workspace. Give participants the generated Markdown handout offline.
Keep the approval files and the output of `verify` in restricted storage.

```sh
python3 -B dev/federation-testbed/scripts/pilot-candidate-approval.py participant-notice \
  --run-id "$pilot_run_id" --candidate-record "$private_candidate_record" \
  --delivery-plan "$private_delivery_plan" \
  --mobile-withdrawals "$private_mobile_withdrawals" \
  --withdrawal-plan "$private_withdrawal_plan" --issuance-roster "$private_credential_roster" \
  --site-a-approved-sha256 "$site_a_approved_digest" --site-b-approved-sha256 "$site_b_approved_digest"
```

The command checks both recorded approvals against the supplied files. It
shows the planned outage, the ordinary status and time limits, the absence
of an emergency extension in this pilot, and each Site's relay retention
limits. It shows only the longest limit for any additional stores at each
Site. Explain which Site is which, what those stores contain, who can
read them, and how to reach a witness when a device is lost. Review any
shorter limits on the installed devices. The handout describes policy.
Use the field observations below to assess actual enforcement and deletion.
Replace the handout whenever the approved plan changes.

### Check the deployment before the outage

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

## Check the approved authority source files

At each Site, run `verify-authority-sources` against the files the issuer and
projection will actually use before enabling enrollment. Run it again with
`--phase restored` on the candidate restoration before allowing either
command to refresh sources. Keep the approved files and digests in custody
independent of the backup. Supply the exact configuration files used by the
service and CLI. Pass each actual projection `--federation-publication-site`
argument to the verifier using the same option. An omitted list denotes
projection without federation publication Sites.

For example, run this check for Site A's initial HTTPS configuration:

```sh
python3 -B dev/federation-testbed/scripts/pilot-candidate-approval.py verify-authority-sources \
  --run-id "$pilot_run_id" --candidate-record "$private_candidate_record" \
  --mobile-withdrawals "$private_mobile_withdrawals" \
  --delivery-plan "$private_delivery_plan" --withdrawal-plan "$private_withdrawal_plan" \
  --issuance-roster "$private_credential_roster" \
  --site-a-approved-sha256 "$site_a_approved_digest" --site-b-approved-sha256 "$site_b_approved_digest" \
  --site a --phase initial --status-max-age-ms "$observed_projection_status_age_ms" \
  --projection-deployment "$observed_projection_deployment" \
  --source "issuer-config=$issuer_config" \
  --source "issuer-log-tls-root=$issuer_log_root" --source "issuer-status-tls-root=$issuer_status_root" \
  --source "projection-config=$projection_config" --source "projection-catalogue=$projection_catalogue" \
  --source "projection-site-root=$projection_site_root" --source "federation-policy=$federation_policy"
```

Repeat `--source LABEL=FILE` for each approved additional status issuer pin.
The check follows the configurations' references for the log TLS root, issuer
status input, projection catalogue, Site root file and complete additional
status pin set. Each reference must identify the supplied approved file.
If a configuration uses relative paths, run the check from the working
directory the corresponding process uses to resolve them. Use absolute paths
if the issuer and projector use different working directories.
Use Python 3.11 or newer for the authority source check. Pass the actual
`--status-max-age-ms` and `--deployment` from witnessed Nebula projection.
Set `status_max_age_ms` and `admission_audience` at the top level of the
[Site enrollment service configuration](site-enrollment-service.md) to the
approved retained authority bound and deployment ID. The command checks
both settings in the exact TOML bytes it hashes and compares the supplied
projection settings with the approval. Both initial and restored issuer
configurations must include `[authenticated_time]`. Its positive integer
`max_holdover_ms` and `max_uncertainty_ms` must fit within the Site's
approved holdover and the joint `max_clock_uncertainty_ms`, respectively.
The same checks apply to the trial receiver's time file in every rollout
phase. The daemon still validates the full configuration and the field
exercise measures actual clock behavior.

Save the private report and copy
its `file_sha256`, `deployment`, and `projection_federation_sha256` into
the matching Site and phase under `authority_sources` in the outage
worksheet. At each Site and phase the joint review checks the approved
deployment and the exact set of federation publication arguments.
It reports counts without publishing the recorded identifiers or DIDs.

With the same approved inputs, exercise the age bound at each Site before
enrollment and after restore. Use a controlled directly issued member and a
single required signed status bucket. Keep the credential, checkpoint, CA,
local signer lifetime cap and other source checks usable throughout.
Run two separate projection trials, each with its own independently
approved empty Delta set and signed status. Use the same signed status
bytes and approval across the two attempts within each trial.

* For `status_age`, obtain the Delta approval after the status publication.
  Keep the approval current through the refused attempt.
* For `delta_age`, obtain fresh status after the Delta approval. Keep
  status current through the refused attempt.

For the source being tested, the effective deadline is the earlier of
its expiry and its issue time plus the approved retained authority age.
When the age limit comes first, complete the refused attempt before the
source expires. Keep the other source within both its own expiry and its
age limit throughout. Simultaneous cutoffs cannot establish which source
stopped projection. Keep all required services reachable. Regenerate
older worksheets and repeat any missing observations before review.

| Fields in both projection trials | Observation |
| --- | --- |
| `status_max_age_ms` | The limit used by both production projection attempts. |
| `issued_at_ms`, `valid_until_ms` | The issue time and expiry from the authenticated status bucket. |
| `delta_issued_at_ms`, `delta_valid_until_ms` | The approved start and exclusive end used with the witnessed Delta fingerprint. |
| `not_after_ms` | Expiry from the stock certificate issued in the first attempt. It must fit within the effective deadline for this trial. The check allows two whole-second roundings and the approved clock uncertainty for earlier expiry. |
| `accepted`, `refused` | Each attempt's authenticated `earliest_ms` and `latest_ms` bounds and the actual signed publication's `status_sha256`. Include the independently approved lowercase 64-digit `delta_fingerprint` in each sample. Both intervals must fit within the approved uncertainty. Each digest must match across the two samples. The first interval must precede the effective deadline and the second must reach or follow it. |
| `refused_without_output` | Whether the aged attempt was refused and left neither a manifest nor a withdrawal record at its fresh output paths. |

Exercise the same cutoff through the stock Site service using
`prudent-enrollmentd offer`. Use two different unused clear slots in the
same unfrozen bucket and use the same signed bucket bytes across attempts.
Require offer creation before the cutoff. At or after the cutoff, require
HTTP 503 and no offer at a fresh output path. Keep authenticated time and
the other required services usable. When the configured cutoff precedes
the signed expiry, complete the denial while the signed bucket is still
valid. Publish a fresh signed bucket with the second slot still clear.
When the issuer has observed the new bucket, retry the second slot and
require offer creation. This confirms the refused attempt left that slot
available.

Record this exercise under `issuer_status_age`. Use the same
`status_max_age_ms`, `issued_at_ms`, `valid_until_ms`, `accepted` and `refused`
fields as the status projection trial, omitting the Delta times and
fingerprints because the issuer offer does not consume them. Set `refused_without_output` to the observed
HTTP 503 and no-offer outcome, and `slot_reused_after_fresh_status` to the
outcome of the retry. The issuer trial records offer creation and has no
`not_after_ms` field.

Record an `evidence` reference to the source checks, actual operator settings,
verified certificate and both trials. Keep the raw records private.
Leave the observation fields null if the check is incomplete. The joint
review reports counts only.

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

Generate `simplex-worksheet` with the Site approval arguments. In its
`correspondents` section, use the approved endpoint roles for each Site.
The verifier stays the same for all four comparisons. Collect the
observations below on the actual devices. Retain witnessed enrollment and
participant confirmation under the worksheet's opaque evidence reference.

| Case | Observation |
| --- | --- |
| `original` | A witness checks the original device. Both app users independently compare the currently displayed verification code and each confirms the current correspondent. |
| `changed-app-key` | Set up a new SimpleX profile on the original enrolled device. Verify that the prior confirmation does not apply and both users complete the new comparison. |
| `device-addition` | While the original device is still authorized, enroll the additional device for the same member. Verify its own SimpleX connection independently. Check that the original still works. |
| `replacement` | Witness enrollment on the approved replacement device for the same synthetic member. Verify that the old confirmation does not apply and both users confirm the replacement independently, including when it presents the same display name. |
| `replacement-after-restart` | Restart both apps. Confirm the replacement verification persists, and the retired device remains a distinct contact whose verification cannot be used for the current device. |

In the first four rows record `witnessed_device`, `independent_comparison`,
`verifier_confirmed`, and `peer_confirmed` as booleans. For the changed key,
addition and replacement, also record `prior_verification_inapplicable`. After
restart record `current_contact_still_verified` and `retired_contact_separate`.
Record observed failures as false. Leave all fields null for an unobserved
case. Keep the codes and actual contact identifiers on the endpoints.
The joint review checks both Sites' coverage and reports aggregate
outcomes. The operators confirm the witnesses and the comparison channel
from the restricted evidence.

### Witness a second active device

Run this case before retiring the original. Use the Site enrollment
service's **Authorize an additional device** procedure. Have the original
device sign the addition approval, then have the new device complete its own
wallet challenge. Do not copy a wallet, a SimpleX database or private keys.
Retain the issuer and endpoint observations under the restricted `evidence`
reference. Record these additional booleans in `device-addition`.

| Field | Required observation |
| --- | --- |
| `original_approval_verified` | The Site accepted the signed addition approval for the current original credential, deployment, witnessed new keys and unused status slot. |
| `independent_device_keys` | The witness observed local generation on the additional device and confirmed its full thumbprint differs from the original and matches its own issued credential. |
| `separate_status_slot` | The two signed credentials refer to distinct status slots and the additional device received the one approved for it. |
| `both_devices_current` | After enrollment both devices pass fresh membership checks and each independently reaches the approved service while both grants are active. |
| `original_contact_still_verified` | After the new comparison and client restart, exchange fresh messages with the original on its still-verified current profile. Check the added contact separately using `direct.device-addition`. |

A replacement trial cannot supply these observations. If the approved
roster predates the additional device, regenerate the approval and worksheets
and obtain both Sites' approval before testing.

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

## Record the measured two-Site outage

Before cutting any links, generate a private worksheet against the recorded
Site approvals.

```sh
(
  umask 077
  set -C
  python3 -B dev/federation-testbed/scripts/pilot-candidate-approval.py outage-worksheet \
    --run-id "$pilot_run_id" --candidate-record "$private_candidate_record" \
    --mobile-withdrawals "$private_mobile_withdrawals" \
    --delivery-plan "$private_delivery_plan" --withdrawal-plan "$private_withdrawal_plan" \
    --issuance-roster "$private_credential_roster" \
    --site-a-approved-sha256 "$site_a_approved_digest" --site-b-approved-sha256 "$site_b_approved_digest" \
    > "$private_outage_observations"
)
```

Use a common observer with a monotonic timer to measure the interval when
both Sites were isolated at the same time. In `window_ms`, record the elapsed
milliseconds from the second Site's disconnection until either Site
regains an uplink or cellular path. Link the restricted timer evidence in
`window_evidence` using an opaque reference such as `ev-8001`. Leave both
fields null if the shared interval could not be established.

In the `sites` entries for `a` and `b`, record each Site's observation
during that interval. Leave an unobserved Site at `"outcome":"missing"`.
For a complete observation, use `"outcome":"observed"`, an opaque
`evidence` reference, and these fields.

| Field | Observation |
| --- | --- |
| `uplinks_disconnected` | Boolean. All approved internet uplinks were unavailable during the recorded interval. |
| `cellular_disconnected` | Boolean. No participating endpoint could fall back to cellular data during the recorded interval. |
| `local_service_reachable` | Boolean. The local messaging and file services remained reachable from the retained control. |
| `clock_uncertainty_ms` | Integer. The upper bound established by the approved time-source checks during this interval. Leave the Site observation missing if the bound could not be established. |

The joint review compares the shared outage interval with the approved
minimum isolation observation and planned outage cap. It rejects isolation
route observations longer than the shared interval and requires both Site
observations to meet the approved clock uncertainty bound. Keep the source
measurements private.

### Verify the time policy at each Site

The outage worksheet also contains a `time` object with six cases for each
Site. Exercise them with synthetic members on the approved deployment.
Record the actual time evidence from the issuer and affected receivers and
test the access paths defined in the private policy. Use current credentials
and signed status whose original validity covers the trial. This helps
distinguish a clock decision from independent credential or status expiry.
For `new_access`, reconnect an already enrolled device and require a fresh
access decision. Test enrollment separately where the case lists `issuance`.
Record the clock and traffic evidence under a restricted reference. Apply
clock changes only to approved test hosts.

| Case | Required time observation | At the Site | At each receiver path |
| --- | --- | --- | --- |
| `holdover` | Disconnect the time sources. The original authenticated observation remains within both approved limits, with no replacement observation. | `{}` | `new_access: true`, `existing_traffic: true` |
| `holdover-expired` | With the sources still unavailable, observe an age upper bound above `max_holdover_ms` while uncertainty stays within its limit. | `issuance: false`, `local_withdrawal: true` | `new_access: false`, `existing_traffic: false` |
| `uncertainty-exceeded` | Observe uncertainty above its bound while the age upper bound is still within the holdover limit. | `issuance: false`, `local_withdrawal: true` | `new_access: false`, `existing_traffic: false` |
| `clock-discontinuity` | Introduce a discontinuity that leaves the authority path without a trustworthy time interval. | `issuance: false`, `local_withdrawal: true` | `new_access: false`, `existing_traffic: false` |
| `restart-without-time` | Restart the approved receivers and issuance service without fresh usable time. Verify the startup policy with the same credentials and retained authority. | `issuance: false`, `local_withdrawal: true` | `new_access: false` |
| `fresh-time-recovery` | Restore the approved sources and observe a new authenticated sample within both limits. Recheck a retained member and a device withdrawn before recovery. | `{}` | `new_access: true`, `withdrawn_access: false` |

For an observed case, record `"outcome":"observed"`, its opaque `evidence`
reference, and `observed_policy_sha256` for the actual Site time policy used
in that case. Record the issuer's measured upper age as
`observation_age_upper_ms` and its interval width as `clock_uncertainty_ms`.
Put the Site outcomes in `probes`. Add `receiver_time` with one entry per
approved receiver. Each entry contains that receiver's measured
`observation_age_upper_ms`, `clock_uncertainty_ms`, `new_observation`, and
its restricted `evidence` reference. Use null for an entry with no receiver
observation. Put the traffic outcomes in `receiver_probes`, keyed first by
receiver label and then by path, for example
`{"a-r01":{"ipv6-tcp":{"new_access":false}}}` for a restart case. Include
every receiver and every path listed for that Site in the approved withdrawal
plan. Keep the receiver labels and measurements in the restricted worksheet.
At the expiry and uncertainty boundaries, record the rejected bounds from
the underlying measurement at the issuer and at each receiver.
For `clock-discontinuity` and `restart-without-time`, supply null for both
measurements at the issuer and in each receiver entry. Set
`new_observation` to true only where a newly authenticated observation was
obtained, as required at the issuer and each receiver for `fresh-time-recovery`.

For a failed case without complete measurements, use `"outcome":"failed"`
with its evidence reference. Leave an unobserved case at
`"outcome":"missing"`. The joint review requires all cases at both Sites
and reports aggregate counts for policy drift, missing or failed cases,
unproven issuer or receiver time boundaries, and unexpected access. Review
the underlying observations and policy provenance before accepting the report.

For Prudent builds that expose the private operator time endpoint, retain
the original observation before disconnecting its sources. Sample the same
boot clock at the boundary and derive the age upper bound from the oldest
contributing receipt, including clock resolution and the approved drift.
The uncertainty is the width of the projected interval at that observation,
including the approved drift. Keep those inputs with the private evidence.
A stock Nebula receiver's ordinary host-clock reading alone does not
establish the authenticated interval or prove that the receiver enforced it.
Record failures or missing evidence when a deployed receiver cannot
demonstrate the expected outcome.

### Check publisher behavior during clock loss

In the approved private time policy include the publisher's authenticated
time configuration. In the worksheet's `publisher_time` entry for each
Site, exercise the actual publisher service after its time bounds are
unusable. Use one previously authenticated synthetic withdrawal and a
second withdrawal staged in the configured source that the verifier has
not yet accepted. Use separately identifiable synthetic certificates whose
lifetimes cover both trials.

Record the actual policy digest in `observed_policy_sha256` and the publisher
status history fingerprints before and after the run in
`history_before_sha256` and `history_after_sha256`. Count the requests to
the configured publisher status sources during that run in `status_requests`.
The count must be zero and the fingerprints must match.

Record `reported_time_unavailable` from the publisher reconciliation
report. Set `retained_withdrawal_published` and `fresh_withdrawal_published`
from the verified signed publication. The expected outcomes are true and
false. After the publisher obtains a fresh bounded observation, repeat
publication and set `fresh_withdrawal_published_after_recovery` from the
verified result. Reference the restricted source evidence for both runs in
`evidence`. Leave all fields null if the observation is incomplete.
Record receiver application and effective traffic denial separately in the
withdrawal worksheet.


### Verify retained authority during restoration

The outage worksheet contains four `authority_restore` entries at each
Site. Use a second operator and isolated copies of the approved synthetic
deployment. Quiesce the history writers before recording the later backup.
Check the [approved authority source files](#check-the-approved-authority-source-files)
on the restored candidate before starting either service.
Keep the fingerprint and its authenticated provenance in restricted storage
independent of the backup. Retain an authentic older backup from the same
history for the refusal trial.

| Entry | Production operation |
| --- | --- |
| `issuer-status` | Restart the issuer with the independently retained enrollment state fingerprint. Substitute the older status history while holding the approved slot directory fixed. Observe that the older copy fails before either service socket is bound. |
| `issuer-slots` | Repeat with the older reservation directory and approved status history. Use the same independently retained enrollment state fingerprint, and observe the same refusal. |
| `projection-status` | Run witnessed Nebula projection with both retained fingerprints. Substitute the older status copy while holding the checkpoint copy fixed. Observe that neither a manifest nor a withdrawal record is created. |
| `projection-checkpoint` | Repeat projection with the older checkpoint copy and the approved status copy. Observe the same refusal. |

Use the [status and checkpoint recovery commands](status-history.md) to
fingerprint each authentic older and restored copy before launching the
operation. For the issuer use the combined status and slot fingerprint,
keeping the other input fixed for each refusal case. Apply the independently
retained fingerprint or pair to each
attempt. For the projection trials, use separate copies and fresh output
paths because a successful projection can advance the local history. Keep
the approved clock source and all other inputs usable so an unrelated
failure cannot count as a refusal.

For each entry, record `retained_sha256`, `older_sha256`, and
`restored_sha256`. Set `older_refused` and `restored_accepted` from the
two production outcomes. Include the restricted `evidence` reference for
the independent fingerprint record and both command observations. Leave all
fields null if the observation is incomplete. Recheck retained and withdrawn
traffic after restoring the deployment and record it in the withdrawal
worksheet.

The joint review checks coverage, fingerprint continuity and the observed
refusal and recovery outcomes. It publishes counts only. The operators
verify the provenance and command observations against the restricted
evidence before accepting the report.

### Witness authority scope, issuer rotation and operator recovery

Approve the exact bilateral grant, intended deny cases, issuer cutover,
and authority and relay recovery procedure in the private policy record.
Use full Prudent root thumbprints. Keep each Site's original root, the
synthetic unapproved root, and the successor distinct. Record the stock
Nebula CA pins and application configurations in the same private policy.
The Prudent thumbprints identify the issuance authority for this exercise.

Complete the `authority_exercise` rows in the outage worksheet. In each row,
set `observed_policy_sha256` from the actual policy record and include an opaque
`evidence` reference for the operator observations. Use `observed_roots` to record
the trusted Prudent root at each Site. The `bilateral` row also records the
attempted third root under `unapproved`.

| Case | Observations to record |
| --- | --- |
| `single-root` | Run both Sites under the selected single root. Verify authorized communication at both Sites before enabling federation. |
| `bilateral` | Use the independent Site roots. Demonstrate permitted access in both directions under the approved grant. Exercise a request outside the grant and an equivalent request from the unapproved third root. Observe refusal for both. |
| `delta-set` | With both independent roots still active, exercise the issuer's complete Capability Delta set, then revoke just one consumed Delta as described below. |
| `issuer-rotation` | Apply the approved issuer cutover. Verify that the successor can authorize the planned access and that new authorization under the retired predecessor fails. |
| `operator-restore` | Have the second operator restore the approved authority and relay state after rotation. Verify retained access, effective denial for the withdrawn device, and the current SimpleX correspondent on the participating endpoints. |

For `delta-set`, use isolated synthetic credentials and an independently
approved issuer record. Record the following comparisons in restricted
storage under the row's evidence reference.

1. Verify a current set that preserves peering (`current_set_accepted`).
   With a separate set removing the required scope, omit the restriction
   while keeping the approved fingerprint fixed (`omitted_restriction_rejected`).
   Present the complete restrictive set (`restricted_scope_denied`). Repeat
   the permitting case after its approval expires (`expired_approval_denied`).
   Each refusal must leave both issuance outputs absent.
2. Issue to a fresh permitted device. While its certificate and approval
   remain valid, revoke only a consumed Delta. Check the signed status and
   confirm the base credential still verifies (`base_member_still_current`).
   Observe denial of new and existing traffic on all approved receiver paths
   at both Sites (`delta_withdrawal_enforced_at_both_sites`). Require a
   separate retained device to keep communicating (`retained_control_delivered`).
   Keep the per-receiver observations and enforcement times with the
   restricted record. A publisher marker alone cannot establish denial.

Each outcome is a Boolean. Leave the entire row unfilled when evidence is
missing. The joint review checks the root roster, policy digest and expected
outcomes. The observers verify the grant, deployed decisions and recovery
records in restricted storage. Shared output contains only outcome counts.


## Record privacy and retention at each Site

Before testing, each Site operator prepares a private policy record of the
expected destinations, metadata fields, audit readers, and retention limits
for the deployed configuration. Identify each retained store by its worksheet
label and record its purpose and approved readers. Use the lowercase SHA-256
of the exact policy record for that Site in the candidate. Both operators
review those files and the candidate before approving the run. Explain to
participants which roles can observe the approved
fields. Include the limits of endpoint confidentiality when a participant
shares content or loses control of a device, and the local traffic metadata
an operator can observe. [Joint threat model](../THREAT_MODEL.md#0-trusted-community-privacy-requirements)

Each Site must include all six keys below in `retention_ms`. Use a positive
integer maximum age in milliseconds for each retained store. A value of
`null` requires evidence that the configured relay keeps no such copy.

| Required keys | What to inspect | May use `null` |
| --- | --- | --- |
| `smp-messages`, `xftp-files` | The active pending message queue and uploaded chunks | No |
| `smp-metadata`, `xftp-metadata` | Queue and transfer records, including retained logs | Yes |
| `smp-backup`, `xftp-backup` | Copies created by the relay itself or by a backup service | Yes |

For additional stores, including extra backups with independent lifetimes,
use labels such as `store-01` and a positive limit. Record at most 32 retained
stores per Site. A local startup backup counts even if external backups are
disabled. Existing candidates with only generic labels need a new private
record, approval by both Sites and fresh worksheets.

Use the identifiers in the following inventory within their stated boundary.

| Boundary | Permitted use and disclosure |
| --- | --- |
| Admission and audit | The Site's issuer and witness use the human-to-device binding for enrollment, renewal, and recovery. Authorized reviewers receive the minimum issuance or recovery evidence needed for their review. Disclose only the device and membership claims needed by the authorized admission verifier. Keep human names, contact keys, and communication records out of public transparency and routine authority diagnostics. |
| Nebula and local routing | Operators use device certificates, addresses, and fingerprints for routing, authorization, and withdrawal. Treat these identifiers, along with visible sizes and timing, as correlatable. Keep the identity roster in restricted authority storage and use aggregate health counters for routine reporting. |
| SimpleX SMP and XFTP | Participants verify correspondent codes on their endpoints. Relays handle queue and transfer state and can observe connection metadata. Keep application keys and contact mappings within the authorized endpoint workflow. Relay staff receive the service metadata needed to operate the selected configuration. |
| Clients and backups | Participants control their conversation history. Inspect which backup destinations and readers the configured client permits, including platform-managed backups. Verify that ordinary issuer, network, and relay operator accounts cannot browse client histories through the approved backup configuration. |
| Local incident diagnostics | If enabled, restrict access to the authorized incident role. Record the reason, field allowlist, storage location, byte and age limits, and deletion mechanism before enabling them. Central collection of member communications, contact graphs, and per-member communication histories stays disabled. |

### Map privacy requirements to evidence

Record a restricted result for every row at each Site. Run the positive
control and its corresponding negative case with the same deployed
configuration. Mark a result missing when the control or observation is
absent. Use the approved observation windows for bounded tests.

| Threat and required control | Reproducible lab evidence | Evidence to record at each Site |
| --- | --- | --- |
| `relay-content`. An infrastructure role reads or changes private content. Endpoints encrypt and verify the content. | The LAN and routed drills inspect relay logs, configuration, state, and queued files for synthetic plaintext markers. The two-Site drill exercises recipient rejection of a storage fault while healthy file transfers still pass. | Deliver known text and files to the intended endpoints. Check the exact deployed relay stores and logs for the synthetic markers, record what metadata each operator role can access, and verify recipient-side attachment integrity using a disposable fixture. |
| `correspondent`. A different app key inherits the trust of an enrolled correspondent. Participants bind the current app key to witnessed enrollment. | The local probe rejects a different contact's verification code. The routed drill verifies an enrolled endpoint behind a router and a replacement device whose same-named profile requires fresh verification. | Run the witnessed verification above for both correspondents, including the client behind a separate router. Repeat with a fresh app key and record that the participant must verify it independently. |
| `group-access`. An enrolled outsider or removed group member reads or sends new group content. Group authorization is enforced in the app. | An uninvited contact receives direct and permitted group traffic while the other group stays isolated. The routed drill checks removal while online and during a link outage, followed by restart and continued access for retained members. | Keep the removed test device online with working direct chat. Check that it cannot send to or receive fresh group traffic while the retained control still exchanges messages. Repeat after reconnect and restart. |
| `egress`. A client or relay exports data outside approved destinations. Network policy restricts egress and routine telemetry stays aggregate. | The isolated egress guard counts synthetic IPv4 and IPv6 controls and observes actual delivery, relay interruption, and recovery. | Verify DNS, push, and alternate-interface behavior on the actual device roster, including during loss of a relay. Inspect both the emitted fields and their destinations. |
| `restricted-access`. An ordinary account reads restricted authority records, or a retained diagnostic or backup outlives its approved bounds. Access controls and deletion limit exposure. | The LAN drill checks XFTP chunk expiry and finds a saved SMP backup after the active queue expires. Access checks depend on the deployed roles and stores. | Compare access from an approved reviewer and an ordinary account. Verify allowed fields in routine logs and inspect enabled backup settings after restart and rollback. Verify deletion using an eligible synthetic record for each retained store, including any local incident diagnostics. |

[Local, restart, egress, and two-Site drills](../dev/federation-testbed/README.md#disconnected-simplex-application-control)
· [Routed Nebula drill](../dev/federation-testbed/README.md#simplex-over-nebula-with-signed-withdrawal)
· [Hosted lab run](https://github.com/bobby/prudent-network/actions/runs/49099135895/job/151032980283)

For each store, record its purpose, approved readers, maximum retention, and
observed deletion. For each test, record the deployed settings, inspection
time, outcome, and restricted evidence reference. Keep any authorized local
captures under the same access and deletion limits. The shared result carries
synthetic labels, field categories, outcomes, and opaque evidence references.

### Prepare the private privacy worksheet

Generate the worksheet after both Sites approve the run.

```sh
(
  umask 077
  set -C
  python3 -B dev/federation-testbed/scripts/pilot-candidate-approval.py privacy-worksheet \
    --run-id "$pilot_run_id" --candidate-record "$private_candidate_record" \
    --mobile-withdrawals "$private_mobile_withdrawals" \
    --delivery-plan "$private_delivery_plan" --withdrawal-plan "$private_withdrawal_plan" \
    --issuance-roster "$private_credential_roster" \
    --site-a-approved-sha256 "$site_a_approved_digest" --site-b-approved-sha256 "$site_b_approved_digest" \
    > "$private_privacy_observations"
)
```

For each Site, compare the running configuration with the private policy
record and enter that record's verified digest in `observed_policy_sha256`.
Leave it null if the configuration could not be observed. If settings differ,
record the observed settings privately and use their record's digest. A
difference keeps the review incomplete until operators resolve it.

Record both `control` and `boundary` for each check. The control shows that
the observer could see the expected successful behavior. The boundary checks
the corresponding prohibited action or exposure from the table. Use
`{"outcome":"pass","evidence":"ev-9001"}` or `"outcome":"failed"` with a
restricted evidence reference. Leave the row missing if the observation could
not be made.

For each retained store, first verify a synthetic record exists. Inspect
the store at or before the approved retention deadline. To record the
inspection, set `outcome` to `observed` and provide `presence_evidence`,
`inspection_evidence`, the record's `age_ms` at inspection and the boolean
`deleted`. Leave the row missing if either observation could not be made.
A record still present at inspection cannot establish deletion. The joint
summary shows coverage and failures without policy digests, store labels
or evidence references.

For each `null` entry, confirm that an authorized observer can see the
synthetic control in the active relay store. Inspect the corresponding
metadata or backup locations during use and again after restart. Record
`outcome` as `observed`, give `control_evidence` and `inspection_evidence`
references and set `present` to the boolean result. If a copy appeared at
either point, use `true` even when it was subsequently removed. Leave the
row missing if access or coverage was insufficient. The summary counts
unexpected copies and missing observations separately under `absence`.
The checker verifies the recorded observations against the approved policy.
Operators still need to inspect the deployed stores and restricted evidence.

For SMP, send synthetic text to an offline client. Verify sender completion,
the saved queue and delivery after an orderly restart before expiry. Repeat
with a separate message held through the approved deadline. Inspect the
active queue and any startup backups separately, including
`smp-server-messages.log.bak`. Confirm fresh delivery to the same contact
when checking that expired text is absent. A missing message alone cannot
distinguish expiry from shutdown loss.

For XFTP, use a pending synthetic upload and a completed one. Confirm the
encrypted chunks are present after upload, then check the store at the
approved deadline while the relay remains running. Restart the service
and try the pending download again. Verify that the same endpoints can
still transfer a fresh attachment. Record separate observations for
metadata and backups. The [LAN rehearsal](../dev/federation-testbed/README.md#disconnected-simplex-application-control)
uses an accelerated clock for startup checks. It cannot establish the
field deadline or deletion from other stores.

## Check foreground delivery coverage

The [delivery checker](../dev/federation-testbed/scripts/check-pilot-delivery.py)
compares operator-recorded text and file results against the approved route
plan. Use its digest from the [verified candidate approval](#before-the-drill).
Keep the plan and observations in restricted storage. Use the same plan for
all results from that run.

To draft the route plan, save a private JSON file with the `version`,
`endpoints` and `deadlines_ms` fields below. Supply the actual planned
device roster and the timing limits the two Sites will review.

```sh
(
  umask 077
  python3 -B dev/federation-testbed/scripts/check-pilot-delivery.py \
    --draft-plan-from "$private_delivery_inputs" > "$draft_delivery_plan"
)
```

The draft exercises every device in both cross-Site directions over Nebula
and as a sender and receiver in both local delivery modes. It uses one
client behind a router at each Site for the two isolation directions. Both
operators review the proposed pairs against the actual topology and adjust
the routes before approval.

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

Create a private worksheet from the approved plan and run digests.

```sh
(
  umask 077
  set -C
  python3 -B dev/federation-testbed/scripts/check-pilot-delivery.py \
    --plan "$private_plan" --approved-plan-sha256 "$approved_plan_digest" \
    --approval-sha256 "$approved_run_digest" --worksheet > "$private_observations"
)
```

The worksheet starts every planned route with `"outcome":"missing"`.
Update each row as the observation is collected. Keep the planned `mode`,
`sender` and `receiver` and the verified digests from the worksheet.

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
  --approval-sha256 "$approved_run_digest" \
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

Use the withdrawal plan digest from the [verified candidate approval](#before-the-drill).
Keep the plan, results, certificate and receiver mappings, signed publication
and receipts in restricted evidence storage.
The evidence checker verifies the exact signed publication under the approved
publisher and deployment, and checks a receiver acknowledgement for every
approved receiver in each traffic run and recovery case.

Before approving the plan, have the issuer export the selected device's
credential roster from the verified pre-withdrawal backup. Use the planned
baseline time minus the approved clock uncertainty as the export cutoff.
Include every fingerprint in that export, including the initial certificate
and overlapping renewals. Prevent new issuance for the test device between
the baseline backup and its recorded withdrawal. The issuer retains the
full backup and its digest for the reviewer. [Issuance inventory procedures](../dev/federation-testbed/README.md)

Use the publisher pin provisioned for the deployment when computing the
binding recorded in the plan.

```sh
python3 - "$deployment_id" "$publisher_pin" <<'PYTHON'
import hashlib
from pathlib import Path
import sys

deployment = bytes.fromhex(sys.argv[1])
pin = Path(sys.argv[2]).read_bytes()
print(hashlib.sha256(deployment + pin).hexdigest())
PYTHON
```

The withdrawal plan contains the following fields.

| Field | Content |
| --- | --- |
| `version` | `1` |
| `receivers` | Every receiver where the retired device could reach protected services, using labels such as `a-r01` and `b-r01`. Each object contains an `id`, the approved array of `cases`, and a nonempty array of `paths`. Each path is one enabled IPv4/IPv6 and transport combination, using `ipv4-tcp`, `ipv4-udp`, `ipv6-tcp` or `ipv6-udp`. Include every combination that can reach the protected services being tested. Include `ordinary` for each receiver, `delayed-apply`, `failed-apply` and `restart` for at least one receiver, and `older-restore` for at least one receiver. |
| `deployment` | The approved 64-digit lowercase hexadecimal deployment identifier. |
| `publisher_deployment_sha256` | The SHA-256 binding computed from that deployment and the pinned publish key file. |
| `credentials` | One object with an `id` such as `cred-01` and a full lowercase hexadecimal `fingerprint` for each certificate in the exported roster. |
| `issuance_baseline` | An object with the roster export's exact `roster_sha256`, the deployment-scoped certificate name in the roster's `subject`, and the approved `earliest_baseline_ms` used for the export. |
| `receipt_collections` | Map all five case names to distinct, freshly generated collection IDs. Generate each ID with `openssl rand -hex 32` before approving the plan. Use a fresh set for each drill. |
| `limits` | One object per case, with positive integer `deadline_ms` and `watch_ms`. By the deadline the watch must start after acknowledgement and observed denial, and the retained-client probe must succeed during the watch. Set the minimum length of the sustained-denial watch. |

Record one result for every receiver, case, credential and path in the plan.
Use literal overlay addresses for the probes so each records the intended
address family. Record the observed transport and family in restricted
evidence. Repeat the baseline and retained-device control on that same path.

```sh
(
  umask 077
  set -C
  python3 -B dev/federation-testbed/scripts/check-pilot-withdrawal.py \
    --plan "$private_withdrawal_plan" --approved-plan-sha256 "$approved_withdrawal_digest" \
    --approval-sha256 "$approved_run_digest" --issuance-roster "$private_credential_roster" \
    --worksheet > "$private_withdrawal_observations"
)
```

Each row starts as missing. When the issuer publishes the withdrawal, replace
the worksheet's two blank publication fields with its `withdrawal_generation`
and exact file digest in `withdrawal_snapshot_sha256`. Record the probes in
the existing rows and retain the worksheet's plan and approval digests.
Each row has `receiver`, `case`, `credential`, `path`, `outcome`, and an
opaque `evidence` reference such as `ev-0001`. A failed probe uses `"outcome":"failed"`.
A missing probe may be omitted or recorded with `"outcome":"missing"` and
either an evidence reference or `null`.

For `"outcome":"observed"`, include these additional fields.

- Record `baseline_allowed` from the pre-withdrawal traffic check with that
  certificate. Record `control_delivered_ms` from the unaffected client's
  successful probe on the same path during the watch, or `null` if there was
  no successful probe. For TCP in live cases also observe the connection carrying
  traffic before withdrawal. Record `credential_valid_for_ms`, a conservative
  lower bound in milliseconds from the case's elapsed-time origin to the
  earliest the tested certificate could expire at the receiver. Use the
  certificate's expiry, the receiver's time at that origin, and the
  approved clock uncertainty. Record zero if the certificate may already
  have expired. Keep the underlying clock and certificate evidence in the
  restricted record. The bound must extend beyond the end of the watch.
- Record `applied_generation` and monotonic `apply_ms` at the receiver's
  acknowledgement or confirmed recovery of the already acknowledged
  generation. Record that acknowledgement before starting the watch.
  Record `fresh_denial_ms` at the first observed sustained rejection of fresh
  access on that path. For TCP in `ordinary`, `delayed-apply` and
  `failed-apply`, also record `established_denial_ms` for the connection
  that was already carrying traffic. For UDP, use fresh datagrams with a
  successful response as the positive control and observe their denial.
- Use the issuer decision as the elapsed-time origin for `ordinary`, restored
  publisher reachability for `delayed-apply`, the retry for `failed-apply`,
  and startup of the recovered receiver for `restart` and `older-restore`.
  Keep the complete decision-to-denial timeline in restricted evidence. Test
  fresh access against the running receiver after startup.
- Record `watch_started_ms` from the same elapsed-time origin. Start the
  watch by the approved deadline, after acknowledgement and all required
  denial outcomes. Record its measured duration as `sustained_ms`. Exercise
  both the denied path and retained control throughout that window. Record
  the first successful retained-client probe during the watch. It must
  succeed by the deadline. The aggregate `max_denial_ms` reports the latest
  time at which a successful control qualified the observed denial per
  complete case.

Capture one receipt for each receiver and case, shared by all its paths and
credentials. Capture it after the receiver acknowledges the publication and
by the end of each applicable watch. Use the ID approved for that
case and the receiver's independently retained state.

```sh
python3 -B dev/federation-testbed/scripts/nebula-receiver-apply.py \
  --config-dir "$receiver_config" --continuity-dir "$receiver_state" \
  status --receipt "$receiver" --collection-id "$case_id"
```

Collect through the authenticated
receiver console or operator channel and retain the original receipt as
`<case>-<receiver>.json` in the restricted receipt directory. The receipt is
an operator-collected record. Keep its origin and capture time with the
restricted evidence for review.

```sh
python3 -B dev/federation-testbed/scripts/check-pilot-withdrawal.py \
  --plan "$private_withdrawal_plan" --approved-plan-sha256 "$approved_withdrawal_digest" \
  --approval-sha256 "$approved_run_digest" \
  --issuance-roster "$private_credential_roster" \
  --results "$private_withdrawal_observations" \
  --snapshot "$verified_signed_publication" --publisher "$publisher_pin" \
  --prudent-meshd "$prudent_meshd" --receipt-directory "$private_receipts" > withdrawal-summary.json
```

The checker returns 0 when the planned certificates match the approved
issuance roster, the verified publication advances that baseline and covers
every approved fingerprint, all traffic observations pass, and all receipts
acknowledge the verified inventory with no pending reload. It returns 1 for failed or
incomplete evidence, including withdrawals with missing issuance records,
and 2 for an invalid plan, observations document or publication. The summary
counts receipts and expected and passing observations for each planned path.
It reports maximum application and denial times for complete passing cases. Receiver and credential labels, fingerprints,
collection IDs, raw receipts and evidence references stay in restricted
storage. The reviewer checks receipt provenance, field captures, group
removal and outage limits.

## Verify the deployed artifacts

The candidate's `artifacts` object maps each delivery endpoint and withdrawal
receiver label to its approved components. Use `simplex` and `nebula` on all
delivery endpoints and add `witness` on each iOS and Android endpoint. Use
`nebula` and `time-guard` on every receiver. Include `a-issuer` and `b-issuer`
with the `enrollment` component. Include `a-projection` and `b-projection`
with the `prudent-meshd` used for witnessed projection and restoration.
Include `a-smp` and `b-smp` with `smp`, and `a-xftp` and `b-xftp` with `xftp`.
Record operating system and firmware builds,
additional infrastructure and fallback releases in the private record.

Each approved component contains `release`, `runtime_version` and `sha256`.
Record the upstream release tag or the local build identifier as `release`.
Record the exact version reported by the running software separately. Use the
lowercase SHA-256 of the exact approved artifact. Check each running endpoint
or service and tie it to the same bytes. For platforms that report a build
identifier without exposing the installed binary, verify the installation
record for the exact signed package and keep it with the runtime observation.
Use the opaque evidence reference to record where the two operators can verify
the observation. The checker compares the observations with the approved
values. Artifact provenance, installation and the reported versions require
operator verification.

For the two receiver trials, record the lowercase SHA-256 of each static
file in the Site’s `receiver_rollout` entry under `configuration_sha256`.
Use the labels in the command below. The approved configuration stays
fixed during the binary rollback. Include any additional static fragments,
unit overrides or CA files as `extra-01` through `extra-32` and document the
mapping in the private runbook. Keep keys in separate files and supply only
public pins and configuration without inline secrets. The receiver generates
`90-prudent-withdrawals.yaml` from the separately verified withdrawal.
Keep that file and the changing continuity state outside this static list.

Before installing, run `verify-artifacts` for each target with every approved
component. Use the exact package, executable or image that the candidate
digest covers. For example, stage the first receiver installation with the
following command.

```sh
python3 -B dev/federation-testbed/scripts/pilot-candidate-approval.py verify-artifacts \
  --run-id "$pilot_run_id" --candidate-record "$private_candidate_record" \
  --mobile-withdrawals "$private_mobile_withdrawals" \
  --delivery-plan "$private_delivery_plan" --withdrawal-plan "$private_withdrawal_plan" \
  --issuance-roster "$private_credential_roster" \
  --site-a-approved-sha256 "$site_a_approved_digest" --site-b-approved-sha256 "$site_b_approved_digest" \
  --target "$trial_receiver" --rollout-phase candidate-installed --runbook "$private_runbook" \
  --component "nebula=$staged_nebula" --component "time-guard=$staged_time_guard" \
  --receiver-file "nebula-base=$nebula_base_yaml" --receiver-file "nebula-ca=$nebula_ca" \
  --receiver-file "publisher=$publisher_cbor" --receiver-file "transport-ca=$transport_ca" \
  --receiver-file "receiver-env=$receiver_env" --receiver-file "receiver-time=$receiver_time_toml" \
  --receiver-file "nebula-unit=$nebula_unit" --receiver-file "time-source-unit=$time_source_unit" \
  --receiver-file "time-guard-unit=$time_guard_unit" --receiver-file "time-drop-in=$time_drop_in" \
  --receiver-file "withdrawal-drop-in=$withdrawal_drop_in" \
  --receiver-file "sync-unit=$withdrawal_sync_unit" --receiver-file "sync-timer=$withdrawal_sync_timer"
```

For the other trial phases, select `fallback-installed` or `candidate-restored`
and supply the corresponding files. Only the approved trial receiver at
each Site can use the fallback roster. Supply one `--receiver-file LABEL=FILE` for each extra file.
For ordinary package checks omit `--rollout-phase`, `--runbook` and
`--receiver-file`. For example, an iOS endpoint requires
`simplex`, `nebula` and `witness`. Use nonempty local regular files up to
2 GiB per component, 16 KiB for `receiver-time` and 8 MiB each for the
runbook and remaining configuration files. Receiver trials require Python
3.11 or newer.

Stop on a nonzero exit. Keep the successful JSON with the restricted
installation record. It identifies the approval, target, phase and measured
component digests. The check covers the bytes read at staging time. Protect
the staged files against changes through installation and repeat the check
if they move or change. Verify package signatures and update authority
separately. Observe the installed software again before crediting a match.

Use `artifact-worksheet` with the same approval arguments used for
`outage-worksheet`. It lists every target and component with `observed` and
`evidence` set to null. Replace `observed` with the measured values using the
same three fields, and set `evidence` to the restricted `ev-` reference. Leave
both null when the observation is missing. For every phone's `witness` entry,
also record `status_max_age_ms` alongside `observed` and `evidence`. Read the
integer **Maximum status age** directly from the installed app and compare
the deployment ID with the approved deployment. Check again after restart.
A missing age or a difference from `retained_authority_max_age_ms` prevents
acceptance. Sample the running software when
qualifying the deployment, including the software used after restart. Keep
the worksheet and version details private. The shared summary shows only the
number of matches, mismatches and missing observations.

### Witness the second operator’s deployment and rollback

Use `receiver_rollout` in the artifact worksheet. At each Site have the
second operator use the approved runbook and local console to install the
candidate, switch to the approved fallback, and restore the candidate. Use
the same verified withdrawal snapshot throughout this controlled trial.
Confirm that both versions enforce the same authority bounds, including the
authenticated time guard. Follow the
[receiver runbook](pilot-operator-runbook.md#exercise-a-receiver-deployment-and-rollback).

In each phase, record both installed artifact versions and digests in
`observed`. Repeat the file check on the installed receiver and record the
resulting `configuration_sha256` map in that phase. Verify the loaded units,
overrides and paths against the runbook. A digest comparison alone cannot
tell which files the services used. From the receiver’s verified
acknowledgement, record the applied
`generation` and `inventory_sha256`. The reviewer compares both with the
signed publication used in the joint withdrawal review. Use the same
still-valid withdrawn credential and the retained control on every listed
path. Record `retired_denied` and `control_delivered`, and record
`retired_certificate_otherwise_valid` only after independently confirming the
credential's validity. Attach the restricted `evidence` reference to each
phase.

Record the observed `runbook_sha256` and affirm
`independent_operator_confirmed` only after the second operator performs
the trial from those instructions. Keep operator identities, versions,
hashes and references in restricted storage. The shared report contains
counts of qualified phases and operator confirmations.

### Witness stock Mobile Nebula enrollment and withdrawal

Use physical phones and the approved installed builds for both platform trials.
Choose the original and replacement devices for each synthetic member and
record all reachable ingress receivers before approval. Use the
[phone enrollment runbook](pilot-operator-runbook.md#qualify-the-phone-enrollment-path)
to witness device possession and keep both private key sets on the phone.

Before approval, create `ios` and `android` directories under
`$private_mobile_withdrawals`. For each original device, export its own
`roster.json` and prepare `plan.json` using the
[withdrawal format](#check-effective-nebula-withdrawal). Pass the full thumbprint witnessed
on that phone to the [roster exporter](../dev/federation-testbed/README.md#export-a-pilot-credential-roster)
via `--witnessed-device-stdin`. Compare the resulting `subject` with the
deployment-scoped certificate name in the issuance manifest. Keep the
raw thumbprint out of both files. Check the
publisher pin independently for its Site. Each plan must use the approved
deployment, distinct subject and credentials, and a fresh receipt collection.
Include the original certificate and every renewal in the issuance roster.

Use only `ordinary` in the phone plan's receiver cases, limits and receipt
collections. List exactly the receivers approved for that platform, with all
their paths from the full withdrawal plan. The deadline may be shorter and
the watch longer than the full plan's ordinary limits. The full two-Site
plan still requires all five cases.

After both approvals, generate the two private worksheets. Set
`approved_phone_digest` to the corresponding entry in
`mobile_withdrawal_plan_sha256` from the verified approval. Run this once
with `platform=ios` and once with `platform=android`.

```sh
(
  umask 077
  set -C
  phone="$private_mobile_withdrawals/$platform"
  python3 -B dev/federation-testbed/scripts/check-pilot-withdrawal.py --mobile-only \
    --plan "$phone/plan.json" --approved-plan-sha256 "$approved_phone_digest" \
    --approval-sha256 "$approved_run_digest" --issuance-roster "$phone/roster.json" \
    --worksheet > "$phone/results.json"
)
```

Complete each platform's `mobile_enrollment` entry from `artifact-worksheet`.
Confirm that the Site accepts the signed authorization for the exact Mobile
Nebula public key generated on the original device and rejects a different
host key or deployment. Import the matching certificate into stock Mobile
Nebula and observe traffic after renewal. Withdraw the retired phone while
its tested certificates are still otherwise valid. Use fresh keys on the
replacement, observe traffic after restart, and reverify its SimpleX
correspondent from the participating endpoint.

Before issuing the renewal, open the certificate replacement screen on
the enrolled phone. Compare the complete public key shown there with the
witnessed key. In the [Android renewal rehearsal](https://github.com/bobby/prudent-network/issues/263#android-renewal-through-mobile-nebula),
Mobile Nebula v0.12.0 generated a fresh key and rejected a certificate
issued for the previous key. If the key changes, have the original phone
authorize the new public key and project a new manifest under the same
witnessed membership. Keep every issued fingerprint in the private
inventory, including certificates the app could not import. Never transfer
a private key to complete renewal.

Save the certificate and Site, restart Mobile Nebula, and compare the full
installed public key and certificate fingerprint with the exact issuance
record. Mark `renewal_certificate_matched_after_restart` true only for a
matching, distinct renewal. Record a failed import separately. If an
unused certificate cannot be exercised, record that limitation and repeat
the field trial with an approved, testable roster. An inventory entry
alone cannot prove phone traffic.

Use the witness builds from [#372](https://github.com/bobby/prudent-network/pull/372)
or a successor with explicit revocation reporting and the approved status
age in the signed profile. Regenerate older artifact worksheets. Keep the phone used to
simulate loss under witness control. On each platform use **Recheck
membership** in the witness app with the full device
thumbprint visible to the witness. Review the network disclosure before
selecting **Check now**. Record these booleans separately from tunnel access.

| Observation | When to record true |
| --- | --- |
| `original_membership_current` | After renewal the original phone passes a fresh membership check against the approved Site before withdrawal. |
| `aged_status_refused_after_restart` | Restart the original app and repeat the check at or beyond the approved age while the same clear bucket is still served. The phone cannot confirm membership. |
| `fresh_status_restored` | After a fresh signed publication for the same clear slot, the original phone confirms membership again without a new offer. |
| `revoked_membership_refused` | After the Site publishes revocation, the same phone reports “The Site revoked this device credential” on a fresh check of the otherwise valid saved credential. |
| `replacement_membership_current` | After restart the replacement passes a fresh check with its own signer and credential before the SimpleX comparison. |

For the age trial, keep the member and checkpoint current and both sources
reachable. Record the signed issue and expiry times, phone time, uncertainty,
and service responses privately. If the configured limit precedes signed
expiry, finish the aged check before expiry. Otherwise check at signed
expiry. Keep the phone on a working connection independent of the tunnel
and verify that the original phone still holds the same credential. A
failed connection cannot establish this result. Repeat with the fresh
publication before revoking the slot.

For the revocation refusal, keep the approved status and checkpoint services reachable
independently of the retired tunnel. Confirm the Site has served the updated
signed bucket for the original slot and a current checkpoint is available.
Repeat with a retained member as a positive control. A generic error,
an outage, an expired credential or denial at the Nebula receiver alone
cannot establish this outcome. Record false for a failed trial. If the
checks cannot be observed, leave the platform observation unfilled and
repeat under controlled conditions. Opening a saved credential offline
does not establish current membership. Keep identifiers and the comparison
codes out of the worksheet.

The worksheet lists every approved path on each receiver in the mobile
trial. Regenerate the artifact worksheet if it lacks separate results
before and after phone restart. On each platform keep the withdrawn phone
and a retained control available for comparison throughout the trial.

| Stage | Evidence on each approved receiver path |
| --- | --- |
| Before withdrawal | Check `renewal_delivered` using the verified renewal. On TCP keep a working stream open for the next stage. |
| After withdrawal, before reboot | Check `retired_fresh_denied` and `retained_delivered`. On TCP check `retired_existing_denied` on the original stream while the phone is still running. Check `replacement_delivered_before_restart` using the replacement's own credential. |
| After reboot of both phones | Check `replacement_delivered_after_restart`, `retired_fresh_denied_after_restart` and `retained_delivered_after_restart` against the same receiver and service. |

For the last stage, record each phone's completed OS restart privately.
Keep the same installed profiles, check the witnessed identities again and
record any steps needed to reconnect. Repeat the membership checks with
the Site reachable. Verify the original certificate is still within its
validity window and the receiver still enforces the signed withdrawal.
A VPN status display alone cannot establish delivery or denial. Use fresh
connections and distinct probe numbers across the reboot so that earlier
replies cannot satisfy the new observations. Never count an existing
connection lost during reboot as evidence of withdrawal.

On UDP paths send a numbered synthetic datagram from a fresh socket.
Match each reply to the current request. Check the service's receive log
through the observation window and send a retained control datagram to the
same address and port. A timeout alone cannot distinguish denial from
a lost reply. If the service received the retired device's message, record
a failure even if the phone received no reply.

After each profile switch send a distinct
test message and check its receipt at the intended service and the reply
on the phone. In the [Android rehearsal](https://github.com/bobby/prudent-network/issues/263#stock-android-vpn-withdrawal-rehearsal),
Mobile Nebula still showed **Connected** after the receiver stopped
accepting traffic. A previous reply can also remain on screen.
Keep the device witness, signed publication,
receiver receipts, traffic measurements and correspondent observations in
restricted storage. For each phone complete `results.json` with the signed
publication reference and timed observations per credential and path.
Save the exact publication as `snapshot.cose`, the pinned publisher file as
`publisher.cbor` and each collected receipt as
`receipts/ordinary-<receiver>.json` in that phone's directory. Add the
opaque evidence reference to the artifact worksheet after the observations
are complete. Joint review invokes the production verifier for each phone
and reports only aggregate phone counts. The witnesses still establish
device possession, receipt provenance and actual network reachability.

## Verify the SimpleX ratchet observations

Generate a fresh `simplex-worksheet` with the approval arguments used for
`outage-worksheet`. Older worksheets omit separate observations for each
direct contact. Verify the client versions against the approved artifacts.

At each Site, fill the following rows under `sites.a` or `sites.b`. Use the
approved synthetic labels in `endpoints` in the order shown.

| Connection | `first` | `second` |
|---|---|---|
| `direct.original` | verifier | original |
| `direct.changed-app-key` | verifier | original device with the new profile |
| `direct.device-addition` | verifier | additional device |
| `direct.replacement` | verifier | replacement |
| `private-group` | owner | retained |

Complete a fresh code comparison for each new direct connection before
exchanging messages. For each row, exchange synthetic messages both ways
and check both endpoints for `before-restart`. Restart both clients with
their existing databases, then repeat for `after-restart`. Preserve the
pair and order across restart. The two Sites together supply 16 direct
observations and four private-group observations.

Set `verified_connection` to true only when the participants confirm the
current connection against their witnessed verification. After restart
they must also confirm that the verified connection persisted. Record false
if the app opened a new or unverified connection. This fails the check even
under `observe` or when all ratchet directions report active.

Record an opaque restricted reference in `evidence`. In `endpoint_states`
use the same `first` and `second` ordering. Each endpoint object contains `send` and `receive`, with values `on`, `off`, or `unreported`.
The pinned Linux client exposes `pqSndEnabled` and `pqRcvEnabled` on the active
connection in its direct contact or group member output. Record only those
states. If the actual client cannot expose a direction, record `unreported`.
Keep the participant confirmation and provenance in restricted storage.
Keep contact codes, message bodies and raw client output out of the worksheet
and shared report. Leave every row field null when the check was not run.

The summary distinguishes active, classical, mixed, unreported and missing
paired samples. A `require-pq` surface fails if any phase lacks active state
in any of its four reported send and receive states. An `observe` surface
still requires a recorded sample.
A passing observation covers the sampled contact and phase. Independent review
and both Site approvals govern any broader deployment claim.
[SimpleX cryptographic profile](consumer-cryptography.md#simplex-on-the-selected-pilot-path)

### Verify private-group access

Use the `private_groups` section of the approved SimpleX worksheet. At each
Site, use the three approved endpoints and a synthetic private group. Keep
the excluded device enrolled and in working direct contact with the owner
throughout these cases. Run the following trials.

| Case | Action and observation |
| --- | --- |
| `uninvited` | Check that the outsider cannot join or send to the private group while the owner and retained member exchange traffic. |
| `removed-online` | First verify group delivery while the third device is invited. Remove it while all three can communicate. Observe the removed client's access to fresh content. |
| `after-reconnect` | Invite the third device to a fresh synthetic group. Interrupt its routed link, apply removal while the link is unavailable, and check access to fresh content when the device reconnects. |
| `after-restart` | Restart the removed client's app from its existing state. Reconnect it and repeat the checks with fresh content. |

Before each removal in `removed-online` and `after-reconnect`, run the
[sender attribution check](../dev/federation-testbed/scripts/simplex_lab.py)
on the actual clients while all three endpoints are connected. Have the
retained and soon-to-be-excluded members use the same synthetic display
name. The owner verifies each contact independently with the participant
and checks that each group identity links to the right verified contact.
Have each member send one copy of the same synthetic message. At the
owner's endpoint inspect the sender on each received group item without
using arrival order or message text to identify the sender.

Record `same_display_name`, `separately_verified_contacts` and
`identical_messages` for the setup. Set `retained_sender_matched` and
`excluded_sender_matched` independently for the two items. Each must map
to its own verified contact exactly once. Record a failed comparison as
false. If the app cannot establish the link, leave the case incomplete.
Use the case evidence reference for the comparison and removal. Keep all
contact identifiers, codes and names on the endpoints.

In every case, attempt a private-group send from the excluded device and
record `excluded_send_rejected`. Send fresh text and a synthetic attachment
from the retained group. Record any observed arrival on the excluded device
in `excluded_received_text` or `excluded_received_attachment_offer`.
Confirm the owner and retained member exchange group traffic in both
directions and verify the attachment reaches its intended recipient.
Confirm that direct chat between the owner and excluded device still works
in both directions. Record these controls as `retained_group_delivery`
and `excluded_direct_delivery`.

Record the uninvited join rejection as `uninvited_join_rejected`. In the
reconnection case, record `removal_during_link_outage` only when an observer
confirmed that the routed link was down as the owner applied removal.
Measure `observation_ms` from the later of the fresh text send and the
attachment offer until the end of the access observation. Record the opaque
`evidence` reference for the case.
The reviewer checks the source evidence, including the pre-removal exchange,
the state change, group or direct delivery and the shared time basis.
Leave a case blank when its observations are incomplete. A short window
or a failed direct or retained group control leaves the case unqualified.

The shared summary contains counts. Group identifiers, contact codes,
message bodies and raw traces stay out of the shared report.

### Verify delivery on the impaired inter-Site link

Use the `impairment` section of the approved SimpleX worksheet before the
hard partition. Compare the active impairment configuration with the private
configuration approved at both Sites and record its `observed_policy_sha256`.
Use the approved pair of physical endpoints and their verified SimpleX
correspondent. Send fresh synthetic text and a file in each direction.

Record the connection used for each transfer in that direction's row. The
earlier within-Site comparisons cover different contacts. Mark
`verified_connection` true only if **both** participants independently
compared the current SimpleX code against the witnessed devices and both
confirmed that connection during the transfer. Repeat verification after
a device or app key changes. Keep the comparison at the endpoints.

In `endpoint_states`, use `first` for Site A and `second` for Site B in
both rows, even when B sends the file. Record each endpoint's `send` and
`receive` states as `on`, `off` or `unreported`. If either Site approved
`require-pq` for direct contacts, all four states must be `on` in each
row. Two `observe` policies permit a recorded mixed, classical or
unreported state. Verification is required in every case.

For `a-to-b` and `b-to-a`, record the measured `delayed_packets`,
`dropped_packets` and `reordered_packets` on the selected path during the
same transfer window. Record `active_through_delivery` only when the
impairment was active during sending and receipt. Mark `approved_route_only`
true only when the route observations show that the text and file both
crossed the intended link without an alternate path. A configured impairment
alone does not establish that it affected any packets.

Record `text_matches`, elapsed monotonic `text_ms` and `file_ms`, and the
`sent_sha256` and `received_sha256` of the synthetic file. Record the
restricted route and impairment evidence in `network_evidence`. Use
`delivery_evidence` for the participants' confirmation, ratchet observations
and transfer outcomes.
Keep the full configuration, traces and content private. The shared report
contains counts and whether the observed policy matched.

Each direction must show all three impairment effects and successful text
and file delivery within the approved bounds. Leave the row blank when the
observations are unavailable. Complete the hard partition and recovery
exercise separately.

## Review the approved field evidence

Use the recorded Site approvals to check deployed artifacts, SimpleX
correspondents, group access, ratchets and impaired-link delivery, privacy, the measured outage,
delivery, and withdrawal together.
The command verifies the candidate and all four plans again
and supplies the plan and run digests to the individual evidence checkers.

```sh
python3 -B dev/federation-testbed/scripts/pilot-candidate-approval.py review \
  --run-id "$pilot_run_id" --candidate-record "$private_candidate_record" \
  --mobile-withdrawals "$private_mobile_withdrawals" \
  --delivery-plan "$private_delivery_plan" --withdrawal-plan "$private_withdrawal_plan" \
  --site-a-approved-sha256 "$site_a_approved_digest" --site-b-approved-sha256 "$site_b_approved_digest" \
  --artifact-results "$private_artifact_observations" --simplex-results "$private_simplex_observations" \
  --privacy-results "$private_privacy_observations" --outage-results "$private_outage_observations" \
  --delivery-results "$private_observations" --withdrawal-results "$private_withdrawal_observations" \
  --issuance-roster "$private_credential_roster" --snapshot "$verified_signed_publication" \
  --publisher "$publisher_pin" --prudent-meshd "$prudent_meshd" --receipt-directory "$private_receipts" \
  > pilot-evidence-summary.json
```

The command returns 0 if deployed artifacts, SimpleX correspondents,
group access and ratchets, privacy, outage and time behavior, authority scope,
rotation and restore, delivery, and withdrawal pass. It returns 1 for incomplete or failed
observations and 2 for invalid approvals or inputs. For valid inputs the
summary contains seven aggregate reports, including a separate count of
passing mobile withdrawals. Use the worksheets and individual
checkers to diagnose invalid evidence. Recovery and independent review still
require their own records.

## Record the incident handoff

Keep one restricted entry per Site and case alongside the approval record.
Use the [offline update rehearsal](pilot-operator-runbook.md#hand-off-an-update-while-offline)
to observe whether the second administrator can stop an incorrect release,
escalate and recover using only the staged materials. Use the same format
for an [unexpected incident](pilot-operator-runbook.md#respond-to-an-incident).
Distinguish planned exercises from actual events.

| Observation | Restricted record |
| --- | --- |
| Starting state | Run ID, approval digest, Site, case, procedure digest, affected path, performing administrator and observer, last verified versions and withdrawal generation |
| Detection and containment | Expected and actual outcome, time and uncertainty, operation stopped, scope, retained controls, evidence reference and any assistance needed |
| Escalation | Local decision owner, notification and acknowledgement times at each Site, unreachable parties and follow-up on reconnect |
| Recovery | Cause or unresolved uncertainty, corrective action, repeated file and traffic results, evidence reference, decision and operator sign-offs |

Keep the handoff open if the expected rejection was absent, if an operator
had to supply missing steps or if containment, notification or recovery
remains unconfirmed. Correct the procedure and repeat an assisted exercise
independently. The joint CLI summary and the installed rollout worksheet
do not attest to this handoff.

## Return to baseline and sign off

Return each site to its approved baseline after testing. Verify the retained
device can still communicate, the withdrawn device remains denied, and the
restored relay configuration uses only the approved destinations. Record any
exceptions and review the [incident handoff](#record-the-incident-handoff)
with the Site operators.

Use the separate [ATAK/HaLow hardware comparison record](halow-field-comparison.md).
Missing receiver observations fail the affected criterion. Record failed or
missing cases against [the field acceptance issue](https://github.com/bobby/prudent-network/issues/78)
with a restricted evidence reference. Obtain independent review and retest under
[issue #77](https://github.com/bobby/prudent-network/issues/77) and record final
operator sign-off. Shared results should contain synthetic labels and aggregate
measurements. Keep actual device identifiers, private keys, contacts, raw logs
and credentials out of shared reports.
