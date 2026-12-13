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
| `deadlines_ms` | One object for each mode, with approved positive integer `text` and `file` limits in milliseconds. |
| `routes` | Objects such as `{"mode":"nebula-online","sender":"a-ios-01","receiver":"b-ios-01"}`. Include every device as a sender and receiver in every mode. |

Use `nebula-online` for online Nebula, `plain-lan` for the same-Site LAN
control, and `outage-restarted` for same-Site delivery after both uplinks and
cellular fallback are disconnected and the client and relay have restarted.
Include online Nebula routes in both directions between the Sites.

Save observations in a JSON object with `version: 1`, the approved digest in
`plan_sha256`, and an `observations` array. Each observation includes the exact
planned `mode`, `sender`, and `receiver`, plus the following fields.

- For a completed observation use `"outcome":"observed"`, an opaque
  `"evidence":"ev-0001"` reference, a boolean `text_matches`, and monotonic
  elapsed `text_ms` and `file_ms`. Record `sent_sha256` and `received_sha256` as
  lowercase SHA-256 hex strings of the synthetic file.
- For an observed failure use `"outcome":"failed"` and the evidence reference.
  For a missing observation use `"outcome":"missing"` and an evidence reference
  or `null`. Omitted planned routes also count as missing.

```sh
python3 -B dev/federation-testbed/scripts/check-pilot-delivery.py \
  --plan "$private_plan" --approved-plan-sha256 "$approved_plan_digest" \
  --results "$private_observations" > delivery-summary.json
```

The command returns 0 when every planned delivery passes, 1 for incomplete
or failing delivery, and 2 for invalid input. The summary contains counts
and, for complete passing modes, the maximum text and file delivery times.
It omits endpoint labels, file hashes and restricted evidence references.
Continue recording cross-site pending or failed delivery, correspondent
verification, effective withdrawal, authority recovery, privacy and operator
sign-off using the field cases above.

## Return to baseline and sign off

Return each site to its approved baseline after testing. Verify the retained
device can still communicate, the withdrawn device remains denied, and the
restored relay configuration uses only the approved destinations. Record any
exceptions and rehearse incident escalation with the Site operators.

Use a separate result record for the synthetic ATAK/HaLow hardware comparison.
Missing receiver observations fail the affected criterion. Record failed or
missing cases against [the field acceptance issue](https://github.com/bobby/prudent-network/issues/78)
with a restricted evidence reference. Obtain independent review and retest under
[issue #77](https://github.com/bobby/prudent-network/issues/77) and record final
operator sign-off. Shared results should contain synthetic labels and aggregate
measurements. Keep actual device identifiers, private keys, contacts, raw logs
and credentials out of shared reports.
