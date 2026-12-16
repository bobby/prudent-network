# Offline ATAK/HaLow field comparison

Use this record for the synthetic hardware exercise in the
[approved pilot scope](../decisions/ADR-0085-trusted-community-pilot-scope.md#local-field-network-exercise)
and [field acceptance issue #78](https://github.com/bobby/prudent-network/issues/78).
Keep this exercise and its evidence separate from the messaging pilot.
Use a fictional map area and unique synthetic markers and chat messages.
Disable actual position sharing and use only test profiles.

## Approve the bench and workload

| Record before the run | What to agree and retain |
| --- | --- |
| Bench inventory | At least three HaLow nodes with Android ATAK-CIV clients on separate nodes. Use synthetic node and client labels. Record ATAK-CIV and Android builds, radio model and firmware, kernel and batman-adv versions, and the Prudent and CoT gateway revisions actually installed. |
| Radio paths | Record which nodes can hear each other and which test path requires a forwarder, if applicable. Keep node placement, channel settings, client attachments and local power comparable across runs. |
| Offline observation | Record who verified disconnected uplinks and disabled cellular fallback before and during each run. Verify there is no reachable public service from the Android clients. |
| Workload and limits | Agree the required marker and chat workflows, sending clients, intended recipients, repetitions, and delivery, duplicate, and recovery limits. Define a link interruption and its duration before running it. Use the same workload and limits in all configurations. |
| Reproduction | Retain version and configuration references for each run, including relevant relay, bridge and radio settings. Record deviations and explain their effect on comparability. |

## Run the same cases in each configuration

1. Run stock batman-adv with the clients' usual local multicast. Use the
   [hardware bench design](../hardware/DESIGN.md) to map the AP and radio paths.
2. Run the candidate Prudent L2 shim over batman-adv using the same client
   attachments. Follow the [L2 bench procedure](../dev/hardware-bench/BENCH-L2.md)
   and record the actual forwarding mode. Confirm the intended test traffic
   traverses the shim and check for a parallel unprotected bridge path.
3. Run the [CoT gateway's unicast fan-out](../dev/hardware-bench/debian/cot-gateway/README.md).
   Confirm ATAK uses its local AP multicast while inter-node delivery crosses
   the gateway unicast path. Disable parallel inter-node multicast for this run.

In every configuration, send a marker and chat from each participating node
and check the app at each intended recipient. Run the planned interruption
and restore the link. Record delivery during interruption, the fate of any
queued events after restoration, and the first fresh delivery after recovery.
Observe whether unrelated local clients can see events only if recipient
restriction is an explicit requirement of the approved workload.

Record one row per synthetic event and expected recipient. An observation at
a forwarder helps diagnose that path but only the Android app confirms
application delivery. Use an observer or a common elapsed-time reference
when comparing delivery times across devices.

| Configuration and phase | Event and sender labels | Expected recipient | App result | Send, first arrival, and end of watch | Duplicate count | Restricted evidence |
| --- | --- | --- | --- | --- | --- | --- |
| — | — | — | Delivered / failed / missing | — | — | — |

## Check the separate field record

Write a private JSON plan and freeze it before testing. Include these fields.

| Field | Value |
| --- | --- |
| `version` | Integer 1. |
| `run_id` | Fresh 64-character hexadecimal identifier for each comparison, including reruns. Generate it with `openssl rand -hex 32`. |
| `bench_sha256` | SHA-256 of the exact private bench record. Include installed versions, test profiles, link to interrupt, configurations for the three modes, and observation windows for queued events and duplicates. |
| `nodes` | Unique synthetic labels such as `node-01` for the participating radios. |
| `clients` | An object that maps Android ATAK-CIV labels such as `android-01` to their attached nodes. A forwarding node can have no client. |
| `routes` | Approved cross-node `sender` and `recipient` objects. Include each client as sender and recipient. |
| `trials` | Repetitions per route, event kind and phase, from 1 through 10. Use a distinct synthetic event for each worksheet row. |
| `limits` | Integer milliseconds for `baseline_ms` and `recovered_ms` from send to app delivery, `interruption_ms` and `interruption_tolerance_ms` for the planned link cut, `queued_watch_ms` to watch interruption events after link restoration, and `first_fresh_after_restore_ms` from link restoration to first fresh app delivery. Set `duplicates` to the maximum extra app deliveries per event. |

Use the validated plan digest recorded by the reviewer to generate the
private worksheet. Keep the plan, bench record, and worksheet restricted.

```sh
checker=dev/federation-testbed/scripts/check-halow-comparison.py
python3 -B "$checker" --plan "$private_halow_plan" --validate-plan
(
  umask 077
  set -C
  python3 -B "$checker" --plan "$private_halow_plan" \
    --approved-plan-sha256 "$approved_halow_digest" --worksheet > "$private_halow_results"
)
```

For each run, confirm `no_uplink`, `no_cellular`, `path_verified` and
`comparable` from observations of the actual setup. Record the digest of
the approved bench record only if the observed setup matches it. If there
was a deviation, record the digest of the observed bench record and retain
it for review. Use one elapsed-time origin per mode. Set
`interruption_started_ms` to the measured start of the link cut relative
to that origin. Set `interruption_ms` to the measured duration. Link the
restricted run record with an opaque `evidence` reference.

For each event, record `sent_ms` and `watch_until_ms` relative to the run
origin. For baseline and recovery, watch the recipient at least through the
approved send-to-delivery limit. Complete the baseline watch by the start of
the cut. For interruption events, send during the cut and watch the recipient
through the approved `queued_watch_ms` after restoration. For fresh recovery
events, send at or after restoration.

Use `delivered` for an event received during its phase, `queued-and-delivered`
for an interruption event arriving after restoration, and `not-delivered`
for a confirmed absence through the approved watch. An interruption event
arriving at the restoration boundary counts as queued. For a delivery, set
`elapsed_ms` from send to first arrival and `duplicates` to the number of
extra app deliveries during the watch. Use null elapsed time and zero
duplicates for confirmed absence. Keep missing observations blank and use an
opaque reference such as `ev-8101` for observations you could verify.
```sh
python3 -B "$checker" --plan "$private_halow_plan" \
  --approved-plan-sha256 "$approved_halow_digest" --results "$private_halow_results"
```

The summary reports coverage, delivery outcomes, maximum elapsed time and
duplicates by phase and transport. It computes the first fresh recovery time
from the earliest app arrival of an event sent after restoration. Exit status
0 means the comparison is complete. Status 1 indicates incomplete or
incomparable runs, including a short watch or an unproven phase, and status 2
indicates invalid input.
The unicast result applies to the tested workload and requires a complete
comparison and a fan-out run within the approved limits.

## Record the decision

Summarize per configuration the expected and observed deliveries, missing
observations, duplicates, delivery times and recovery. Explain whether multicast
is needed on the HaLow inter-node path or suffices on each client LAN. The
fan-out gateway retains local multicast, so its success only addresses the
inter-node requirement. Cite the measured workflows behind the decision. Mark
incomplete and materially different runs as inconclusive and record what must
be repeated.

Record the operator and reviewer sign-off with the run references in the
restricted field record. Publish synthetic labels and aggregate measurements
only. Record this result as transport feasibility. Any later private deployment
requires endpoint protection and sender authentication as specified in the
approved scope.
