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

| Configuration and phase | Event and sender labels | Expected recipient | App result | Elapsed time and duplicate count | Restricted evidence |
| --- | --- | --- | --- | --- | --- |
| — | — | — | Delivered / failed / missing | — | — |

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
