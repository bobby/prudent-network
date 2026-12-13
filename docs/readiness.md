# Prudent readiness and evidence

Prudent is pre-release. The trusted-community pilot is still scoped by the
[pilot scope ADR](../decisions/ADR-0085-trusted-community-pilot-scope.md)
and [Milestone 1](https://github.com/bobby/prudent-network/milestone/1).
This assessment distinguishes library support, daemon integration, upstream
enforcement, independent verification and field acceptance. The descriptions
below apply to this checkout. Pending integration work is tracked in the
[delivery issue](https://github.com/bobby/prudent-network/issues/81).

| Surface | Available evidence | Required before relying on it in the pilot |
| --- | --- | --- |
| Credential encoding and cryptography | Rust implements bounded dCBOR, standard COSE signing with a Prudent application profile, and shared identity and addressing primitives. The Rust conformance suite checks locked artifacts and independent primitive oracles. | Complete independent semantics and byte equality for every retained wire type before v1 freeze. See [Go coverage](../crates/reference-impl-go/README.md) and [#74](https://github.com/bobby/prudent-network/issues/74). |
| Independent conformance | The Go peer in current main exercises bounded COSE, signed credentials, member and federation decisions, content receipts, Site root transition proofs, retained status, logged status mutations and authenticated C2SP checkpoints. The live TLS witness exercises both Rust and Go peers against the pinned mutual authentication profile. [Membership](https://github.com/bobby/prudent-network/pull/220) · [Logged status changes](https://github.com/bobby/prudent-network/pull/250) | Prove every retained protocol contract with reciprocal positive/negative vectors and independent standards checks before v1 freeze. See the [Go coverage inventory](../crates/reference-impl-go/README.md), [Conformance workflow](../.github/workflows/conformance.yml), and [#74](https://github.com/bobby/prudent-network/issues/74). |
| Admission, enrollment and federation | Rust exercises the verifier, issuance, local disaster issuance and federation with prepared credentials, trusted sources and controlled time. Cross-Site links carry their own scope, status and receipt checks. Multi-hop trust requires explicit Group authorization. | Deployment evidence for enrollment and recovery, issuer governance, source completeness, root/key rotation, prolonged partition and reconciliation. See [#62](https://github.com/bobby/prudent-network/issues/62), [#63](https://github.com/bobby/prudent-network/issues/63) and [#80](https://github.com/bobby/prudent-network/issues/80). |
| Native mesh daemon and admission | The daemon can authenticate independently provisioned trust inputs, admit peers over real QUIC, persist status and checkpoint observations, and evict sessions on confirmed revocation or expiry. Configured HTTPS status and scheduled authenticated checkpoint refresh supplement file-backed provisioning. IPv6 packet tests cover memory TUNs and real Linux kernel TUNs. Synthetic SimpleX drills exercise direct mesh members and clients behind gateways. [Status source](../decisions/ADR-0118-daemon-https-status-source.md) · [Checkpoint refresh](../decisions/ADR-0125-scheduled-checkpoint-refresh.md) | Measure effective denial and recovery on the selected topology. Review host time and restore assumptions, publisher and log operations, and stable-root partition heal if the native mesh is retained. See [#14](https://github.com/bobby/prudent-network/issues/14), [#7](https://github.com/bobby/prudent-network/issues/7) and [#78](https://github.com/bobby/prudent-network/issues/78). |
| Adjacent-link authentication and privacy | Native QUIC requires mutual ML-DSA-44 live proofs, hybrid identity delegation and the hybrid X25519MLKEM768 key agreement. Relay processes can read forwarded IPv6 payloads. Admission and relay eligibility are separate from conversation participation. | Independent authentication review, per-consumer algorithm profiles and application end-to-end protection. See [#65](https://github.com/bobby/prudent-network/issues/65), [#77](https://github.com/bobby/prudent-network/issues/77), [#79](https://github.com/bobby/prudent-network/issues/79) and [#64](https://github.com/bobby/prudent-network/issues/64). |
| Upstream adapters | The isolated Nebula drill follows a signed issuer decision through publisher and receiving systems to live denial with overlapping certificates. Nebula manifests, Yggdrasil peering lists, MeshCore group-key delivery artifacts and Tor authorization files are implemented as experimental integrations. Their enforcement boundaries and known gaps differ. | Exercise the pinned upstream consumer and its real apply path. Verify effective access denial with retained credentials, sustained denial for existing sessions and permitted traffic for a retained control. See [consumer enforcement contracts](consumer-enforcement.md), [#71](https://github.com/bobby/prudent-network/issues/71) and [#72](https://github.com/bobby/prudent-network/issues/72). |
| L2 edge deployment | Prudent L2 has pairwise and group datapaths and a daemon. The client-behind-node resolver has software coverage. Stock bench operation uses a static roster. The live membership feed remains in PR #56. | If selected, exercise live membership and generation handling, and verify the TT resolver and unicast/rekey behavior on actual hardware. See [#49](https://github.com/bobby/prudent-network/issues/49), [#50](https://github.com/bobby/prudent-network/issues/50), [PR #56](https://github.com/bobby/prudent-network/pull/56), [#58](https://github.com/bobby/prudent-network/issues/58) and [#30](https://github.com/bobby/prudent-network/issues/30). |
| Application and client usability | The mesh group channel has library and wire tests. The selected SimpleX candidate has synthetic plain LAN, Nebula and native trials for direct messaging and file transfer. All three trials exercise group removal. The Nebula trial includes removal while the member’s LAN link is down and checks delivery after reconnection. Representative phone/tablet workflows remain part of field acceptance. | Demonstrate human/device attestation, current correspondent keys, participant-only access to content, lost-device recovery and operation over local links during internet loss. See [#60](https://github.com/bobby/prudent-network/issues/60), [#61](https://github.com/bobby/prudent-network/issues/61), [#73](https://github.com/bobby/prudent-network/issues/73) and [#78](https://github.com/bobby/prudent-network/issues/78). |
| Audit and field evidence | The CI dependency policy checks the resolved graph. The repository records scoped advisory dispositions and provides the independent review brief and field runbook. | Obtain independent review and retest on the pinned candidate. Complete the witnessed two-Site trial with representative devices, local power and connectivity, and the selected hardware cases. [Dependency policy](../security/README.md) · [Review brief](independent-pilot-review.md) · [Field acceptance](pilot-field-acceptance.md) |

The selected messaging stack is Prudent Admission with self-managed Nebula and
self-hosted SimpleX. Plain LAN is the control and native Mesh is a lab
comparison. The lab observations cover group separation, same-name sender
attribution and queued file withdrawal. Physical devices and independent
operator observations remain the field checks.
[Approved scope](../decisions/ADR-0085-trusted-community-pilot-scope.md)
· [SimpleX and Nebula lab](../dev/federation-testbed/README.md)
· [Group separation #226](https://github.com/bobby/prudent-network/pull/226)
· [Sender attribution #227](https://github.com/bobby/prudent-network/pull/227)
· [Queued files #229](https://github.com/bobby/prudent-network/pull/229)

## Mobile enrollment candidate

- The approved Site enrollment service supports an in-person witness and
  logged device credential. The stock Linux Nebula drill issued the
  certificate for the separately authorized host key, observed permitted
  traffic, and verified withdrawal on the receiving side. These tests use
  synthetic members and pinned upstream Nebula binaries.
  [Site issuer](https://github.com/bobby/prudent-network/pull/281) · [Nebula enrollment drill](https://github.com/bobby/prudent-network/pull/283)
- The hosted iPhoneOS build produced the ARM64 executable. The iOS simulator
  verified first creation, duplicate rejection, both signing operations,
  continuity after a process restart, and rejection of damaged Keychain
  state. Device signing and stock Mobile Nebula certificate installation
  still require the field exercise.
  [iPhoneOS build](https://github.com/bobby/prudent-network/actions/runs/49085158424/job/150988795323) · [Simulator run](https://github.com/bobby/prudent-network/actions/runs/49085153031)
- Android hosted builds verified both signed test APKs. The x86-64 APK
  passed the three storage and signing phases on an offline Android 9 VM.
  ARM64 execution, enrollment with stock Mobile Nebula, and effective
  withdrawal on phones remain field work.
  [Android evidence](https://github.com/bobby/prudent-network/pull/287) · [Mobile acceptance](https://github.com/bobby/prudent-network/issues/263)

## Reproduce the software evidence

Run from the repository root with its pinned Rust toolchain and the Go toolchain
in the Go module. The commands below exercise the named components.

```sh
cargo test -p prudent-conformance --all-features
cargo test -p prudent-admission --all-features --test verifier_e2e --test federation_revocation_e2e --test disaster_e2e
cargo test -p prudent-mesh --all-features --test tls_authentication --test runtime_admission_e2e --test runtime_bootstrap_loop
cargo test -p prudent-mesh --all-features --test group_on_the_wire
cargo test -p prudent-l2 --all-features --test e2e_memory --test multinode_datapath
(cd crates/reference-impl-go && go test ./... -count=1 -race)
```

The [federation testbed](../dev/federation-testbed/README.md) measures synthetic
status observation. A real enforcement record adds the issuer decision time,
receiver applied version and effective traffic denial for each expected receiver.
The [CI workflows](../.github/workflows/README.md) describe full software gates
and when they run.

## Field acceptance

The [two-Site pilot issue](https://github.com/bobby/prudent-network/issues/78)
records the required application, device, outage, recovery and operator
evidence. Both Site operators can use the [field acceptance record](pilot-field-acceptance.md)
to capture it for the approved deployment. The [independent review issue](https://github.com/bobby/prudent-network/issues/77)
records the review and retest gate. The [review brief](independent-pilot-review.md) ties the selected scope to
the implementation, lab commands and required independent evidence. Until those and the selected-path gates
are satisfied, use synthetic identities and non-sensitive traffic.
