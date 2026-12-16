# Consumer admission and revocation contracts

ADR-0104; milestone issues #71, #72, #76 and #78. Source audit: 2026-12-11,
on the branch containing ADR-0103. This describes the current implementation
and the evidence required before a consumer can carry the trusted-community
pilot. All adapter deployments remain **experimental** until their real apply
and traffic-denial contract is demonstrated. Selecting the first consumer and
devices remains #60; this document neither selects nor retires a data plane.

The [consumer cryptographic profiles](consumer-cryptography.md) document
key agreement, authentication, forward secrecy and recovery for these paths.

## What a successful operation establishes

1. **Verification:** a credential/path has passed the verifier's signature,
   authority, status and time checks for the requested operation.
2. **Observation:** a poller has observed a change in the source available to it.
3. **Projection:** an agent has produced the intended configuration/key artifact.
4. **Application:** every relevant enforcement point has activated that exact
   version and acknowledged it through a verified apply mechanism.
5. **Enforcement:** an unauthorized client retaining its old credentials/keys
   cannot perform the specified operation; existing-session behavior also matches
   the declared policy.

Each step needs its own evidence. `Agent::apply_state` generally ends at step 3;
its name does not establish upstream application. `MemberView` and `AgentState`
are projection inputs, not self-authenticating credentials. Poller registration
does not run full VC/path verification: its caller must authenticate enrollment,
scope and key binding. The synthetic testbed deliberately supplies mock views
and an in-memory status provider. It does not exercise federated enrollment.

## Admission, identity and confidentiality

| Consumer | Admission boundary and projected identity | Application authorization | Session/payload encryption boundary |
|---|---|---|---|
| Nebula | The witnessed enrollment command emits a deployment-scoped certificate name and the separately authorized X25519 host key. The protected enrollment record retains the full four-key thumbprint. A deployer must bind the actual signed certificate and all its fingerprints to that view. A name string alone is insufficient. | Nebula groups require actual receiver firewall policy. The adapter emits groups, not firewall enforcement or application login. Clients behind a router still need application identity. | Nebula owns its host tunnel protocol. A hybrid Prudent credential does not upgrade its handshake or protect data after a recipient decrypts it. |
| Yggdrasil | Agent projects `mesh.peer` members' Ed25519 keys into `allowed-peers.json`. Deployment must preserve that identity/key mapping in the actual node configuration. | Incoming peering restrictions do not authorize services or traffic arriving through another peer. The current adapter supplies neither an endpoint IPv6 firewall nor per-service member authentication. | Yggdrasil owns its node-session encryption; applications behind a node inherit that node's termination boundary. Full per-consumer PQ claims require #79. |
| MeshCore group adapter | `lora.member` controls recipients of per-member ML-KEM-768 encrypted PSK envelopes, signed by the issuing Site's Ed25519 key. This is a distribution artifact, not proof of radio provisioning. Reticulum has no separately demonstrated native adapter profile here. | Possession of a group PSK establishes group access, not an individually attested application sender. Any current member can share it. | The adapter protects PSK delivery; the downstream radio protocol owns payload encryption. It does not make that segment post-quantum secure. |
| Tor v3 | `service.client` selects the VC's X25519 key for `authorized_clients/<thumbprint>.auth`. Clients need the corresponding private key. This does not generate a new identity credential or independently validate a federation path. | Onion descriptor client authorization gates access to the service; application roles and human/device identity require separate checks. | Tor owns onion circuits and service authentication. The agent does not change Tor's algorithms or assert a PQ session. Application E2E remains necessary when the service operator must not read content. |
| Prudent Mesh | Admission-gated QUIC peer presentation verifies a `mesh.peer` credential/path and identity/address binding. Open TOFU mode does not establish community membership. TLS requires standard mutual ML-DSA-44 live proofs and hybrid COSE identity delegation (ADR-0109); independent review remains #65/#77. | `mesh.peer` permits the peer role, not every application operation. A forwarded client's identity is separate. | QUIC encrypts adjacent links. Relays decrypt forwarded IPv6 payloads; application E2E (#64/#73) is required for privacy from relays/administrators. |
| Prudent L2 | `agent-l2-shim` gates `mesh.l2e2e` key state; the data plane relies on the member directory's MAC/key binding. Current daemon wiring on this baseline uses static bench membership. The live-feed PR #56 is separate and must be reconciled, not assumed merged. | Pairwise node identity does not attest a device behind that node. Group-key possession authenticates membership, not the multicast sender named inside a frame. | Pairwise hybrid-KEM/AEAD unicast terminates at the participating nodes. Group traffic is readable/forgeable by current key holders; batman-adv remains a separate routing substrate. |

Implementation anchors: [common state](../crates/prudent-admission/src/agents/common/mod.rs),
[poller](../crates/prudent-admission/src/agents/common/poller.rs),
[Nebula](../crates/prudent-admission/src/agents/nebula/mod.rs),
[Yggdrasil](../crates/prudent-admission/src/agents/yggdrasil/mod.rs),
[MeshCore](../crates/prudent-admission/src/agents/meshcore/mod.rs),
[Tor](../crates/prudent-admission/src/agents/tor/mod.rs),
[mesh peer gate](../crates/prudent-mesh/src/trust/vc_present.rs),
[L2 daemon](../crates/prudent-l2/src/daemon/datapath.rs).

## Revocation, sessions and stale state

The [isolated Nebula receiver probe](../dev/federation-testbed/README.md#run-the-isolated-nebula-receiver-probe)
exercises upstream Linux traffic with a blocklist built by the local issuance
inventory. The local applier preserves operator denies and records a reload
acknowledgement or a pending target. A completed reload can precede the end
of established traffic. Measure actual application denial and retain separate
apply and teardown timestamps. A fleet acknowledgement check compares each
expected receiver with the authenticated publication and reports incomplete
coverage. The Linux drill exercises protected startup, restart after restoring
older managed configuration, and publisher-link loss. Production fleet
distribution and representative mobile enforcement remain #71 work.
[Receiver acknowledgement check](../dev/federation-testbed/README.md#check-a-complete-set-of-nebula-receiver-acknowledgements)

| Consumer | New-access denial that must be demonstrated | Existing-session behavior that must be demonstrated | Current gap and failure/restart posture |
|---|---|---|---|
| Nebula | Block **every** still-valid issued certificate fingerprint at every relevant receiver. Cover renewal, overlapping CAs and reissuance. Deleting a CA-side file leaves a retained certificate usable. | Verify tunnel teardown and application-traffic denial after activating the blocklist; explicitly configure invalid/expired-session handling. | The stock v1.12.0 lab measures acknowledgement, fresh denial and established-session denial at both Linux receivers. It covers renewal across CAs, failed reload, delayed receipt and restore. An isolated receiver continues accepting traffic until its update takes effect. Site-specific deployment and mobile behavior remain field requirements under #78 and #263. |
| Yggdrasil | Confirm listener/auto-peering rules and endpoint/service denial through both direct and transit paths. Empty `AllowedPublicKeys` does not mean deny all. | Confirm how the pinned binary treats existing peerings and sessions on reconfiguration; independently enforce service access. | Emitted JSON does not configure or acknowledge the running daemon. Keeping old config retains old permissions. A shared group password, where supported upstream, is not projected by this agent and is not individual revocation. |
| MeshCore group adapter | Deliver and activate a replacement PSK at all retained receivers; a removed recipient must not obtain the new key. Test old-key traffic and delayed/offline recipients. | Define the old/new-key overlap and prove the selected cutoff with the actual radio implementation. Already received plaintext cannot be revoked. | Local envelope files do not establish key delivery/activation. Group secrets can be shared by insiders. Agent rotation state is in memory; filesystem errors/restart and mixed-key partitions need a recovery protocol. |
| Tor v3 | Apply the changed authorization set and test a client retaining its former key/descriptor material. **Zero members must remain private**; removing the last `.auth` file is not a deny-all control. | Pin and test restart/reload semantics, descriptor caching and existing circuits/application sessions. Do not promise immediate eviction from a successful unlink. | The agent does file writes/unlinks, not Tor lifecycle/traffic checks. Previous emitted-client tracking is volatile, so restart can leave stale files. An empty or wholly invalid authorization directory can expose the onion service; a tested deny-all strategy is a pilot blocker. |
| Prudent Mesh | Current VC/status evidence is required at peer admission, including final time checks. A cached RAC is liveness evidence, not a replacement capability grant or override of local revocation. | A successful member-status poll retires the checked live QUIC connection (ADR-0114). Native tests exercise bidirectional IPv6 denial after a signed file update and connection replacement during polling. The original verified deadline independently ends a session even when status polling fails or is absent (ADR-0115). ADR-0116 rechecks every retained reference. Native tests cover each trust link and the Group with a still-valid member credential. Delta withdrawal is covered at the common poller boundary. | An unavailable bucket leaves the existing session subject to its captured deadline. Confirmed withdrawals through other buckets still apply (ADR-0117). Session renewal and trusted-time policy remain separate requirements. Authoritative source completeness (#14), full path renewal and policy-driven withdrawal remain #80/#72. |
| Prudent L2 | Atomically update the live directory, remove pairwise SAs and distribute a new group epoch. Prove old keys/frames fail while retained peers continue communicating. | Exercise replay windows, in-flight frames, rekey-under-partition, distributor restart/handover and eventual recovery. | Static bench membership cannot provide live revocation. Live feed (#50/#56), persisted generation (#58) and hardware gates (#30/#49) remain requirements; group insider forgery is an explicit boundary. |

ADR-0112's native regression covers a narrower mesh enforcement contract:
after a real replacement credential removes gateway/federation permissions and
the routing actor applies its role decision, memory-TUN probes through the
production QUIC forwarding loop must deny that role's packets while retaining
allowed roles and member traffic. Re-grants require a received signed claim
before stripped cache state returns. Physical-device and application-level enforcement require separate evidence.

Nominal signed status expiry and durable observed revocations are implemented
by ADR-0101/0102; ADR-0103 checks captured validity after blocking work. These
do not force downstream consumers to stop using old configuration. Source failure,
uncertain time and partitions need operation-specific authorization/withdrawal
policy (#63/#80/#57); no universal "freeze last good means secure" claim applies.

Upstream references checked 2026-12-11:

- [Nebula PKI](https://nebula.defined.net/docs/config/pki/): receiver-local
  certificate-fingerprint blocklists must reach all hosts. Blocklisted tunnels
  are torn down; `disconnect_invalid` also concerns expired/invalid certificates.
  Pin a release and test its actual reload/error behavior.
- [Yggdrasil configuration](https://yggdrasil-network.github.io/configurationref.html):
  `AllowedPublicKeys` filters incoming peerings, with no service firewall guarantee.
  An empty list permits peerings according to listener/discovery settings.
  Newer upstream `GroupPassword` is a distinct shared-secret session control.
- [Tor client authorization](https://community.torproject.org/onion-services/advanced/client-auth/):
  authorization is enabled only when a valid client file is loaded. The guide
  documents restart for removal; do not assume SIGHUP alone establishes revocation.

## Required enforcement evidence

The selected consumer's fixture must use its pinned upstream binary, production
Prudent verifier/poller/agent and actual apply path. Start with successful
application traffic from both the subject to be removed and a retained control.
Keep the removed subject's issued certificate/key and established session.
Revoke the relevant authority, then probe new connections and the pre-existing
flow at every receiver. Retained-control traffic must still work. For routed
consumers, include a third node and client behind a router; direct-peering denial
cannot stand in for transit/service denial.

Record decision time, observation, projected version, each receiver's confirmed
applied version and first sustained effective denial. A missing receiver or
acknowledgement remains missing and fails completeness; never omit it from a
latency percentile. Report both new-access and existing-session deadlines.
Repeat with renewal/overlap, multiple authorities, restart, delayed/failed apply,
stale source, clock problems, outage and recovery. Apply errors need a dedicated
failure signal and last-confirmed version, not an inferred counter difference.
Do not call an artifact timestamp an enforcement acknowledgement.

This requires no communication surveillance. Use synthetic identities and
controlled probe traffic. Production metrics should expose aggregate health and
apply versions without member names, peer graphs or a per-member activity log
(#61). Any necessary certificate-fingerprint inventory is protected authorization
state, not an authentication-history journal.

## Nebula measurement evidence

The [signed Nebula test](../crates/prudent-mesh/tests/nebula_withdrawals_cli.rs)
asserts results from both expected Linux receivers. Its monotonic observation
window starts before requesting the issuer withdrawal and ends when the issuer
returns its projected state. The issuance decision occurred within that
interval. The report measures acknowledgement, the first observed termination
of each established TCP session, and fresh denial with both overlapping
certificates through TCP and UDP over both IPv4 and IPv6. Each UDP probe
uses a fresh 16-byte marker. The service records it before replying. The drill
compares the ordered service receipts with the markers echoed to clients at
each address. An unmatched delivery, including a lost reply, invalidates the
run. Fresh-denial timing covers completion of the probes at that receiver.
The millisecond values are
observation bounds for the synthetic run. The test also requires retained
traffic, detects a missing receipt, and repeats denial after receiver restart.
One receiver has to regain its publisher link before applying the current
publication.

For the selected pilot, operate the receiver through signed publication and
apply, and measure traffic as described in the
[operator runbook](pilot-operator-runbook.md#exercise-issuance-and-publication).
Use the host-local [Nebula PKI semantics](https://nebula.defined.net/docs/config/pki/#pkiblocklist)
when reviewing the reload result. The source and receiver report document when
a successful reload was observed. Packet outcomes establish effective denial.

## What the current testbed measures

The [federation testbed](../dev/federation-testbed/README.md) reads synthetic
poller observations, with explicit expected Sites and complete event/Site
accounting. Its report always says `enforcement: not_measured`, including on an
observation pass. Agent errors are counted separately; successful observation
does not prove projection success. JSON emission, upstream CLI parsing and
loopback connectivity are useful checks with different coverage, never a
substitute for the enforcement fixture above. Existing historical smoke
artifacts retain their original bytes and have not been re-attested.
