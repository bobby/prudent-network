# Consumer cryptographic profiles

This inventory describes what the current implementation provides and which
properties depend on outside software or still require deployment evidence.
The proposed pilot requirements are in
[ADR-0146](../decisions/ADR-0146-consumer-crypto-profiles.md).
The [consumer enforcement contract](consumer-enforcement.md) covers apply,
withdrawal and session outcomes.

- **Passive PQ confidentiality** concerns someone recording traffic now and
  later gaining the ability to break classical public-key algorithms.
- **Active PQ authentication** concerns an attacker already able to forge or
  break the classical component during a session or an authority update.
  Evaluate all positive authorization inputs the receiver depends on.
- **Forward secrecy** concerns later key compromise and previously recorded
  sessions. State which long-term, ephemeral or epoch secrets are exposed.
- **Post-compromise recovery** concerns future access after compromise stops.
  A key update that depends only on already exposed state cannot supply recovery.

## Confidentiality and live authentication

| Path | Key agreement, live authentication and content boundary | Passive PQ confidentiality and active PQ authentication | Forward secrecy and post-compromise recovery |
| --- | --- | --- | --- |
| Prudent Mesh native QUIC | TLS 1.3, X25519MLKEM768-only, standard mutual ML-DSA-44 using a dedicated TLS key authorized by a hybrid COSE delegation. Bulk protection is the negotiated TLS 1.3 suite. A relay terminates each of its adjacent links. | Hybrid key establishment addresses passive collection of link traffic. Active link-key authentication relies on ML-DSA-44. Membership also depends on classical-only controls listed below. Application traffic that must remain private from relays needs endpoint encryption. | Fresh handshakes with ephemeral secrets and no resumption or 0-RTT support forward secrecy against later long-term-key exposure, assuming the ephemeral secrets are gone. After compromise, withdraw the affected identity or delegation, replace keys and reconnect. No automatic recovery of a compromised admitted endpoint. [Native TLS contract](tls-key-delegation.md) · [TLS hybrid groups](https://www.rfc-editor.org/rfc/rfc10024.html) · [TLS 1.3 security properties](https://www.rfc-editor.org/rfc/rfc8446.html#appendix-E.1) |
| Prudent Mesh MLS group channel | Private-use suite `0xF044`, hybrid X25519/ML-KEM-768 and Ed25519/ML-DSA-44 with ChaCha20-Poly1305. MLS authenticates group messages and their outer metadata. The MLS leaf has a separately generated signing key and a Basic Credential label. | A hybrid MLS provider protects the experimental channel. The current Basic Credential label does not establish who authorized the MLS key for the named device. An application profile must bind and verify it. Interoperable active PQ authentication and deployment evidence are open. | MLS provides forward secrecy with secret erasure and recovery after a suitable fresh update from uncompromised state. The selected client must demonstrate those properties, membership removal, and handling of old/forked epochs. [MLS client](../crates/prudent-mesh/src/group/session.rs) · [Group channel](../crates/prudent-mesh/src/group/channel.rs) · [RFC 9420 §16.6](https://www.rfc-editor.org/rfc/rfc9420.html#section-16.6) |
| Prudent L2 unicast | Hybrid-signed, group-bound pairwise control. Encapsulation to fresh initiator and static member hybrid KEM keys feeds the SA, which protects Ethernet payloads with ChaCha20-Poly1305 between participating nodes. Current stock daemon membership is static bench provisioning. | Hybrid encapsulation can address passive collection of this node-to-node path. Hybrid control authenticates configured device keys. Active human or live membership authentication, including devices behind a bridge, remains unproven. | Pairwise protection against later static-key exposure relies on a fresh ephemeral contribution and safe cleanup. Restore/rekey, old-SA withdrawal and authenticated live feed are deployment requirements. [Pairwise messages](../crates/prudent-core/src/l2/pairwise.rs) · [L2 architecture](../decisions/ADR-0084-prudent-l2.md) |
| Prudent L2 group | A hybrid-signed epoch update wraps a shared DEK to each member's static hybrid KEM key. ChaCha20-Poly1305 protects group Ethernet payloads between group members. Any current DEK holder can produce group traffic. | Wrapping with hybrid KEM protects DEK delivery against passive classical breaks under its algorithm assumptions. It establishes no individual multicast sender guarantee. | Later disclosure of a recipient's static decapsulation key can expose recorded epoch wraps for that recipient. Recovery needs a fresh epoch, removal of affected recipients, and withdrawal of old authority. Shared DEK retention bounds what a current endpoint compromise exposes. [Epoch envelope](../crates/prudent-core/src/l2/epoch_envelope.rs) · [L2 architecture](../decisions/ADR-0084-prudent-l2.md) |
| Nebula | The [pilot enrollment command](#nebula-host-keys-on-the-selected-pilot-path) projects a separately authorized X25519 host key into the certificate manifest. The classical Nebula profile uses Noise IX with certificate authentication and fresh tunnel secrets. The operator's pinned Nebula build supplies the tunnel cipher and downstream host policy. | The current adapter does not negotiate a PQ tunnel or provide active PQ live authentication. Withdrawal snapshots use hybrid COSE. Their HTTPS transport authenticates the configured X.509 chain and receiver client certificate. Tunnel and HTTPS negotiation have their own guarantees. | Classical ephemeral agreement protects past tunnel data against later disclosure of static keys under the classical assumptions. Verify expired and revoked tunnel handling, rotate compromised keys and reestablish sessions. [Adapter manifest](../crates/prudent-admission/src/agents/nebula/manifest.rs) · [Nebula handshake](https://www.defined.net/docs/glossary/handshake/) |
| Yggdrasil | The adapter projects Ed25519 public keys into the incoming peering allowlist. Yggdrasil establishes its own encrypted node sessions, separate from Prudent Admission and an application's clients. | This adapter installs no PQ session profile. A peering allowlist does not authenticate a correspondent at an application endpoint. | Upstream rotates session keys. A pinned deployment must record key and state-erasure behavior before making forward-secrecy or recovery claims. [Adapter](../crates/prudent-admission/src/agents/yggdrasil/mod.rs) · [Yggdrasil end-to-end encryption](https://yggdrasil-network.github.io/faq.html) · [Yggdrasil session changes](https://github.com/yggdrasil-network/yggdrasil-go/blob/develop/CHANGELOG.md) |
| Tor v3 onion service | The adapter writes the X25519 descriptor authorization public key. Tor's service handshake and anonymous circuits use their own ntor-family keys. User data terminates at the onion service and application client. | Classic Tor operation provides neither a Prudent PQ session nor an independently attested end user. Descriptor access control and application membership are separate. | Tor's service handshake derives forward-secure data keys under classical assumptions, and some introduction data has different protection. Verify descriptor/key withdrawal, retained circuits and application recovery on the pinned deployment. [Client authorization](https://spec.torproject.org/rend-spec/protocol-overview.html) · [Tor introduction and rendezvous](https://spec.torproject.org/rend-spec/introduction-protocol.html) |
| MeshCore group adapter | The issuer signs each ML-KEM-768 PSK delivery envelope with Ed25519. The radio's group mode owns payload and shared-secret behavior. Prudent does not demonstrate activation on radio firmware. | ML-KEM protects only the delivery wrapper against passive classical breaks. The issuer signature is classical. A shared group key establishes neither PQ session protection nor individual sender authenticity. | A recorded wrapper can be opened after recipient decapsulation-key compromise. Recovery needs a fresh PSK, confirmed installation and a demonstrated old-key cutoff. [Adapter crypto](../crates/prudent-admission/src/agents/meshcore/crypto.rs) · [MeshCore packet format](https://github.com/meshcore-dev/MeshCore/blob/main/docs/packet_format.md) |
| Reticulum | The shared-PSK tooling is adjacent to this deployment option. There is no separately demonstrated Prudent Reticulum session or apply profile. | No Prudent claim for this path until the protocol, configuration and consumers are selected and verified. | Pin the firmware/client profile and verify key lifecycle and real withdrawal before recording these properties. [Consumer enforcement contract](consumer-enforcement.md) |

## Nebula host keys on the selected pilot path

The endpoint generates its own Nebula host key. The admitted device signs
the host public key with Ed25519 and ML-DSA-44. The [issuer](../crates/prudent-mesh/src/daemon/trust_anchors.rs)
checks the witnessed device, deployment, hybrid authorization and current
membership. The [command](../crates/prudent-mesh/src/bin/prudent-meshd.rs)
passes the verified key to `manifest_for_host_key`. The generic adapter's
`manifest_for` uses the member X25519 key and is outside this pilot profile.

The [Rust and Go tests](../spec/vectors/nebula-host-key/README.md) check
the same authorization bytes and reject a zero host key or the member
X25519 key even with valid signatures. Distinct key bytes alone cannot
establish how the endpoint generated or stored its private key. Nebula
checks possession during the classical handshake. Hybrid authorization
does not upgrade that handshake or identify a SimpleX correspondent.

On rotation, [retire the old host key](../decisions/ADR-0159-nebula-host-key-authorization.md)
and check receiver enforcement for every affected certificate. If the
device is lost, withdraw all its host keys. A new certificate alone
leaves earlier certificates usable until withdrawal or expiry.

## SimpleX on the selected pilot path

The pilot uses direct chats and private groups on self-hosted SMP and XFTP.
The Linux drill pins the Chat asset from release v7.1.7 and the relay
assets from SimpleXMQ v6.5.0 by SHA-256. The pinned Chat executable reports
`v7.1.6.0`, and both relay binaries report `v6.5.0.17 / ba6af65`.
Record the release tag, artifact hash and executable version separately on
each device. The release tag and this Linux run establish no mobile result.
[Scope decision](../decisions/ADR-0085-trusted-community-pilot-scope.md)
· [Client release](https://github.com/simplex-chat/simplex-chat/releases/tag/v7.1.7)
· [Relay release](https://github.com/simplex-chat/simplexmq/releases/tag/v6.5.0)
· [Lab pins](../dev/federation-testbed/scripts/simplex_lab.py)

| Application surface | Confidentiality and authentication | Forward secrecy, recovery and evidence |
| --- | --- | --- |
| Direct chat | The SimpleX agents establish endpoint encryption. The pinned client's ratchet supports a Streamlined NTRU Prime KEM contribution. The test sends text in both directions and reads the active send and receive state on both clients. A capability flag alone cannot establish the profile in use. Participants bind the application connection to the witnessed device by comparing its code through an independent channel. The reported ratchet state establishes no active-PQ identity or admission claim. | Ratchet guarantees depend on the active exchange, which secrets were compromised and which old state the clients erased. The test observes post-exchange connection state and does not use it to classify earlier traffic or prove post-compromise recovery. Reverify a new device's contact through the witnessed procedure. [Pinned state interpretation](https://github.com/simplex-chat/simplex-chat/blob/v7.1.7/src/Simplex/Chat/Types.hs) · [Client agent pin](https://github.com/simplex-chat/simplex-chat/blob/v7.1.7/cabal.project) · [Pinned ratchet implementation](https://github.com/simplex-chat/simplexmq/blob/30d3edf0e272c2da0af64f83dce9b7d53a5f1eb2/src/Simplex/Messaging/Crypto/Ratchet.hs) |
| Private group | The selected mode uses private groups with member connections. Group membership and introducing/forwarding members affect the trust boundary. Verify each intended group correspondent on the endpoint. The lab samples the active ratchet state on both sides of one private-group pair after two-way delivery. Group-wide PQ operation and active-PQ sender authentication have no field evidence. Channels fall outside this profile because their relay role can read messages. | Test group role enforcement, removal, queued delivery and re-verification after device recovery separately from network access. An endpoint that received content may keep it. Group recovery depends on removing the old member and verifying the fresh member connections. [Pinned group protocol](https://github.com/simplex-chat/simplex-chat/blob/v7.1.7/docs/protocol/simplex-chat.md#group-sub-protocol) · [Pinned privacy guide](https://github.com/simplex-chat/simplex-chat/blob/v7.1.7/docs/guide/privacy-security.md#end-to-end-encryption) |
| Files over XFTP | The sender encrypts file content with a separate random symmetric key and sends the description containing that key inside the application conversation. XFTP uses its own transport and command authentication. A Nebula certificate or a relay transport setting supplies no guarantee about protection of the file description. | A party retaining the file key or previously downloaded plaintext can keep access to that content. Treat later disclosure of the description or local file state as exposure of the file. The lab compares the recovered bytes and checks synthetic relay storage. It does not infer confidentiality of prior files from the current chat ratchet state. [Pinned XFTP protocol](https://github.com/simplex-chat/simplexmq/blob/v6.5.0/protocol/xftp.md) · [Pinned file-description transport](https://github.com/simplex-chat/simplex-chat/blob/v7.1.7/docs/protocol/simplex-chat.md) |

In the pinned Linux run, both direct-chat endpoints reported the PQ ratchet
active for send and receive before and after client and relay restart. The
sampled private-group pair omitted both directional flags at both endpoints
in both phases. Both endpoints reported `pqSupport=false`. The lab records
that capability separately and labels the active state `unreported` whenever
any direction is missing or null. It reserves `mixed` for four reported
directions that disagree. Only four explicit false values establish that
both directions were disabled at both endpoints.
Treat the direct-chat and group observations as separate fields in each
device's field evidence.

For a client, relay or suite update, record which supported versions
actually connect, what the endpoints report after both directions deliver,
what profile is visible after restart, and how mixed versions fail. The
selected scope permits a synthetic test of this app profile. Independent
review and both Site approvals determine which guarantees a deployment can
claim.
[Field artifact verification](pilot-field-acceptance.md#verify-the-deployed-artifacts)
[SimpleX field ratchet observations](pilot-field-acceptance.md#verify-the-simplex-ratchet-observations)
[Scope decision](../decisions/ADR-0085-trusted-community-pilot-scope.md)
· [Independent review](independent-pilot-review.md)

## Authorization, time and update dependencies

| Authority path | Current evidence and assumptions | Required proof for the proposed active-PQ pilot |
| --- | --- | --- |
| Member and federation claims | Hybrid COSE checks the signed membership, path and reference content. Native verifier checks status and the required inclusion receipt. TLS TOFU only establishes peer-key continuity. | Verify both signature legs, exact issuer/path/audience, effective capability ceiling, current status, and the actual recipient or application key. Exercise source failure and restored/forked state. [Scoped identity contract](scoped-identity-wire.md) |
| Status buckets, mutations and snapshots | The deployed bucket profile is Ed25519, with signed validity of at most 24 hours. Histories bind publisher and reference and retain observed withdrawals. The native poller can enforce retained withdrawals after signed expiry. | Require hybrid-authenticated positive status and generation continuity for active-PQ grants. A time cap limits accepted staleness and cannot repair a forgeable publisher signature. Classically signed hints may prompt a refresh or local denial. [Status history](status-history.md) |
| Transparent issuance and checkpoints | Private receipts bind the complete credential. The stock checkpoint verifier pins an Ed25519 C2SP log key, and the history verifies consistency under that pin. TLS protects the transport according to its own negotiated profile. | Bind the exact log identity, checkpoint root/tree size and validity with independently trusted PQ authority before counting the checkpoint for a positive active-PQ decision. A forged note cannot create a hybrid member signature, but can defeat an intended log-inclusion requirement. Treat suppression and split-view detection separately. [Note profile](https://c2sp.org/signed-note@v1.1.0) · [Checkpoint verifier](../crates/prudent-admission/src/transparency/proof.rs) |
| RAC | Site challenge and RAC signatures, plus raw member proof, are Ed25519. The challenge, member proof and RAC require the configured Admission audience. The proof also binds the challenge and pinned Site key. A relying party first authenticates full membership and checks retained state. | Keep classical RAC as optional liveness evidence under the ordinary threat model. For active-PQ liveness or continuity, require a PQ proof or omit RAC from that positive decision. [Authorization-time contract](authorization-time.md) |
| Emergency roles and round evidence | Officer quorum, signed roster and log-entry signatures use Ed25519. A Site hybrid countersignature is required for each authorization. The stock daemon lacks an approved emergency round workflow. | A hybrid countersignature alone cannot preserve officer independence against their signature forgery. Keep emergency grants disabled until the selected round and quorum authorization satisfy the profile, and prove restart, close/withdrawal and heal. [Outage policy and verification](../decisions/ADR-0141-bounded-outage-policy.md) |
| Trusted time and updates | Native admission uses pinned Roughtime with bounded holdover when configured. Otherwise it checks host wall time for regression. Seeded startup checks retained status and checkpoint floors in either mode. Adapter manifests do not attest an installed binary or applied configuration. CI and release evidence do not establish a deployed update trust chain. | Bound current time per ADR-0141. Separately pin trusted binary, configuration, issuer and recovery roots and verify installed/applied state. Demonstrate rejection of older release/configuration generations and prove authorized recovery. [Authorization time](authorization-time.md) · [Consumer apply evidence](consumer-enforcement.md) |

The current transport and control implementations cover different threat
boundaries. Evaluate the complete selected application path, including
clients behind routers and accepted offline authority. For conditional paths,
record the requested claim and the smallest deployment boundary that
enforces it. A profile change requires evidence from both sides of that
boundary.
