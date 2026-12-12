# Prudent Mesh — Single-Tier Mesh Routing with Proven Primitives

**Status:** First public draft, v1.0
**Scope:** One tier (IP-capable links), one address scheme, one routing primitive, one transport
**Companion documents:** *Prudent Admission* (control plane), *Prudent Protocols* (shared crypto IDs, phasing roadmap)

## 1. What this is and what this is not

**This specification defines a single-tier IP overlay mesh routing protocol** for links capable of carrying IP datagrams: Wi-Fi, Ethernet, WiFi HaLow, point-to-point microwave, Starlink, generic internet backhaul. It is the data-plane sibling to the companion admission layer; it interoperates with that layer for federated admission, and operates standalone with TOFU-style peering when the admission layer is not deployed.

**This protocol does not** span LoRa. LoRa-class links are reached via explicit gateway nodes running MeshCore or community-Reticulum, the same architectural pattern 6LoWPAN Border Routers use for IEEE 802.15.4. It does not provide anonymity beyond on-path forwarder payload confidentiality; for sensitive flows, use Tor v3 onion services or Nym carried as ordinary applications over this overlay.

**Why one tier.** Every successful overlay-routing system in production runs at one tier and one set of link assumptions. Yggdrasil is one tier. cjdns is one tier. Nebula is one tier. Tor is one tier. The "multi-tier from LoRa to gigabit with unified mechanism" claim explored in the prior synthesis was a research bet against thirty years of failed attempts. This specification does not make that bet; it picks the largest link class where the protocol can plausibly work and stops there.

**Peer plane.** Prudent Mesh is one of two in-house data planes. The other is **`prudent-l2`** (ADR-0084), an L2 payload-encryption plane for multicast-native flat-L2 site deployments (unmodified ATAK over batman-adv) where native L2 multicast matters more than this spec's L15 identity→IPv6 self-certifying binding. The two are peers with complementary scope: Prudent Mesh owns routed L3 + WAN federation and does not grow L2 multicast; prudent-l2 owns site-local L2 multicast and does not grow inter-site routing. A deployment selects a plane per site; inter-site connectivity is L3 at gateway/cluster-head nodes regardless.

## 2. Addressing

### 2.1 RFC 4193-compliant, key-derived, stable

Each network draws a random 40-bit Global ID per **RFC 4193 procedure** (SHA-1 of NTP timestamp + EUI-64 + per-deployment salt, low 40 bits). The network's prefix is `fd[GID]::/48`. **This protocol makes no claim on `fd00::/8`**; only the network's own pseudorandom `/48` is used. Collision probability with another deployment is ~10⁻¹².

Inside the `/48`, the 80-bit interface ID is derived from the node's long-term public key:

```
IID = HKDF-SHA256(
    salt = network_GID || "mesh-routing-v1-iid",
    ikm  = node_ed25519_pub || node_mldsa44_pub
              || node_x25519_pub || node_mlkem768_pub,
    info = b"",
    L    = 80 bits   // 10 bytes
)
```

The HKDF input `ikm` is **the exact same four-pubkey concatenation** used to compute `subject_pubkey_thumbprint` in the companion admission layer (§6.3 of that document). This is intentional and load-bearing: **the member's admission-layer VC and the member's mesh-routing IPv6 address are bound to one identity by the same hybrid keypair**. A verifier can derive the expected IPv6 address from a presented VC's `subject_keys` and confirm it matches the address the peer used to establish the QUIC connection.

This binding gives ~2⁴⁰ birthday resistance against collision attacks at the network level — the maximum the address structure permits without exceeding 128 bits.

### 2.2 Optional: stronger collision resistance

**For federations crossing organisational boundaries**, this protocol OPTIONALLY supports IANA Context Identifier-registered ORCHIDv2 addressing per **RFC 7343** (`2001:20::/28` with registered Context ID). ORCHIDv2 provides a 100-bit hash and a globally-coordinated prefix; recommended when collision resistance against a federation-scale adversary matters.

**For deployments requiring brute-force resistance beyond birthday**, this protocol OPTIONALLY supports **RFC 3972 CGA-style** Sec parameter hash-extension. Sec≥3 is recommended (effective security ~2¹⁰⁷). The Sec parameter and PoW counter are carried in the node's announcement; verifiers check the PoW at admission time. The prior synthesis's k=40 (2⁷² effective security) is **not** acceptable per current hashrate sanity-check (Bitcoin's 2026 hashrate breaks 2⁷² in seconds); use Sec≥3 or accept that birthday is the only guarantee.

### 2.3 Addresses are stable

A node's address is a pure function of its long-term public key and the network parameters. Topology change, link change, mobility, multihoming — none affect the address. **The prior synthesis's "addresses are not strictly stable across Site relocation" failure is fixed by removing Site from the address.** Site is an admission-layer concern; the address is an identifier, not a routing aggregate.

### 2.4 ID/locator separation that does not break applications

The IPv6 address is **both** the application-visible identifier **and** the routing locator. Applications see and use one address, which is stable for the lifetime of the node's key. The locator-changes-but-ID-is-stable separation that HIP, LISP, and the prior synthesis attempted is rejected here because no IPv6 socket API consumes a separate ID field; making the wire address mutable breaks TCP, TLS-with-IP-SAN, DNS, ssh known_hosts, and every application that stored an IP as identity. The Yggdrasil and cjdns convention — address derived from key, routing handles mobility — is the operationally correct choice.

**Multihoming and mobility** are handled by QUIC connection migration (§4) and the routing layer's path selection, both invisible to applications above the socket layer.

## 3. Routing primitive

### 3.1 Tree-based forwarding with snake fallback

This protocol follows Yggdrasil v0.5's design: a single elected root anchors a spanning tree; forwarding uses **greedy routing toward the destination's tree coordinate**, with a **snake/linear-search fallback** on coordinate equality. This is the most-deployed crypto-addressed mesh routing in production (Yggdrasil's public network reaches a few thousand nodes).

**Why not the prior synthesis's RIBLT + BFF substrate.** That spec's central thesis — record-RIBLT anti-entropy plus locally-rebuilt Binary Fuse Filter forwarding projections, with per-tier parameters spanning LoRa to gigabit — fails on independent grounds:
- Rateless IBLT has no production-routing deployment; the reference implementation explicitly disclaims adversarial workloads
- Binary Fuse Filters are static and must be rebuilt on every membership change; at routing-relevant churn rates, rebuild cost dominates bandwidth savings
- "Scale with churn" is wrong in the regime where churn equals the population (sleeping nodes, mobile users)
- Yggdrasil's authors chose 8192-bit Bloom filters over BFFs after evaluation; their reasoning deserves respect

### 3.2 Tree-coordinate wire format

A tree coordinate is a path from the root to the node, expressed as a sequence of port numbers. Each port number is the index of the parent's outgoing link toward the next child along the path.

```
TreeCoordinate = {
  "v": 1,
  "root_pubkey_thumbprint": <32 B>,        // identifies the spanning tree
  "root_sequence": <uint>,                 // root's announced sequence number
  "path": [<uint16>, <uint16>, ...]        // port numbers, root → this node
}
```

A node at depth `d` has a coordinate of length `d`. The root's coordinate is `[]`. A node's children all share the node's `path` prefix with one additional port number.

**Encoding on the wire.** Tree coordinates appear in `RootAnnouncement` (§3.4), `PeerAdvertisement` (§3.3), and the QUIC handshake's TLS extension carrying the node's current coordinate.

### 3.3 PeerAdvertisement

Each node advertises its tree coordinate to its directly-connected peers at regular intervals:

```
PeerAdvertisement = {
  "v": 1,
  "type": "peer_advertisement",
  "node_pubkey_thumbprint": <32 B>,
  "node_keyset": <KeySet>,                 // four public keys
  "node_address": <16 B IPv6>,             // derived per §2.1
  "tree_coord": <TreeCoordinate>,
  "neighbor_count": <uint>,
  "uptime_ms": <uint>,
  "advertised_at": <epoch ms>,
  "is_gateway": <bool>,                    // ADR-0077: egresses non-member dests
  "ed25519_sig": <64 B>,                   // over the canonical-encoded above
  "mldsa_sig": <bytes>                     // hybrid signature, ML-DSA-44
}
```

Sent every 30 seconds + ±5s jitter per peer. Receivers update their local view of the peer's coordinate and use it for greedy-routing decisions.

**`is_gateway` (ADR-0077).** A node sets `is_gateway = true` to advertise that it holds a live uplink and will egress non-member (internet) destinations on the mesh's behalf. The flag is inside the hybrid-signed payload, so the claim cannot be stripped or forged off a legitimately-signed advertisement. A node routing a packet whose destination is not a mesh member forwards it toward the nearest advertised gateway (greedy/snake toward the gateway's thumbprint); the gateway hands the packet to its host kernel for NAT/NAT64 egress. A gateway never forwards a non-member destination to another gateway (loop guard), and every relay decrements the IPv6 hop limit (universal loop backstop). Under the `admission-trust` data plane, a gateway claim from a peer whose Member VC lacks the `mesh.gateway` capability is downgraded to `false`; the TOFU data plane trusts the signed flag as-is. The host owns the `::/0 dev prdt0` default-route lifecycle (it is not installed by the daemon).

**Cached role withdrawal (ADR-0112).** When the routing actor applies a new
verified role decision denying `mesh.gateway` or `mesh.federation`, it MUST
remove that peer's corresponding cached gateway flag or federated prefixes in
the same event turn, without awaiting another advertisement. Preserve ordinary
member/address/tree state and any independently retained role. A later grant or
explicit TOFU transition does not synthesize a previously stripped positive
claim; a subsequently received signed advertisement must pass the current
ingest policy. Aggregate removal counters describe local cache transitions,
not downstream enforcement acknowledgements. Native packet tests establish
denial after the role event is applied, not at TLS completion or mailbox enqueue.

**Native session withdrawal (ADR-0114).** On a successful member-status poll,
the native daemon MUST retire and close the exact still-current connection
whose admitted member view was found inactive. The daemon checks ownership
again after source I/O. An in-flight poll of a displaced connection cannot
close its replacement. Physical connection cleanup publishes PeerDown for
the current owner. Bytes dispatched before retirement may already be in
flight. Retained authority-chain enforcement, polling failures and relayed
advertisement provenance remain separate requirements (#72/#80).

**Native session authority deadline (ADR-0115).** The daemon attaches the
original verified authority deadline and decision clock before publishing a
connection. Native dispatch checks that decision before accepting or sending
frames. The daemon retires the physical connection on expiry or observed clock
regression, including when no status check succeeds. Idle checks run on a
timer independent of the status source. Cached authority never gains time
from a refreshed status response. Already-dispatched frames may be in flight.

**Retained native status evidence (ADR-0116).** The poller checks each
status reference consumed by the verified connection, including its
member credential, trust links and federation Groups. A successful poll
that finds any of those references revoked retires the checked current
connection even if its member credential is still valid.

**Native status failure isolation (ADR-0117).** An unavailable bucket
does not suppress withdrawal established by another authenticated, fresh
bucket. Partial polls do not grant permission, renew deadlines or
publish an active member list. Missing evidence alone leaves the current
connection subject to its original authority deadline.

### 3.4 Root election and RootAnnouncement

Root election is **lowest-pubkey-thumbprint-wins** within the connected component, with re-election triggered when the current root is unreachable for >30 seconds.

A candidate root broadcasts:

```
RootAnnouncement = {
  "v": 1,
  "type": "root_announcement",
  "root_pubkey_thumbprint": <32 B>,
  "root_keyset": <KeySet>,
  "root_sequence": <uint, monotonic per root>,
  "announced_at": <epoch ms>,
  "epoch_id": <16 B UUIDv7>,               // unique per election round
  "ed25519_sig": <64 B>,
  "mldsa_sig": <bytes>
}
```

Forwarding rule for `RootAnnouncement`:

1. On receipt, compare `root_pubkey_thumbprint` against the local current-root value.
2. If the announced root has lexicographically smaller thumbprint OR the local root has timed out AND the announced root's `epoch_id` is unfamiliar: accept and propagate.
3. Reject announcements whose `root_sequence` ≤ the last-accepted sequence from the same root.
4. Reject announcements older than 60 seconds.

**Re-election timeout.** A node that has not received a `RootAnnouncement` or `PeerAdvertisement` referencing the current root for >30 seconds initiates a re-election: it broadcasts its own `RootAnnouncement` with `root_pubkey_thumbprint = own_thumbprint`. If a smaller-thumbprint candidate exists in the connected component, this will be rapidly suppressed by their announcement; otherwise the local node becomes root.

**Known concern: root grinding.** Lowest-pubkey-wins is susceptible to adversarial-low-pubkey grinding (attacker mines for a low pubkey thumbprint to become root). v1 accepts this risk; v2 may move to an admission-layer-attested root (only members carrying a VC with `admin.federation` capability may claim root) once the admission layer is mature.

**Re-election freshness signal (resolved by ADR-0042).** Only `RootAnnouncement` resets the re-election freshness timer; `PeerAdvertisement` updates routing-table state but does not affect the re-election clock. Peers forward `RootAnnouncement` through the tree (signature + monotonic `root_sequence` + 60s freshness cap intact) so survivors continue to see fresh root signals as long as the root is alive. When the root dies, live peers' `PeerAdvertisement` echoes no longer refresh the timer, the 30-second timeout fires, and survivors initiate re-election under the 60-second hysteresis discipline.

The two alternatives considered were (2) embedding the most recent `RootAnnouncement` signature + timestamp into every `PeerAdvertisement` and (3) adopting Yggdrasil v0.5's forwarding semantics by direct normative citation. See ADR-0042 §"Alternatives considered" for the rationale; the short version is that option 2 inflates the per-peer-every-30s `PeerAdvertisement` payload by ~2.5 KiB + a hybrid-verify on the hot path, and option 3 trades present-day design effort for future maintenance debt locked to Yggdrasil's evolution.

This concern was originally surfaced by the sim-actor Phase 0.B stub protocol (decisions/ADR-0002 Phase 0.B amendment), where an advert-only gossip exhibited the same cascade and was patched with explicit Goodbye flooding. Production cannot rely on Goodbye-equivalent revocation — cryptographic provenance of the freshness signal is the correct fix, which option 1 (the chosen design) provides.

### 3.5 Forwarding decisions

**Greedy step (primary):** for a packet destined to address `D`, compute the destination's tree coordinate `coord_D` from its announced thumbprint (looked up in the peer table or the network-wide membership state). Forward to the neighbour whose tree coordinate is closest to `coord_D` by tree distance (number of tree edges).

**Snake fallback:** if no neighbour has a coordinate strictly closer to `coord_D` (the local node is at the greedy local minimum), forward to the neighbour whose `node_pubkey_thumbprint` is numerically closest to `coord_D`'s associated thumbprint, breaking ties by smaller thumbprint. This is the linear-search fallback Yggdrasil v0.5 uses to escape greedy local minima.

**No source routing.** Each hop makes a local forwarding decision. The original Sylvan spec's source-routed path encoding is rejected because of malicious-amplification attacks (a malicious node can craft a path that loops through itself, amplifying traffic).

## 4. Transport

Prudent Mesh is a **Yggdrasil-class IPv6 overlay**: applications see a normal IPv6 network and use any IP-speaking software unmodified (TCP, UDP, ICMPv6, SCTP, application-layer QUIC, anything). The mesh itself is two distinct layers:

1. **Inter-peer link** (§4.1–§4.2). Adjacent mesh peers communicate via authenticated, encrypted QUIC sessions. QUIC is the **link** abstraction between two directly-connected peers — not a session abstraction visible to applications.
2. **User-facing IPv6 interface** (§4.4). The OS sees an ordinary IPv6 network interface (TUN-style). Outbound IPv6 packets are dispatched by the per-hop forwarding decision from §3.5; inbound packets from inter-peer links are injected into the TUN.

The forwarding decision (§3.5) consumes the inner IPv6 packet's destination address, looks up the corresponding `pubkey_thumbprint` in the local membership view (§2.1's address derivation gives both directions of the mapping), and picks the next-hop peer thumbprint. The encapsulated IPv6 payload then traverses the §4.1 QUIC link to that peer. Receivers decapsulate and either deliver locally (TUN injection) or forward (another §3.5 decision).

### 4.1 QUIC with TLS 1.3 hybrid handshake (inter-peer link)

Inter-peer sessions use QUIC (RFC 9000), TLS 1.3 and hybrid X25519MLKEM768-only
key exchange. Per ADR-0108/0109, a dedicated ML-DSA-44 TLS key supplies standard
CertificateVerify in both directions (scheme `0x0904`). A self-signed X.509 v3
certificate binds that key to the full four-key identity, local network GID,
derived IPv6 address and both validity endpoints through two-entry standard COSE.
One CN and one IPv6 SAN must equal the derived address. Both identity-delegation
legs and the ML-DSA certificate self-signature must verify. Enforce the half-open
interval `not_before <= now < not_after`, absent algorithm parameters, the 16 KiB
certificate/16-extension/5120-byte delegation limits and bounded subject/SAN
fields. Reject intermediates, duplicate extension OIDs and critical extensions.
No classical key or raw delegation fallback. Resumption, tickets and 0-RTT are
disabled so each new connection completes a fresh mutual live proof.

**Why QUIC over Noise.** QUIC has shipping production stacks (`quinn` for Rust, msquic, ngtcp2, quiche); built-in connection migration which this protocol uses for multihoming; standard 0-RTT with documented replay properties; congestion control well-tuned for diverse link types.

**Hybrid identity delegation.** Distinct COSE/TLS algorithm identifiers are
specified in *Prudent Protocols*. Both identity-delegation signatures MUST verify;
single-leg acceptance is non-conformant. The separate ML-DSA live proof provides
PQ authentication, not a dual-signature live hedge. An ML-DSA failure can defeat
live authentication despite the classical identity-delegation leg. Independent
review remains #65/#77. Credential admission and active-session withdrawal are
separate from TLS identity authentication.

**Duplicate connections and local ownership (ADR-0111).** After mutual TLS and
any required credential admission, a daemon retains one current connection per
full member thumbprint and its L15 address. Among open eligible duplicates,
retain the smallest complete `SHA-256(TLS-Exporter(label, context, 32))`, with
ASCII label `EXPERIMENTAL-Prudent-Connection-Selection-v1` and explicit empty
context. Use the completed TLS exporter, never an early exporter; zeroize its
transient output. The digest only orders independently admitted connections and
confers no identity or authority. Do not log or persist it. Identical digests on
distinct local handles reject the candidate. Both endpoints use this ordering
so simultaneous opposite-direction dialing converges on the same physical link.

The native registry admits at most 1024 distinct direct peers. It rejects IPv6
slot conflicts against the full identity. Replacement commits both indexes,
the current admitted-member view and both verified role decisions in one local
critical section; a stale physical task cannot remove or publish PeerDown for
its replacement. Reconciliation notices changed credentials/status references
under an unchanged thumbprint. Retired handles reject new sends and newly
received frames; already-dispatched work cannot be recalled. Missing required
admission context or a policy change while a candidate awaits publication
rejects that candidate. This does not revalidate all existing sessions on a
mode change or complete the session-withdrawal requirements in #72.

**Payload framing.** Each inter-peer QUIC session carries two distinct frame families over QUIC datagrams (RFC 9221), discriminated by a single leading byte:

| Tag | Body | Family |
|-----|------|--------|
| `0x01` | `HybridEnvelope44(RootAnnouncement)` (CBOR/COSE_Sign per §3.4) | Control |
| `0x02` | `HybridEnvelope44(PeerAdvertisement)` (CBOR/COSE_Sign per §3.3) | Control |
| `0x03` | Encapsulated IPv6 datagram (raw bytes) | Data |

Other leading-byte values (`0x00`, `0x04..=0xFF`) are RESERVED and MUST be dropped on receipt with an L11-visible counter increment (`mesh_inter_peer_frame_unknown_tag_total`). Future protocol additions allocate new values via the spec process.

- **Control frames** (`0x01`, `0x02`) are the hybrid-signed `RootAnnouncement` and `PeerAdvertisement` envelopes from §3.2–§3.4. Dropped on QUIC datagram size overflow (the receiver re-derives state from later announcements).
- **Data frames** (`0x03`) are encapsulated IPv6 datagrams forwarded under the §3.5 decision. Lossy by design: QUIC datagrams provide congestion control but not retransmit semantics, which matches IPv6's no-delivery-guarantee model. Applications above the mesh handle reliability the same way they would on any IP network (TCP retransmits, QUIC retransmits, etc.). The data-frame body MUST be at least 40 bytes (the minimum IPv6 header) and SHOULD be at least 1280 bytes available capacity (the IPv6 MTU floor from RFC 8200 §5); QUIC datagram max-size negotiation at handshake time accommodates this.

QUIC streams (reliable, ordered) are reserved for control-plane traffic that needs delivery guarantees — e.g., the anti-entropy reconciliation flow in §6, where peers exchange PinSketch / Negentropy state. The mesh data plane stays datagram-based.

### 4.2 Connection migration handles multihoming and mobility

A node with multiple physical interfaces (Wi-Fi + Ethernet + Starlink + WiFi HaLow) presents one IPv6 address (§2.1). QUIC's path validation moves inter-peer connections across interfaces under load or failure. **No custom multihoming layer.**

### 4.3 What we explicitly do not specify at the inter-peer layer

- **No custom session protocol on top of QUIC.** The mesh control plane uses QUIC streams + datagrams natively; we do not invent a new framing inside them.
- **No multicast.** IPv6 multicast over this overlay is deferred; group communication uses MLS (RFC 9420) at the application layer.

### 4.4 User-facing IPv6 interface

The OS sees a normal IPv6 interface (Linux: `tun` device via `/dev/net/tun`; macOS: `utun` via `SYS_CONTROL`; Windows: WinTUN per Wireguard's approach). Apps treat it as any other IPv6 network — they write IPv6 packets to a socket, the kernel routes through the TUN, the mesh handles per-hop delivery.

**Outbound (host → mesh):**

1. Application sends an IPv6 packet via its normal socket API.
2. Kernel routes the packet to the TUN device (configured with the local node's `fd00::/8` ULA or operator-chosen `/48`).
3. Mesh runtime reads the IPv6 datagram from the TUN.
4. Mesh runtime calls the §3.5 forwarding decision: `pick_next_hop(dest_thumb)` where `dest_thumb` is reverse-derived from the destination IPv6 address (§2.1 derivation is invertible at the membership-state level).
5. Encapsulate + send via the appropriate inter-peer QUIC datagram (§4.1).

**Inbound (mesh → host):**

1. Inter-peer QUIC datagram arrives; payload is an IPv6 datagram.
2. Forwarding decision: `Local` → write to TUN; `Forward(peer)` → re-emit via §4.1 to next-hop.
3. Kernel sees the inbound packet on the TUN and delivers it to the receiving socket.

**Address-thumbprint mapping.** Step 4 above ("reverse-derive `dest_thumb` from the destination IPv6 address") depends on the local node's view of the membership state. A node forwards toward a destination it has heard advertised (via `PeerAdvertisement`, §3.3); destinations the local node has never heard about result in `ForwardingDecision::Drop` — same as any IP network's "no route to host". Anti-entropy (§6) reconciles membership across the mesh so the membership view density grows beyond direct-peer reach.

**Stateless on the local mesh runtime.** The TUN integration carries no per-connection state — the mesh does not track TCP sessions, QUIC sessions, or anything above the IPv6 layer. Apps above the mesh handle their own session state; the mesh's job is per-hop IPv6 delivery and nothing more.

## 5. Bootstrap

A node joining the mesh needs to find its first peer. This protocol supports three discovery mechanisms, in priority order:

### 5.1 mDNS for local-network discovery

A node listening on a local Wi-Fi/Ethernet segment advertises and discovers peers via mDNS (RFC 6762) under the service type `_mesh-routing._udp.local.`:

```
TXT records:
  v=1
  thumb=<base64url of node_pubkey_thumbprint>
  addr=<IPv6 address>
  port=<QUIC port>
  net=<base64url of network_GID>          # first 5 bytes, for network identity
```

A discovering node filters by matching `net` (joining only its target network) and attempts QUIC handshake with peers matching its expected network. mDNS responses are NOT authenticated; the QUIC handshake is the authentication boundary.

### 5.2 Static bootstrap peers

Operators MAY configure a list of bootstrap peers in `~/.config/mesh-routing/bootstrap.cbor`:

```
BootstrapList = {
  "v": 1,
  "network_gid": <5 B>,
  "peers": [
    {
      "thumbprint": <32 B>,                // expected pubkey thumbprint
      "addresses": ["198.51.100.1:4242", "[2001:db8::1]:4242"],
      "comment": "alice@home"               // operator-readable
    },
    ...
  ]
}
```

A node connects to each bootstrap peer at startup until at least one handshake succeeds. Bootstrap peers are normal mesh nodes; there is no "special" role.

#### Publishing a signed discovery directory

Publish a directory containing only discovery peers whose full thumbprints
and addresses are intended to be public. Start with a canonical
`BootstrapList` with a validity window and omit all comments. Sign it
using the configured Site root's signing keys:

```sh
prudent-meshd sign-bootstrap-directory \
  --list bootstrap.cbor \
  --site-root site-root.cbor \
  --keys-dir /path/to/site-signing-keys \
  --out bootstrap-public.cbor
```

Distribute the Site root pin and expected network ID independently.
After obtaining the public directory, set `bootstrap_list_path` to its
local path, `site_root_pubkey_path` to the pinned Site file and
`bootstrap_network_gid` to the expected network ID as ten hex digits.
The daemon verifies signatures and freshness at load. It stops using
directory endpoints for new connections when the directory expires or
it detects a clock regression. Restart to load a replacement. The directory schema and binding are defined in
`spec/cddl/bootstrap/public-bootstrap-directory.cddl` and ADR-0136.

### 5.3 Admission-layer-discoverable bootstrap

For restricted distribution, the member's home Site's DID Document MAY include a `MeshRoutingBootstrap2025` service entry:

```
{
  "id": "#mesh-bootstrap",
  "type": "MeshRoutingBootstrap2025",
  "serviceEndpoint": "https://site.example/mesh/bootstrap.cbor"
}
```

The endpoint returns a `SignedBootstrapList` (CDDL at `spec/cddl/bootstrap/signed-bootstrap-list.cddl`, decisions: ADR-0064, ADR-0097) wrapping an inner `BootstrapList`:

```
SignedBootstrapList {
    v: 1,
    envelope: HybridEnvelope44 over canonical(BootstrapList),
    signer_credential: LoggedEnvelope44 (signer's MemberVC),
    chain: [0*8 LoggedEnvelope44], ; ordered X-Site TC path
    federation_groups: [0*32 LoggedEnvelope44] ; applicable Group evidence
}
```

**Signer model.** The signer holds a `MemberVC` carrying the `mesh.bootstrap` admission scope (`ADMISSION.md §11`), delegated by the Site root to one or more operational keys. This avoids requiring an officer-quorum signature event every time peer addresses change. The signer's credential rotates via normal `ADMISSION.md §6` credential rotation.

**Validity window.** The inner `BootstrapList` carries `valid_from` / `valid_until` (epoch ms, exclusive upper). Recommended window is 24h–7d; the consumer rejects out-of-window lists against a caller-supplied `now_ms` (the consumer never reads the wall clock internally — L26).

**Signing profile.** The inner list uses RFC 9052 `COSE_Sign` with both
required signatures and authenticated `BootstrapList` purpose/context per
*Prudent Protocols* §3.1 / ADR-0090. Signer and verifier select this purpose;
a literal prefix outside the RFC Sig_structure is not used for COSE.

**Carrier bounds.** The version-1 outer map requires exactly the five fields
above, including empty evidence arrays for within-Site trust. Its body is at
most 512 KiB, each admission bundle at most 64 KiB, and the inner list envelope
at most 64 KiB plus 4 KiB COSE overhead. Decode, encode, sign and typed verification
bound counts and bytes. A fetch caps received chunks before accumulation and
has a 10-second request timeout. No missing-field legacy shape is accepted.

**Disclosure.** Embedded credentials disclose Site/path/Group identifiers to
all readers of the artifact. Signatures provide authentication, not secrecy.
Use an appropriate distribution audience; public publication is not a private
membership directory. Distribution privacy and production refresh remain
#61/#14 gates.

**Verifier procedure.** On fetch:

1. Decode the `SignedBootstrapList`.
2. Verify `signer_credential`, `chain` and `federation_groups` through `Verifier::verify` with `required_capability = mesh.bootstrap`. Check each link and Group signature, validity, issuer-bound status and content receipt; multi-hop paths require anchor-issued authorization covering every Site (ADR-0096).
3. Verify `envelope.signature` against the verified signer's pubkeys using the selected RFC COSE purpose/context.
4. Decode the inner `BootstrapList`.
5. Check `valid_from <= now_ms < valid_until`.
6. Check `BootstrapList.network_gid` matches the consumer's expected GID (cross-network confusion defence).
7. Validate L7 caps on `peers`.

Members fetch this on first start (and on periodic refresh, recommended hourly) before attempting any data-plane connection. The static directory (§5.2) has its own signed format, and mDNS (§5.1) is independent of both formats.

### 5.4 What we do not specify in v1

**DHT-based bootstrap is deferred to v2.** Mainline DHT, RELOAD (RFC 6940), and other peer-rendezvous mechanisms are well-understood but introduce complexity (NAT traversal, churn-driven DHT instability, Sybil resistance) we do not want to take on in v1. v1 deployments can provision static lists, publicly distributed signed discovery directories or privately distributed admission-layer lists.

## 6. Anti-entropy schedule and DoS resistance

### 6.1 What gets reconciled

The membership state Prudent Mesh reconciles between peers is:

- The set of `(pubkey_thumbprint, tree_coordinate, last_seen)` tuples for all known nodes in the connected component
- (When admission-layer is deployed) the set of currently-valid VC IDs the peer has observed
- (When admission-layer is deployed) the set of recently-revoked VC IDs (mutation feed delta)

**Routing state itself (next-hop tables) is NOT reconciled by anti-entropy.** Forwarding decisions are derived locally from the peer table and the most recent `RootAnnouncement` / `PeerAdvertisement` messages. Anti-entropy is for *membership awareness*, not *forwarding state*.

### 6.2 PinSketch first, Negentropy fallback

**PinSketch (libminisketch)** for bounded-difference reconciliation:

- Initial sketch capacity: 128 elements (configurable per peer)
- Sketch elements are `pubkey_thumbprint` truncated to 64 bits (Bitcoin Erlay convention)
- On decode success, peers exchange the diff and terminate

**Negentropy / RBSR** for fallback when PinSketch decode fails (difference exceeded capacity):

- Initial batch size: 8 KB
- Range-based hashing with adaptive bucket splitting (per Negentropy v1)
- Multiple round-trips until reconciled

**Selection rule.** Both peers begin with PinSketch. If PinSketch decoder fails after one exchange, both transition to Negentropy for this reconciliation cycle. Future cycles begin again with PinSketch (the previous failure was a difference spike, not a permanent state). **The transition is signalled** per ADR-0055: the receiver of a sketch that fails to decode emits an explicit `PinSketchFailure` wire artifact carrying `(reason, cycle_id)`; both sides then drive Negentropy from a known start state. The artifact rides the inter-peer TLS channel (ADR-0049) and inherits per-connection authentication; the project-wide L25 tag `prudent-mesh-aem-pinsketch-failure-v1\0` covers the signing-input shape that a future relayed-delivery revision would consume.

### 6.3 Schedule

| Trigger | Action | Notes |
|---------|--------|-------|
| Per-peer, every 30 s ± 5 s jitter | Run anti-entropy if peer's `last_advertised` differs from local view | Steady-state baseline |
| On peer connect | Immediate anti-entropy cycle | Bootstrap recovery |
| On receipt of `PeerAdvertisement` referencing unknown thumbprint | Schedule expedited anti-entropy with the advertising peer **within a 100–500 ms uniformly-jittered window**; multiple unknown thumbprints from the same peer **coalesce into one expedited cycle** per ADR-0055 | Faster propagation of new members; bursty advertisements don't fan out into a storm |
| On receipt of admission-layer revocation mutation | Schedule expedited anti-entropy with all peers | Faster revocation propagation |
| Backoff on PinSketch decode failure | Exponential: 1 m, 2 m, 5 m, 15 m, 30 m max | Per-peer; resets on success |

### 6.4 DoS surface and rate limits

**Cuckoo filter false-positive exploitation.** A malicious peer could advertise a high-false-positive-rate cuckoo filter to trick the local node into forwarding packets that the malicious peer then drops. Mitigations:

- Per-peer cuckoo filter FPR is bounded by the protocol-fixed parameters (1% FPR target, 8 hash entries per bucket)
- A peer that returns "destination unreachable" for more than 5% of forwarded packets in a 60-second window **per ADR-0055 per-peer sliding window** (NOT per destination IP) is **demerited**: its cuckoo filter is treated as suspect, and forwarding decisions prefer alternative neighbours. The threshold is "≥5% OR ≥50 absolute unreachable replies, whichever fires first"; the absolute count guards against low-volume amplification.
- Sustained demerit (≥5 consecutive 60-second windows = 5 minutes) triggers peer disconnection via `quinn::Connection::close`. **No admission-VC exemption** per ADR-0055 — admission gates membership, not forwarding behaviour.

**PinSketch reconciliation amplification.** A malicious peer could request reconciliation with a peer holding a much larger set, forcing computation amplification. Mitigations:

- Per-peer reconciliation rate limit: 1 attempt per 30 seconds, regardless of trigger
- Maximum PinSketch capacity per request: 1,024 elements (hard cap); requests exceeding are rejected
- Negentropy batch size hard cap: 64 KB per round; sessions exceeding are aborted

**Connection rate limits:**
- 10 new QUIC handshakes per minute per source IP
- Exponential backoff on failed handshakes: 1 s, 2 s, 5 s, 15 s, 30 s, 60 s max

**Memory bounds:**
- Maximum 1,000 simultaneous anti-entropy sessions
- Maximum 100,000 cached peer entries
- LRU eviction with admission-layer-attested entries pinned

**Root election amplification.** A malicious peer could trigger repeated root re-elections by suppressing `RootAnnouncement` propagation. Mitigations:

- A re-election is suppressed if one occurred in the last 60 seconds (hysteresis)
- Re-elections are logged for operator review; >10 re-elections in an hour triggers an alert

## 7. Trust plane

This protocol operates in two modes:

### 7.1 TOFU mode (default)

First contact with a peer pins the peer's public key (the key derived from the peer's address). Subsequent contacts verify against the pinned key. This is the Tor v3, ssh, Nebula-without-CA, and WireGuard model.

**Sybil resistance in TOFU mode is essentially absent.** An attacker can generate unlimited identities at the cost of HKDF computation (~microseconds per identity). Mitigations available in TOFU mode:

- **Operator-configured peer allowlist.** Only nodes listed in `bootstrap.cbor` (or a separate allowlist file) can establish connections. Adequate for small, operator-known deployments.
- **Reputation-based admission.** A node accepts new peers only when at least N existing peers have recently exchanged traffic with the candidate. This is weak (collusion-defeats it) but raises the bar above zero.
- **Rate limits.** §6.4 connection rate limits apply, but a patient attacker is not rate-limit-bounded.

**Strong Sybil resistance requires admission-layer integration (§7.2).** Operators of TOFU-mode deployments who care about Sybil resistance SHOULD either (a) deploy the admission layer, or (b) accept that the network is only as Sybil-resistant as their operator-configured allowlist.

### 7.2 Admission-layer integration mode

After TLS completes, peers exchange credentials on the existing first QUIC
bidirectional stream, followed by their acceptance results (ADR-0059, ADR-0097).
The initiator opens the stream. Both directions concurrently send and receive
one presentation, then one result. Each body has a four-byte little-endian
length prefix, checked against its cap before body allocation.

The exact version-1 presentation map is `{0: 1, 1: member_bundle, 2: tc_path,
3: federation_groups}`. All fields are mandatory. Bundles are CBOR byte strings;
the path and Groups are arrays of at most 32 bundles each. The presentation is
at most 512 KiB and each bundle at most 64 KiB. The exact result map is
`{0: 1, 1: accepted}` and occupies five bytes (ADR-0132). Failure details stay
local. Schemas are in `spec/cddl/trust/`.

Admission succeeds only when both sides accept and the member credential passes
the admission verifier, including required scope, validity, issuer-bound status,
content receipt and selected federation path/Group authorization. The admitted
subject's full thumbprint must match the identity authenticated by the TLS
certificate. A raw transport source address is not the member's derived overlay
address. Applications use the derived address per §2.1.

The stock daemon uses an explicit recipient set keyed by full
TLS-authenticated device thumbprints (ADR-0133). It checks the set before
opening or responding on the credential stream. Recipients are eligible
to see the presentation before the subsequent mutual admission decision.

An eligible recipient sees the selected credential evidence even if
it later fails admission. The stock daemon can provision an exact
presentation per listed device (ADR-0134). A device without an override
receives the member bundle with empty path and Group arrays. SDK callers
select the per-connection presentation and enforce their recipient policy.
Sites can publish discovery endpoints using the directory in §5.2. Keep member-signed bootstrap artifacts from §5.3 on restricted distribution paths.

**There is no built-in CA in this protocol.** Admission control is the admission layer's concern. Sites that want admission deploy the admission layer; sites that don't, use TOFU.

## 8. Gateway boundaries

### 8.1 LoRa edge via MeshCore or community-Reticulum

LoRa-class links are reached by **explicit gateway nodes** that run MeshCore (or community-Reticulum) on the radio side and this protocol on the IP side. The gateway:
- Holds the current LoRa group PSK (rotated by the admission layer on member churn)
- Re-encrypts on the LoRa↔IP boundary (so the IP overlay never sees raw LoRa frames, and the LoRa segment never sees raw IP frames)
- Is itself a node in this overlay with a VC for the LoRa group
- Is a **trust boundary**, not a transparent forwarder: the gateway is necessarily trusted to mediate between the two domains

**Architectural honesty.** This is the 6LoWPAN Border Router pattern, freshly named. The gateway is explicit and is a known SPoF for the LoRa segment it gateways; deployments wanting redundancy run multiple gateways with shared PSK.

### 8.2 Internet bridging

Nodes with public Internet connectivity may bridge this overlay to legacy IPv4/IPv6 services via NAT64/DNS64 or proxy. **No special protocol support.** A bridge is just a node that happens to also run a NAT64 service or HTTP proxy; applications connect to it explicitly.

## 9. Anonymity

### 9.1 What this protocol does not provide

**This protocol does not provide anonymity.** Forwarders see source and destination addresses. The on-path confidentiality story is the QUIC payload only.

### 9.2 What to do instead

**For sensitive flows, use Tor v3 or Nym carried as applications over this overlay.** A Tor daemon running on a node provides Tor's anonymity properties; Tor's circuit construction does not care that the underlying transport is a mesh overlay. Nym similarly works without integration. **Do not reinvent onion routing.**

### 9.3 Optional traffic-analysis hardening

For flows where size and timing leakage matter, this protocol OPTIONALLY supports **Maybenot v2 padding-machine integration**. The padding machine is the integration point, not custom padding logic; this lets new defences ship without protocol changes. v1 ships with Maybenot disabled by default; deployments enable on flows that warrant it.

### 9.4 Mesh-only sensitive flows

In rare cases where Tor or Nym cannot reach (no clearnet bridge available, full network partition), a deployment MAY layer an Outfox-format onion overlay on this protocol. v1 does not specify this; if needed, follow Outfox (arXiv:2412.19937) rather than implementing a custom KEM-Sphinx.

## 10. Wire formats and conformance

All control-plane messages (root announcement, peer advertisement, anti-entropy frames, cuckoo-filter advertisements) are CBOR per RFC 8949 with **dCBOR deterministic encoding**. Hybrid-signed messages use the two-entry `COSE_Sign` profile and operation-selected purpose/context in *Prudent Protocols* §3.1. Both signatures are mandatory; `COSE_Sign1` cannot carry a hybrid signature.

### 10.1 CDDL schema files

Normative wire contracts live at `spec/cddl/`:

```
spec/cddl/
├── core/
│   ├── types.cddl              # primitive types
│   ├── keyset.cddl             # four-pubkey KeySet structure
│   ├── address.cddl            # IPv6 address derivation rules
│   └── cose.cddl               # COSE_Sign / COSE_Sign1 profiles
├── routing/
│   ├── tree-coordinate.cddl    # tree coordinate format
│   ├── root-announcement.cddl  # RootAnnouncement
│   ├── peer-advertisement.cddl # PeerAdvertisement
│   └── forwarding-frame.cddl   # forwarded packet metadata
├── bootstrap/
│   ├── bootstrap-list.cddl     # BootstrapList CBOR
│   ├── mdns-txt.cddl           # mDNS TXT record format
│   └── admission-bootstrap.cddl # admission-layer-served bootstrap
├── anti-entropy/
│   ├── pinsketch-message.cddl  # PinSketch sketch envelope
│   ├── negentropy-message.cddl # Negentropy round envelope
│   └── cuckoo-filter.cddl      # cuckoo filter advertisement
└── trust-plane/
    └── vc-presentation.cddl    # how VCs are presented during QUIC handshake
```

### 10.2 Conformance vectors

Test vectors at `spec/vectors/`:

```
spec/vectors/
├── positive/
│   ├── address-derivation-{001..020}.cbor   # known-key → known-address
│   ├── tree-coordinate-{001..020}.cbor
│   ├── root-election-{001..010}/            # multi-message election scenarios
│   ├── pinsketch-reconciliation-{001..010}/
│   ├── negentropy-reconciliation-{001..010}/
│   └── bootstrap-{001..005}.cbor
├── negative/
│   ├── stripping-attack-{001..010}.cbor     # missing ML-DSA half
│   ├── non-canonical-{001..020}.cbor
│   ├── root-grinding-{001..010}.cbor        # detection of suspicious low-thumbprint roots
│   ├── stale-announcement-{001..010}.cbor
│   └── replay-{001..010}.cbor
├── interop/
│   ├── yggdrasil-coord-compatible-{001..005}.cbor  # for Yggdrasil-style verification
│   └── quic-hybrid-handshake-{001..005}/    # full QUIC handshake transcripts
└── README.md
```

**Status:** the CDDL files and conformance vectors enumerated above do not yet exist; they will be authored alongside the reference implementation.

### 10.3 Two-implementation gate

v1 is not frozen until at least two independent implementations pass the conformance vectors byte-for-byte. Rust primary (built on `quinn`, `dcbor`, `minisketch-rs`); second implementation SHOULD be Go (on `quic-go`) to surface byte-identity bugs across stacks.

### 10.4 Versioning

Every top-level CBOR map carries `v` at key 0; keys [0, 23] spec-reserved; [24, 65535] extensions; negative integers vendor extensions.

## 11. Scale targets

| Phase | Target | Status |
|-------|--------|--------|
| v1 | 100 nodes per network | Yggdrasil v0.5 verified-deployed range; this protocol inherits |
| v2 | 1,000 nodes per network | Requires empirical validation; v1 protocol does not commit |
| v3 | 10,000+ nodes per network | Open research question; needs evidence not currently available |

**Do not claim 10⁵ before deploying at 10² and measuring.**

## 12. Threat model

### 12.1 Provides

- **Confidentiality and integrity** of QUIC payloads against any adversary not holding session keys
- **Authenticity of peer identity** against TOFU-pinned keys or admission-layer VCs
- **Hybrid key establishment** for link sessions (X25519 + ML-KEM-768),
  with confidentiality subject to the component security assumptions. Live TLS
  authentication requires a dedicated ML-DSA-44 key with hybrid COSE identity
  delegation. This PQ live proof depends on ML-DSA; it is not a dual-signature
  live hedge. Independent review remains #65/#77.
- **Link confidentiality from non-participants.** Ordinary IPv6 forwarding
  decrypts and re-encrypts each adjacent-peer QUIC link. Intermediate relays can
  inspect the inner IPv6 packet, including any application plaintext. Sensitive
  conversations require independently authenticated endpoint E2E protection;
  the MLS channel is a separate application mechanism with integration gates
  tracked in ADR-0078 and issues #64/#73. Link encryption does not attest the
  original sender of a transit packet.
- **Connection migration** for multihoming and mobility without breaking application sessions
- **DoS resistance** at the rate-limit and memory-bound level specified in §6.4

### 12.2 Does not provide

- **Anonymity** against on-path forwarders. Use Tor v3 or Nym over this overlay.
- **GPA resistance.** Per the Anonymity Trilemma, low-latency low-bandwidth source-suppression cannot give GPA resistance.
- **Hiding source IP addresses** from network-layer observers.
- **Sybil resistance in TOFU mode** (§7.1). An attacker can generate unlimited identities. **This is a critical limitation to communicate: a mesh network is not inherently Sybil-resistant.** Sybil resistance requires admission-layer integration or operator-configured allowlists.
- **Defence against traffic-analysis attacks** beyond what Maybenot machines provide.
- **Resistance to adversarial low-pubkey root grinding** in v1 (mitigated in v2 by admission-layer-attested root candidacy).
- **LoRa coverage.** LoRa is reached via explicit gateways; this protocol does not run on LoRa radio frames.

### 12.3 What the threat model fixes from the prior synthesis

- The prior synthesis's claimed "address authenticity contingent on attestation novelty enforcement" assumed 2⁷² brute-force resistance; this protocol either uses ~2⁵⁰ birthday (acknowledged) or RFC 3972 Sec≥3 (~2¹⁰⁷ effective)
- The prior synthesis's "sender-unlinkability against on-path forwarders" claim is replaced by "payload confidentiality only; for sender-unlinkability use Tor or Nym"
- The prior synthesis's hierarchical Site-CA concentration is gone; admission is the federated admission layer's job
- The prior synthesis's "addresses are not strictly stable across Site relocation" failure is fixed by removing Site from the address

## 13. Known unknowns

- **Tree-based routing's actual ceiling** on real hardware under realistic churn is not measured at scale. Yggdrasil's largest verified test is ~750 emulated nodes (CEUR-WS Vol-3790/paper10, 2024).
- **Cuckoo filter false-positive impact** on greedy forwarding decisions at v2 scale is bounded analytically but not measured in this specific configuration.
- **QUIC connection migration's behaviour** under rapid path-quality changes characteristic of mesh links (Starlink LEO handoffs, WiFi HaLow signal-dependent rate-stepping) is not extensively characterised in QUIC's IETF deployment data.
- **PinSketch and Negentropy's behaviour** in the specific role of mesh membership reconciliation (rather than Bitcoin transaction or Nostr event reconciliation) is unmeasured but architecturally equivalent.
- **Lowest-pubkey-wins root grinding** is a v1 accepted risk; the v2 fix depends on admission-layer maturity.
- **mDNS reliability** on real-world Wi-Fi networks with mDNS-suppressing infrastructure (some enterprise APs filter mDNS) is variable; the bootstrap-list fallback handles this but operational tuning may be needed per deployment.

## 14. What we deferred

- **LoRa native routing** — reached via gateways, not run natively
- **IPv6 multicast** — use MLS at the application layer
- **Anonymity overlay** — use Tor or Nym; if mesh-only required, track Outfox
- **Admission-layer-attested root election** (v2)
- **DHT-based bootstrap** (v2)
- **v2 scale validation** (requires empirical work)

## 15. Bottom line

This specification is what the prior synthesis should have been: one tier, one address scheme, one routing primitive, one transport. Everything in it has production deployment evidence (Yggdrasil-style tree routing, PinSketch for Bitcoin, Negentropy for Nostr, cuckoo filters everywhere, QUIC hybrid TLS at Cloudflare).

The prior synthesis's value-add — federation, disaster admission, PQ-aware credentials — is moved to the companion admission-layer specification where it belongs. What remains is a focused, validatable, single-tier mesh routing protocol that can ship and measure at 100 nodes before claiming 10⁵. If that claim survives v1, v2 is worth attempting. If it doesn't, Yggdrasil + Nebula + MeshCore + Sigstore composed by hand is the fallback, and nothing is lost.
