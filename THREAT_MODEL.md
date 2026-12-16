# Prudent — Joint Threat Model

**Status:** Design draft, v0.2 — Milestone 1 privacy requirements and implementation gaps
**Scope:** The combined system formed by *Prudent Admission* + *Prudent Mesh* + *Prudent Protocols*. Each spec carries its own per-layer threat-model section; this document covers the interactions between layers and the integrated-deployment surface that no single spec owns.

## 0. Trusted-community privacy requirements

The pilot requires private, identity-attested communication over internet links
and local networks during internet outages. Surveillance is an anti-goal.
The approved scope selects Prudent Admission, self-managed Nebula and
self-hosted SimpleX, with a plain-LAN control and a native Mesh lab
comparison. Site approvals, field observations and independent review
remain required. These requirements apply to the selected application and
its infrastructure.
[Pilot scope](decisions/ADR-0085-trusted-community-pilot-scope.md)
· [Readiness and evidence](docs/readiness.md)

### 0.1 Assets, roles, and boundaries

Protected assets are conversation content and attachments, private keys and
recovery material, human-to-device bindings, membership/affiliation information,
and association patterns (who communicates with whom, when, and how often).

- **Attesters** may know the membership facts needed for enrollment and recovery.
  Their authority to attest a device does not authorize them to decrypt its
  conversations or silently replace a previously verified correspondent key.
- **Network operators and relays** necessarily observe their local link endpoints,
  sizes, timing, and some routing topology. They must not receive conversation
  decryption keys merely by operating infrastructure.
- **Members** may access only conversations and services explicitly authorized for
  them. Network membership is not conversation membership. A recipient can copy
  or disclose plaintext they legitimately receive; Prudent cannot prevent that.
- **Device endpoints** hold conversation keys. Endpoint compromise exposes the
  content and keys available on that endpoint. Device revocation restricts future
  access according to the enforced policy; it cannot erase already learned data.
- **Auditors** receive the minimum confidential evidence needed for authorized
  issuance/security review. Public transparency must not expose member names,
  affiliation, contact graphs, or conversation events.

A valid router credential attests the router's authorized key, not the person
using a client behind it. The application must authenticate the current
correspondent key and its enrollment/continuity assertion. A previously verified
key change requires an authenticated continuity/recovery event and visible
reverification behavior; a new issuer assertion alone must not silently replace
a verified contact. #62 and #73 implement this boundary for the chosen client.

### 0.2 Required outcomes and evidence

| Requirement | Required control and negative evidence | Current gate |
|-------------|----------------------------------------|--------------|
| Content private from infrastructure | Endpoint E2E encryption; a transit relay/operator cannot decrypt or undetectably alter a selected application's private conversation | #64, #73, #78; link QUIC alone does not provide this |
| Verified correspondent | Application key possession plus verified enrollment/continuity, including client-behind-router and malicious key-substitution cases | #62, #65, #73; membership alone is insufficient |
| Isolated conversations | Per-conversation/group authorization, authenticated senders, and cryptographic removal; another admitted member must fail to decrypt or forge a sender | #73; L2 shared group keys alone do not attest individual senders |
| Scoped identity and recovery | Per-device lifecycle and scoped identifiers, preserving cryptographic cross-binding while avoiding unnecessary correlation | #62, #59; existing four-key IDs remain until an approved migration |
| Effective revocation | Retained credentials fail new access after the selected deadline; existing-session handling, failed apply, and restart are exercised with actual consumers | #67, #71, #72, #80; observation counters are not enforcement evidence |
| Consumer boundary confusion | Use the [per-consumer contract](docs/consumer-enforcement.md), including receiver-side Nebula blocklists, Yggdrasil transit/service controls and Tor's private zero-member posture. ADR-0104 requires complete synthetic observation accounting and labels upstream enforcement unmeasured. | #71/#72/#76/#78; all adapters remain experimental until actual apply/traffic evidence passes |
| Bounded offline trust | Explicit status-age/authority limits, trusted elapsed time, rollback protection, and partition/heal tests | #63, #57, #58; remote revocation is unknowable while disconnected |
| Confidential auditability | Log commitments bind accepted credential assertions; authorized auditors can inspect evidence without publishing membership or activity | #66, #77; UUID-only inclusion is insufficient |
| Minimal telemetry | Capture selected daemon/application diagnostics and prove absence of plaintext, private keys, bearer credentials, and communication-history records | #61, #72, #78; requires chosen-client integration coverage |
| Stated PQ guarantees | Inventory and test authentication, key establishment, recovery, and status paths separately; reject unsupported/downgraded profiles | #65, #79, #77; a PQ credential does not upgrade a consumer's session protocol |

MLS sender-authentication and relay-tampering negatives already exist in
`prudent-mesh/src/group/channel.rs`. They establish properties of that mechanism,
not completed admission identity binding, a mobile client, or a deployed private
communication service. Integration must preserve those properties end to end.

The approved pilot uses SimpleX endpoint encryption for private text and files.
The Site witness identifies the person and checks possession of the device
identity used for enrollment. Both endpoints then compare the current SimpleX
connection code over a separately authenticated channel and confirm it in the
app. Keep the code at the endpoints. Require this check again after replacement
or an unexpected key change. A router's authenticated key covers the router's
link only. See the [pilot scope](decisions/ADR-0085-trusted-community-pilot-scope.md#authority-and-correspondent-verification)
and the [field verification procedure](docs/pilot-field-acceptance.md#verify-the-correspondent-at-the-device).

The routed synthetic trials use two endpoints on separate nodes from the SimpleX
relays. They verify both correspondents, inspect relay-owned files for the
fixture's plaintext, verify rejection of a corrupted queued attachment, and
complete a healthy transfer after the rejection. That checks the selected
application through real transport and relay processes. Observed relay
metadata, physical enrollment and the independent review remain separate
deployment requirements.
[Selected Nebula trial](dev/federation-testbed/README.md#simplex-over-nebula-with-signed-withdrawal)
· [Native Mesh comparison](dev/federation-testbed/README.md#simplex-over-native-prudent-mesh)

### 0.3 Data minimization and retention policy

The native connection lifecycle and admission gate use aggregate counts.
The admission result contains one decision bit. Routine connection logging
omits device identifiers, transport addresses, claimed scopes and
peer-supplied error text (ADR-0132).

The default pilot telemetry policy is aggregate counts and bounded error reasons,
without central per-conversation, per-packet, or per-member communication history.
Do not log message/attachment content, access codes, tokens, access/challenge nonces, private key
material, or human membership labels in packet diagnostics. Operational peer IDs
remain correlatable identifiers and must not be described as anonymous.

The [issuer diagnostic drill](docs/site-enrollment-service.md#check-routine-issuer-diagnostics)
captures both service streams during synthetic issuance, status loss,
authenticated clock recovery and restart. The running issuer reports
source transitions and fixed failure reasons. It omits the measured clock
bounds. Explicit status inspection returns bucket-level metadata to the
operator. Keep these reports and the command arguments separate from
routine telemetry. Each Site must also verify the surrounding supervisor,
proxy and backup configuration.

Per-peer incident diagnostics require explicit local opt-in, access restriction,
a configured byte/age budget, and automatic deletion; a pilot may not enable them
until those bounds and redaction are verified. Such diagnostics are not exported
or centrally aggregated by default. The application/client selection must supply
the concrete retention configuration and log-capture evidence before #61/#78 can
close. Enrollment and recovery records are separate, access-controlled authority
records, not a history of member communications.

This policy limits what the implementation collects. It cannot prevent an
infrastructure operator from independently recording metadata visible on their
own links. Global traffic-analysis resistance and anonymity remain unprovided.
Users must be told what local peers, issuers, operators, and auditors can observe.

## 1. What this document is for

A reader of one spec — `ADMISSION.md` §14 or `MESH_ROUTING.md` §12 — sees only that spec's local threat surface. The genuinely dangerous threats live at the seams: a Verifiable Credential that authenticates a QUIC peer whose IPv6 address derives from a *different* key pair; a Disaster-Mode-issued credential propagated via mesh anti-entropy faster than the issuing Site's retroactive Rekor batch; a revocation mutation visible in the mesh but not yet validated against an inclusion proof.

This document enumerates those seams, names the mitigations that already exist in the specs, and flags the residual risks the federation has explicitly chosen to accept. It is normative for Phase 3 (integrated deployment); the integrated-system gates in `ROADMAP §7` must reject attacks named here.

## 2. Adversary model

The table separates intended controls from known implementation gaps. It is not a
claim that the current prototype defends against every listed adversary. In
particular, issuer governance, measured federation withdrawal, and
independent authentication review remain pilot gates. See
[readiness and evidence](docs/readiness.md).

| ID | Adversary | Capability | Defended? |
|----|-----------|-----------|-----------|
| A0 | Passive network observer | Sees ciphertext + metadata on path | **Yes** — QUIC payload confidentiality |
| A1 | Active on-path | Can modify, drop, inject, reorder; holds no keys | **Yes** — hybrid sigs, TLS 1.3 hybrid KEX, replay windows |
| A2 | Compromised member device | Holds one member's hybrid keypair | **Time-bounded** — revocation + Re-Affirmation cadence |
| A3 | Compromised Disaster officer (single) | Holds one officer's Ed25519 key | **Yes** — N-of-M quorum (default 4-of-7) |
| A4 | Compromised Site root | Holds Site's hybrid signing key | **Incomplete detection and recovery** — content-bound receipts and per-link withdrawal checks constrain retained authority. An issuer holding its trusted signing keys can issue new assertions until verifiers apply the relevant trust or status changes. |
| A5 | Sybil attacker | Generates unlimited identities cheaply | **Conditional** — defended under admission integration; *not* defended under TOFU mode |
| A6 | Quantum-capable adversary | Breaks classical (Ed25519, X25519) | **Path-dependent** — hybrid KEX protects passive collection under its assumptions; mesh live TLS authentication requires ML-DSA-44 with hybrid identity delegation (ADR-0108/0109); its live proof depends on ML-DSA, independent review remains #65/#77, and other consumer/control paths need review (#79) |
| A7 | Global Passive Adversary | Sees all traffic everywhere | **No** — out of scope per Anonymity Trilemma |
| A8 | Federation insider (legitimate Site, turned adversarial) | Issues X-Site TCs, Re-Affirmation Credentials, attests Disaster batches | **Conditional** — each retained link requires status and a receipt. An anchor-issued Group must explicitly authorize a multi-hop path. Publisher completeness, delayed updates and partition recovery still bound enforcement (#67, #80). |
| A9 | Disaster-quorum compromise | ≥N of M officers under partition | **Operational** — geographic distribution, hardware tokens, dual control |
| A10 | Rekor / transparency log operator | Forges inclusion proofs or hides entries | **Split-trust mitigation** — Sites maintain own logs; cross-witnessing in v2 |
| A11 | Legitimate infrastructure administrator or relay | Operates routing/issuance services, sees local topology and metadata, may retain diagnostics | **Content requires endpoint E2E**; default minimization and confidential audit are pilot requirements (§0), metadata hiding is not guaranteed |
| A12 | Malicious conversation recipient | Holds authorized conversation keys and plaintext | Can disclose received content; removal must restrict future epochs, with no promise to erase previously received data |
| A13 | Client behind an authenticated router | Shares the router's network path but has a separate user/device identity | Router possession is insufficient; authenticate the application's correspondent and current device key (#62, #73) |

## 3. Trust assumptions

Stated explicitly so future ADRs can revisit them.

- **The verifier's clock is monotonic and within Roughtime bounds.** Verifiers without a Roughtime source MUST treat all `valid_until` checks as `unknown` and reject by default.
- **HTTPS to a `did:web` URL authenticates the Site DID Document.** Compromise of the Site's TLS certificate is equivalent to compromise of the Site's HTTPS identity provider; v2's `did:plc`-style rotation log mitigates this.
- **The pubkey thumbprint hash function (SHA-256) is preimage- and collision-resistant.** Quantum adversaries reduce this via Grover to ~2¹²⁸ work for preimage and BHT to ~2⁸⁵ for collision; both remain out of reach under the v1 horizon.
- **ML-KEM-768 and ML-DSA-44/65 are IND-CCA2 / EUF-CMA secure** per FIPS 203 / 204 and the security reductions cited therein. The hybrid KEX and two-signature identity construction retain their respective either-component security assumptions. The dedicated ML-DSA TLS live proof has only the ML-DSA authentication assumption; an Ed25519 delegation leg does not hedge a broken live proof.
- **The federation transparency log is publicly auditable.** Any party can fetch the log, verify Signed Tree Heads, and detect mis-issuance retroactively.
- **The dCBOR profile is canonical and decoder-permissive parsing is rejected at the type level** (lesson L2). Any decoder that accepts non-canonical encodings invalidates the signature-binding argument.

## 4. Per-layer threat surfaces

Each subsection names threats, the named mitigation, and the spec section that defines the mitigation. Mitigations marked with **L#** trace to a lesson in `ROADMAP §2`.

### 4.1 Identity layer

| Threat | Mitigation | Spec |
|--------|-----------|------|
| Repeated offline offer presentation | The receiver verifies the pinned issuer and deadline before atomically claiming the issuer and offer ID. The guarantee covers receivers sharing that store. | ADMISSION §6.2, ADR-0139 |
| Member key theft from device | Hardware key storage SHOULD; `ZeroizeOnDrop` on in-memory private keys (L10) | ADMISSION §6.3 |
| Key rotation under partition | Explicitly not promised; documented as residual | ADMISSION §8.5 |
| Pubkey-thumbprint preimage attack | SHA-256 binds the complete keyset; the length of the keyset does not increase the hash's security strength | PROTOCOLS §4.1 |

### 4.2 Credential layer (Prudent Admission)

| Threat | Mitigation | Spec |
|--------|-----------|------|
| Stripping attack (single-sig acceptance) | `COSE_Sign` two-entry envelope, rejected at type level (L4) | PROTOCOLS §3.1, ADMISSION §4.1 |
| Hybrid envelope confusion (e.g., `COSE_Sign1` accepted where `COSE_Sign` required) | The receiving operation requires the exact RFC 9052 envelope shape, protected algorithm headers and authenticated Prudent purpose/context. A hybrid envelope has no outer algorithm. | PROTOCOLS §3.1 |
| Replayed Re-Affirmation Credential | 5-minute challenge window + nonce uniqueness bloom + challenge-ID single-use | ADMISSION §7.2 |
| Status-list staleness causing accepted-revoked VC | The configured nominal providers authenticate signed freshness and retain accepted observations across restart. Trusted time, coordinated recovery and separate disaster limits remain #80/#63 gates. | ADMISSION §3.5 |
| Capability-scope overreach by issuing Site | Authority chain ⊆ parent capability at each link (L8); capability scopes are literal, not hierarchically expanded by default | ADMISSION §11 |
| Forged inclusion proof | Verifier validates proof against cached STH; consistency proof required when advancing STH (L11 — make miss visible) | ADMISSION §3.4 |
| Status-bucket index confusion | Verification binds the authenticated issuer, canonical status-list URL, bucket number and bit index before reading the bit. | ADMISSION §3.3 |
| Adversary-decoded oversized credential | Decode-time size caps on every `Vec<u8>` / `Vec<T>` / `String` (L7) | ADMISSION §12 |
| Bounded-size CBOR causing stack overflow or allocation amplification | Iterative preflight: 32 container/tag levels, 65,536 items, 16,384 entries per container; validate embedded COSE protected headers before dependency parsing (L7, ADR-0086) | PROTOCOLS §2.1 |

### 4.3 Federation layer

| Threat | Mitigation | Spec |
|--------|-----------|------|
| X-Site TC chain forgery | Every link's signature, continuity, authority, validity, status and receipt are checked. Remote updates still depend on publication, distribution and bounded source recovery (#14/#67). | ADMISSION §5.2 |
| Credential disclosure to a rejected link peer | The stock daemon provisions recipients by their full TLS-authenticated identity and selects their configured presentation before disclosure (ADR-0133/0134). A listed recipient can inspect that presentation before final mutual admission. ADR-0097 records the pre-admission risk. The standalone SDK and deployed disclosure policy remain #61 gates. | MESH_ROUTING §7.2 |
| Transitive trust abuse (A → B → C interpreted as A → C) | One current, unrevoked anchor-issued Group must cover the entire multi-hop path; partial declarations cannot be unioned (ADR-0096) | ADMISSION §5.2.1 |
| Evidence expires during source/storage I/O, worker queueing or peer exchange; clocks regress mid-decision | ADR-0103 shares an injected decision clock and observed floor across the operation, captures the earliest authority/status/checkpoint deadline, and rechecks before authorization publication or atomic challenge consumption. Result time leases cannot be extended by later refresh. Clock authenticity/uncertainty, whole-store rollback and session withdrawal remain #63/#80/#72 | ADMISSION §3.3, §7.2 |
| Signed status evidence substituted across lists or bucket numbers | Credential issuer, signed canonical list URL and explicit bucket number must match; common checks rebind every cached use and abort poller updates atomically (ADR-0098). ADR-0101 adds signed half-open <=24-hour freshness and bounded in-process generation/revocation history. ADR-0102 adds authenticated transactional history across ordinary restart/crash recovery. Whole-store restore anchors, key migration and trusted-time/outage policy remain #80/#63 | ADMISSION §3.3 |
| Revoked X-Site TC retained with an unexpired member VC | Production verifier checks every link's own status reference and issuer binding (ADR-0095); freshness/rollback and existing-session withdrawal remain #80/#67/#72 gates | ADMISSION §5.2 |
| Revoked Capability Delta replayed to add or remove scopes | Mandatory signed Delta status reference and production status checks before composition (ADR-0105), including freshness/history and authority expiry. ADR-0106 includes retained Delta status in cached RAC rechecks. Discovery of omitted restrictive Deltas and session reevaluation remain #14/#63/#72. | ADMISSION §11 |
| Foreign signed status bucket substituted for a credential's issuer | Consuming verifier matches the signed bucket issuer to the authenticated member/link issuer; provider still authenticates the bucket signature | ADMISSION §5.2 |
| Cross-Site Re-Affirmation by hostile Site | Stock issuer requires an own-Site-anchored, current authenticated TC/Group path and names the issuing Site (ADR-0100). A trusted issuer can still mis-affirm liveness; local revocation/capability/stale-trust policy remains necessary | ADMISSION §7.3 |
| Cached membership/RAC reused after local authority revocation | ADR-0106 privately retains all checked VC/TC/Delta/Group references and rechecks a coherent local history snapshot before final authentication and each RAC verification. Missing/corrupt state, known revocations and original/retained expiry reject; no source fetch renews cached authority. Remote unknown updates and continuing-session policy remain #14/#63/#72. | ADMISSION §3.3, §7.3 |
| Invalid RAC proofs consuming legitimate challenges, concurrent redemption or unbounded cache growth | Non-consuming lookup, full proof validation then conditional snapshot redemption; bounded retained nonce/ID set rejects overwrite/reuse until expiry (ADR-0099). ADR-0100 requires full membership evidence at both messages, credential-bound proofs/RACs and original/current authority ceilings. ADR-0101 includes consumed status expiry in RAC authority ceilings; ADR-0102 retains status observations across ordinary restart; trusted time, whole-store restore anchors and complete outage policy remain #63/#80 gates | ADMISSION §7.2 |
| Federation Group Credential overreach | Mandatory signed revocation reference and final scope intersection (ADR-0096); withholding optional presented groups is not a global policy, and existing-session withdrawal remains #67/#72 | ADMISSION §5.2.1 |

### 4.4 Disaster Mode

| Threat | Mitigation | Spec |
|--------|-----------|------|
| Single-officer compromise (A3) | N-of-M quorum, default 4-of-7 | ADMISSION §8.4 |
| Quorum compromise (A9) | Geographic distribution, hardware tokens, dual control — **operational, not cryptographic** | ADMISSION §14.2 |
| Retroactive log injection | Disaster log is hash-chained; genesis pins; each entry signed by Site root + officer quorum | ADMISSION §8.4 |
| Disaster-issued credential overreach | ≤30-day validity, no renewal until normal operation; "disaster" marker in the VC | ADMISSION §8.4 |
| Round-replay across partitions | `round_id` is monotonic 8-byte counter; conflicting rounds are detected at reconciliation | ADMISSION §8.4 |
| Officer-set rotation abuse | `DisasterOfficerSet` is itself signed by Site root and published in the DID Document; rotation is auditable | ADMISSION §9 |

### 4.5 Mesh routing

| Threat | Mitigation | Spec |
|--------|-----------|------|
| Address collision (birthday) | ~2⁴⁰ resistance acknowledged; ORCHIDv2 (~100-bit) and CGA Sec≥3 (~2¹⁰⁷) optional for federations | MESH_ROUTING §2.1, §2.2 |
| Root grinding (low-thumbprint attacker) | v1 accepted risk; v2 admission-attested root election (`admin.federation` capability gate) | MESH_ROUTING §3.4 |
| Snake-fallback path through hostile node | Cuckoo demerit on >5% drop rate over 60s; sustained demerit → disconnect | MESH_ROUTING §6.4 |
| Source-routing amplification | **Source routing explicitly rejected**; each hop makes a local forwarding decision | MESH_ROUTING §3.5 |
| Tree-coordinate poisoning | PeerAdvertisement hybrid-signed; receivers validate against the peer's pinned thumbprint | MESH_ROUTING §3.3 |
| RootAnnouncement replay | The actor verifies the configured network ID in COSE external AAD and enforces per-root sequence and freshness. | MESH_ROUTING §3.4, ADR-0137 |
| PeerAdvertisement moved between networks | The actor verifies the COSE binding against its configured network ID before updating the peer table. | MESH_ROUTING §3.3, ADR-0137 |
| L2 control moved between groups | The receiver verifies each control envelope against its COSE purpose and the configured group ID before any control-state update. | PROTOCOLS §9.7, ADR-0138 |
| Re-election storm | Hysteresis: 60s suppression after a re-election; >10 re-elections/hour triggers operator alert (L11) | MESH_ROUTING §6.4 |

### 4.6 Transport (QUIC + TLS 1.3 hybrid)

| Threat | Mitigation | Spec |
|--------|-----------|------|
| 0-RTT replay | RFC 9001 anti-replay semantics; application-layer idempotency required for 0-RTT data | MESH_ROUTING §4 |
| Hybrid KEX downgrade | TLS allocation `0x11EC` (X25519MLKEM768) is the *only* accepted group; classical-only groups rejected | PROTOCOLS §3.2, MESH_ROUTING §4.1 |
| Hybrid identity/control signature downgrade | COSE verification requires both Ed25519 + ML-DSA-44 legs (L4). The separate standard TLS live proof requires ML-DSA-44 in both directions, no classical fallback/resumption/0-RTT (ADR-0108/0109). It depends on ML-DSA, rather than a dual-signature live hedge; #65/#77 review remains required. | PROTOCOLS §3.1, MESH_ROUTING §4.1 |
| Connection migration spoofing | QUIC path validation per RFC 9000 §8 | MESH_ROUTING §4.2 |
| Self-signed cert / address binding bypass | Subject CN MUST equal the IPv6 address derived from the cert's hybrid public key per MESH_ROUTING §2.1 | MESH_ROUTING §4.1 |

### 4.7 Anti-entropy

| Threat | Mitigation | Spec |
|--------|-----------|------|
| PinSketch amplification | Per-peer 1 attempt / 30 s; capacity hard cap 1,024 elements | MESH_ROUTING §6.4 |
| Negentropy batch amplification | Per-round 64 KB hard cap; sessions exceeding aborted | MESH_ROUTING §6.4 |
| Cuckoo FPR exploitation (black-hole) | Drop-rate demerit at 5%/60s; sustained demerit → disconnect (L11 visibility) | MESH_ROUTING §6.4 |
| Mutation feed forgery | Each mutation `COSE_Sign1`-signed by Site root; feed entries logged to Rekor | ADMISSION §3.5 |
| Reconciliation desync between Rekor and anti-entropy | Cross-validation gate: mutation must match Rekor inclusion proof before action | (Phase 3B gate) ROADMAP §7.1 |
| Sketch element truncation collision exploited at security gate | Truncated `pubkey_thumbprint` (64 bits) used for reconciliation **only**; security decisions check full pubkey (L9) | MESH_ROUTING §6.2 |

### 4.8 Bootstrap

| Threat | Mitigation | Spec |
|--------|-----------|------|
| mDNS poisoning | mDNS is unauthenticated; the QUIC handshake (hybrid sig) is the authentication boundary | MESH_ROUTING §5.1 |
| Hostile bootstrap list | Use a Site-signed discovery directory for public distribution. The daemon checks the configured Site and network pins at load and the signed validity window at load and during new dials (ADR-0136). The member-signed SDK format carries path and Group evidence and requires restricted distribution (ADR-0097) | MESH_ROUTING §5.2, §5.3 |
| Discovery exhaustion | 10 new QUIC handshakes / minute per source IP; exponential backoff on failure | MESH_ROUTING §6.4 |

## 5. Combined-system surfaces (Phase 3)

These are the genuinely new threats that arise when both protocols are deployed together. None are addressed by either spec in isolation; all are normative for Phase 3 integration tests.

### 5.1 Credential, link identity, and transit origin

A peer can present a member credential issued to another device or claim an
overlay address inconsistent with its authenticated keys. The QUIC certificate
binds the link key, full identity, and derived overlay address within the
configured network GID. Admission over that link requires the verified member
credential's full subject thumbprint to match the TLS-authenticated identity.
See [the Mesh link profile](MESH_ROUTING.md#41-quic-with-tls-13-hybrid-handshake-inter-peer-link)
and [admission-integrated trust](MESH_ROUTING.md#72-admission-layer-integration-mode).

For transit data, QUIC authenticates the adjacent peer that supplied the packet.
The inner IPv6 source address is an assertion in the forwarded packet. Neither
the adjacent peer's authenticated identity nor that source address proves the
packet's original sender. The receiving application must verify its remote
endpoint's key and the key's enrollment or continuity evidence before
attributing sensitive content to a correspondent.

### 5.2 Revocation skew between anti-entropy and Rekor

A revocation mutation propagates through mesh anti-entropy faster than the issuing Site's mutation-feed entry is included in Rekor. A mesh peer accepts the revocation locally but cannot prove it against the transparency log; an audit-only verifier may reject the revocation as un-witnessed.

**Mitigation.** `ROADMAP §7.1` (Phase 3B) explicitly gates revocation propagation on Rekor inclusion proof match. Mesh anti-entropy carries the mutation **and** its inclusion proof together; receivers that cannot validate the proof treat the mutation as advisory until proof arrives. The Phase-3B test gate measures p95 < 90 s end-to-end across a 1k-node federation.

### 5.3 Disaster-issued VC propagating outside the partition window

A Site declares Disaster Mode and issues credentials. Before retroactive Rekor reconciliation completes, a mesh peer in a non-partitioned region of the federation receives the Disaster VC via anti-entropy. The peer's local Rekor cache cannot verify the inclusion proof (it doesn't exist yet); the peer's revocation-cache TTL is the *nominal* 24 hours, not the *Disaster* 30 days.

**Mitigation.** Disaster-issued VCs carry the `"disaster"` marker (ADMISSION §8.4). Mesh-side verifiers extend cache TTL to 30 days **only** when the VC's issuing Site has declared Disaster Mode in a signed snapshot the verifier has received. Cache-TTL alignment is enumerated as a Phase-3D conformance test.

### 5.4 Sybil escalation across mode transitions

A network deployed in TOFU mode for an extended period accumulates ad-hoc identities. When the network upgrades to admission-integrated mode, those identities must rotate cleanly. An attacker who established TOFU pinning under multiple Sybil identities could leverage the pinning to delay or confuse the rotation, retaining mesh presence after admission would have rejected.

**Mitigation.** Operators MUST issue rotation events as a coordinated step: TOFU pins are flushed and replaced with VC-derived bindings during an upgrade window. The Phase-3A test gate includes a "TOFU → admission" transition scenario with a known-Sybil set; all Sybils must be evicted within 24 hours of admission activation.

### 5.5 Cache-TTL alignment between layers

Admission cache TTL (24h nominal) and mesh cache TTL (24h nominal) are configurable independently. An operator who misconfigures one without the other creates a window where admission state and mesh state disagree: a revoked VC may still authenticate a peer in the mesh, or a revoked peer may still appear in the mesh routing table after admission has dropped it.

**Mitigation.** Configuration validation: the runtime refuses to start if admission cache TTL > mesh cache TTL. The runtime logs a warning if the two differ by more than 50%. Documented in operator runbook (Phase 1D / Phase 2F deliverable).

### 5.6 Disaster Mode officer-quorum + Sybil

Under partition, an attacker who controls N of M officers (A9) AND has access to TOFU pinning (no admission integration on this partition) can issue Disaster credentials and have them accepted without further cross-verification. This is the strict worst case for the integrated system.

**Mitigation.** Operational only: geographic distribution of officers, hardware tokens, dual-control gates. **No cryptographic mitigation exists in v1.** Documented in `ADMISSION §14.2` and `ROADMAP §11`. Threshold-PQ signatures would convert this to a cryptographic guarantee in v2.

## 6. Explicit non-goals

Stated so future contributors do not propose extensions that violate them.

- **Anonymity.** Use Tor v3 or Nym carried as applications over Prudent Mesh. The on-path confidentiality story is the QUIC payload only.
- **Global Passive Adversary resistance.** Per the Anonymity Trilemma, low-latency low-bandwidth source-suppression cannot give GPA resistance.
- **IP-address hiding from network observers.** This is the Internet's design, not a protocol failure.
- **LoRa coverage.** LoRa is reached via explicit gateways; this protocol does not run on LoRa radio frames.
- **Single-Site root compromise prevention.** Mitigated by transparency log audit, not prevented. Threshold-PQ signing in v2 narrows but does not close this.
- **Coordinated key rotation under partition.** Trying to coordinate cryptographic root rotation under partition has no clean solution we trust.
- **Traffic-analysis resistance beyond Maybenot.** Maybenot v2 padding machines are the integration point; custom padding is not in scope.
- **Sybil resistance in TOFU mode at the network layer.** A patient attacker is not rate-limit-bounded. Strong Sybil resistance requires admission-layer integration.

## 7. Residual risks the federation explicitly accepts

These are not bugs to fix; they are bounds that have been weighed against the cost of closing them.

- **Yggdrasil-class scaling ceiling.** v1 100-node target is conservative; v2 1,000-node target requires empirical validation; v3 10,000+ is open research. Documented in `MESH_ROUTING §11`.
- **Quantum-adversary timeline uncertainty.** Recorded-session confidentiality
  requires at least one key-establishment component to remain secure against
  the later adversary. Classical security only at handshake time does not
  protect recordings if both components can subsequently be broken. Authentication,
  forward secrecy, and post-compromise recovery must be assessed per path (#79).
- **Disaster-quorum operational, not cryptographic.** N-of-M officer signing is co-signature, not threshold cryptography. A compromised quorum issues valid credentials; defence is operational.
- **`did:web` ties identity to HTTPS/DNS authority.** TLS-CA compromise or DNS hijack equals Site DID compromise. v2 `did:plc`-style rotation log narrows this.
- **Truncated thumbprint in PinSketch is non-binding.** A 2³² birthday is reachable today; mitigated by always checking full pubkey at security gates (L9). The reconciliation outcome may be incomplete on collision; reconciliation re-runs on the next cycle.
- **2⁴⁰ birthday on the bare IPv6 IID** (without ORCHIDv2 / CGA). Federations that need stronger collision resistance opt in to the optional addressing modes per `MESH_ROUTING §2.2`.

## 8. Threat-modelling discipline going forward

- **Every ADR that adds behaviour to a threat-surface MUST update this document.** No exceptions; the diff demonstrates the threat-modelling pass happened.
- **Every Phase exit gate includes a threat-modelling review.** Specifically: Phase 1D, Phase 2F, Phase 3A, Phase 3B, Phase 3C, Phase 3D in `ROADMAP §5–§7`. A gate cannot pass with unresolved STRIDE items.
- **Conformance vectors include a negative case for each named attack.** Stripping, replay, downgrade, capability overreach, chain break, mismatched binding, stale STH, oversized decode, root grinding, snake exploitation, cuckoo black-hole, mutation forgery. The `spec/vectors/negative/` directory is the canonical inventory.
- **"Make unknown visible" (L11) is a security control.** Every silent-drop path (cuckoo FP, status-list miss, parse truncation, unknown sender) becomes a metric. Counters drifting from reality is the precondition for the next class of attacks; surfacing them is half the defence.
- **A red-team pass precedes each public spec freeze.** v1 freeze of `ADMISSION.md` and `MESH_ROUTING.md` requires an external red-team review whose findings are folded into this document.

## 9. Cross-references

- Per-layer threat models: `ADMISSION.md §14`, `MESH_ROUTING.md §12`
- Cryptographic primitives and codepoints: `PROTOCOLS.md §3`, §4
- Lessons learned governing security behaviour: `ROADMAP §2.2` (L7–L12), `ROADMAP §2.4` (L18 madsim seeds as regression vectors)
- Adversary capability assumptions in cryptographic primitives: FIPS 203 §5, FIPS 204 §5, RFC 8032 §8 (in `research/`)
- Anti-pattern reference (do not implement): `research/stainton-kem-sphinx-2023/`

## 10. Bottom line

Prudent does not claim novel cryptographic security results. It claims that **the composition** of well-understood primitives, with disciplined cross-protocol identity binding, transparency-logged credential issuance, partition-tolerant revocation, and explicit boundaries around what the system does *not* protect, produces an open-source admission-and-routing stack that is honest about its threat model. The integrated-system seams enumerated in §5 are the parts no individual spec owns; closing them is the work of Phase 3.
