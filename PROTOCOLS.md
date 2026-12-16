# Prudent Protocols — Algorithm Registry and Phasing

**Status:** Design draft, v0.2
**Purpose:** Shared cryptographic algorithm registry and deployment-phasing roadmap for the *Prudent Admission* and *Prudent Mesh* specifications.

## 1. Why this document exists

Prudent Admission and Prudent Mesh share the same cryptographic primitives, the same CBOR/COSE profile, and the same hybrid-signature discipline. Duplicating algorithm identifiers across two specs is a known footgun: when one spec lags behind an IANA allocation update, implementations diverge. This document is the single source of truth for crypto codepoints and the deployment phasing that ties the two protocols together.

Both companion specs reference this document by name where algorithm identifiers are needed.

## 2. CBOR profile

Both protocols use **CBOR per RFC 8949** with the **dCBOR deterministic encoding profile** (draft-mcnally-deterministic-cbor at the time of writing; track for RFC promotion).

dCBOR requires, briefly:
- Map keys in bytewise lexicographic order of their CBOR encodings
- Shortest-form integer encoding
- No indefinite-length items
- No floating-point NaN payload
- UTF-8 strings rejected if invalid
- Tags only where semantically required

Decoders MUST explicitly reject non-conforming encodings at the input boundary.
Signature verification alone does not establish dCBOR conformity, especially for
unsigned outer structure. Encoder-only enforcement is insufficient; round-trip
tests catch encoder bugs but do not replace strict input validation.

**Reference implementations:**
- Rust: `dcbor` crate (Blockchain Commons, BSD-2-Clause-Patent)
- Python: `dcbor-py` (Blockchain Commons)
- Go: `dcbor-go` (Blockchain Commons)
- Swift: `BCSwiftDCBOR`

The locked test corpus defines the byte-equivalence gate. The Rust and Go conformance implementations described in the readiness matrix exercise selected artifacts independently. See [readiness and evidence](docs/readiness.md).

### 2.1 Decoder resource profile (ADR-0086)

Before recursively parsing or allocating a received CBOR value, decoders MUST
enforce the artifact's byte cap and these structural limits:

| Resource | Maximum |
|----------|---------|
| Nested arrays, maps, and tags (root container/tag counts as one) | 32 |
| Total CBOR items, including map keys, values, containers, and tags | 65,536 |
| Entries in one array or key/value pairs in one map | 16,384 |
| One embedded COSE protected-header encoding | 1,024 bytes |

Validation MUST use bounded memory and checked length arithmetic, require
definite lengths and exactly one complete item, and fail before invoking an
unbounded dependency parser. Byte strings are opaque until their schema requires
interpreting their contents. COSE protected headers MUST be checked separately
before COSE parsing; CBOR payloads MUST be checked again when their consumer
decodes them. Empty protected headers do not bypass required algorithm checks.
Per-field schema limits remain mandatory and may be tighter.

## 3. COSE algorithm registry

The pre-release signing profile uses assigned, fully specified algorithms
and selects the required algorithms by artifact.
See the [IANA COSE algorithm registry](https://www.iana.org/assignments/cose/cose.xhtml#algorithms)
and [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html).

### 3.1 Signing algorithms and envelope profile

| Algorithm | Standard | COSE alg |
|---|---|---|
| Ed25519 | RFC 8032 / RFC 9864 | `-19` |
| ML-DSA-44 | FIPS 204 / RFC 9964 | `-48` |
| ML-DSA-65 | FIPS 204 / RFC 9964 | `-49` |

**Strict profile (ADR-0090).** Envelopes are untagged RFC 9052 arrays, with
inline byte-string payloads. All unprotected maps MUST be empty. Hybrid
`COSE_Sign` body protected headers are exactly
`{3: "application/octet-stream"}`; the two signature protected maps are
exactly `{1: -19}` and `{1: -48}` (44) or `{1: -49}` (65), in that order.
The typed receiving operation selects the required pair; neither entry is
optional. There is no outer hybrid `alg`. `COSE_Sign1` has protected headers
exactly `{1: -19, 3: "application/octet-stream"}` and one 64-byte signature;
its uses remain restricted by the artifact's validity/security policy. Status
buckets enforce a positive signed interval of at most 24 hours and nominal
consumption within that interval (ADR-0101 / *Prudent Admission* §3.3). Disaster
activation does not override it; complete outage algorithm coverage remains #79.
ADR-0102 commits authenticated status observations before returning evidence and
retains them across ordinary restart/crash recovery. Local protected-store
formats are separate from the inter-node registry; whole-store restore anchors
and trusted-time uncertainty remain #80/#63.
ADR-0103 requires live injected decision clocks across blocking authorization
work, half-open captured authority/freshness deadlines, and final time checks
before publishing success. Future checkpoint/snapshot observations and deadline
overflow fail closed. This local API discipline neither authenticates a clock
nor supplies uncertainty/restore policy; it introduces no new wire format.
ADR-0105 requires a signed revocation reference on every Capability Delta and
checks its own status before composition. Delta status freshness bounds the same
authority ceiling as VC/TC/Group status; old Delta claims without the reference
are rejected. COSE purpose, algorithms and signing structures remain unchanged.
ADR-0106 rechecks the retained local status of all consumed authorities at final
authentication and cached RAC verification. Its bounded local query supplies
only a restrictive expiry ceiling, never renewed authority or remote freshness;
no wire/storage format or algorithm changes are introduced.

The content type describes an opaque payload (CBOR or canonical JSON, as the
artifact contract requires). The expected application purpose is authenticated
separately. Header extensions, `crit`, `kid`, duplicate/moved headers, other
algorithms, noncanonical encodings, and detached (`nil`) payloads MUST be
rejected. Validate raw outer and embedded CBOR against §2.1 before dependency
parsing. Header bytes must match the exact canonical profile; do not discard
unknown parameters and then reconstruct a different signing input.

**Standard signing computation.** Each leg signs its own RFC 9052 §4.4
`Sig_structure`: `["Signature", body_protected, sign_protected, external_aad,
payload]`; Sign1 uses `["Signature1", body_protected, external_aad, payload]`.
The two hybrid inputs differ because their protected algorithm headers differ.
Both signatures MUST verify against the expected party's corresponding keys.
Do not prehash with a Prudent digest or prepend a tag to the RFC structure.
ML-DSA uses the pure FIPS 204 algorithm with empty ML-DSA context per RFC 9964;
Prudent's context is in COSE external AAD, not the ML-DSA context argument.

**Authenticated purpose/context.** External AAD is
`b"prudent-cose-v1\0" || u64_be(len(purpose)) || purpose ||
u64_be(len(binding)) || binding`. Purpose is a closed, operation-selected
ASCII identifier from the codec registry; binding is at most 1024 bytes and is
supplied from the verifier's expected context. Status snapshots and mutations
bind the expected Site and status catalogue (Admission §§3.5, 8.1). Scoped
admission binds the configured deployment. Enrollment proofs also bind the
witnessed device and issuer base. [Admission bindings](docs/scoped-identity-wire.md#signed-scope-inventory)

Public bootstrap directories bind the configured Site DID in their directory
context (ADR-0136). Root announcements
and peer advertisements bind the exact five bytes of the configured network
GID (ADR-0137). L2 control frames bind the configured 16-byte group ID
(ADR-0138). Other operations may use an empty binding. The authenticated
purpose is mandatory. Consumers must validate signed issuer, audience,
network, and peer fields wherever the artifact defines them. Artifacts
without a checked network field or binding require a separate scoping
decision before the pilot (#62/#79). A verifier MUST NOT select its
expected purpose or binding solely from untrusted envelope content. This is the
maintainer-approved COSE-only L25 amendment (ADR-0087); raw non-COSE signatures
retain their literal tag-and-length-prefix rule.

[ADR-0144](decisions/ADR-0144-rac-member-signing-input.md) specifies the raw
RAC member proof in *Prudent Admission* §7. Ed25519 signs the literal proof tag
followed by a u32 big-endian length and bytes for each challenge field,
including the pinned Site key context. The Site's challenge and RAC use
standard COSE purposes. The separately tagged credential-content digest
excludes detachable transparency metadata.

Receive operations enforce their artifact-specific encoded byte budget;
ordinary codec decoding defaults to 1 MiB. An explicit receiver-selected budget
may support a larger artifact, including the 4 MiB disaster batch. The codec
hard ceiling is a 4 MiB inline payload plus 4096 bytes of framing/signature
headroom. Never obtain a larger receive budget from sender-controlled content.

The purpose registry is closed:

| Artifact | Purpose bytes (ASCII) |
|---|---|
| Issuance proof of possession | `oid4vci-proof` |
| Witnessed device addition approval | `device-addition` |
| Witnessed device rotation approval | `device-rotation` |
| Re-affirmation challenge | `reaffirmation-challenge` |
| Member VC | `member-vc` |
| Cross-Site trust credential | `x-site-trust` |
| Federation group | `federation-group` |
| Capability delta | `capability-delta` |
| Re-affirmation credential | `reaffirmation` |
| Offline offer | `offline-offer` |
| MeshCore PSK envelope | `meshcore-psk` |
| Status bucket | `status-bucket` |
| Status snapshot | `status-snapshot` |
| Status mutation | `status-mutation` |
| DID document companion | `did-document` |
| Disaster officer set | `disaster-officer-set` |
| Disaster log entry | `disaster-log-entry` |
| Disaster batch | `disaster-batch` |
| Root announcement | `root-announcement` |
| Peer advertisement | `peer-advertisement` |
| Bootstrap list | `bootstrap-list` |
| Nebula withdrawal snapshot (ADR-0151) | `nebula-withdrawals` |
| Nebula host key authorization (ADR-0159) | `nebula-host-key` |
| Site root transition successor proof (ADR-0142) | `site-root-successor` |
| Site root transition predecessor approval (ADR-0142) | `site-root-predecessor` |
| Site root transition recovery approval (ADR-0142) | `site-root-recovery` |
| L2 boot nonce | `l2-boot-nonce` |
| L2 group epoch | `l2-group-epoch` |
| L2 pairwise initiation | `l2-pairwise-init` |
| L2 pairwise response | `l2-pairwise-response` |
| TLS key delegation (ADR-0108/0109) | `tls-key-delegation` |

**TLS delegation and live authentication (ADR-0108/0109).** The certificate profile uses
the bounded map in `spec/cddl/tls/key-delegation.cddl`, signed with both identity
signing keys in standard `COSE_Sign` under this purpose. It binds the dedicated
ML-DSA-44 TLS public key, fixed TLS scheme `0x0904`, full four-key thumbprint,
network GID, derived IPv6 address and both validity endpoints. Receive caps are
2048 payload bytes and 5120 encoded-envelope bytes. Every binding comes from
the verifier's expected certificate and local network context. The nonempty
interval is half-open and timestamps fit X.509's four-digit calendar range.
The runtime requires standard mutual ML-DSA-44 CertificateVerify with no
classical fallback, TLS 1.3 and X25519MLKEM768-only key exchange. Client resumption,
server storage/tickets and early data in both directions are disabled. Each new
connection proves possession of the dedicated TLS key. The old raw delegation
and Ed25519 TLS-key path are removed; their raw tag is retired, not reused.
ML-DSA live authentication is not a dual-signature live hedge: failure of ML-DSA
can defeat that proof despite the Ed25519 identity-delegation leg. Independent
#65/#77 review and #79 per-consumer profiles remain required. This transport
profile does not establish application E2E or continuous session authorization.

**Native duplicate-link selection (ADR-0111).** Ordinary completed TLS exporter
label `EXPERIMENTAL-Prudent-Connection-Selection-v1`, explicit empty context,
32 output bytes, then SHA-256 over that output. This unregistered private-use
label is ASCII without NUL. The full digest orders already-admitted connections
only; it is neither an authentication proof nor a signing input. Zeroize the
transient exporter bytes; do not persist or log the digest. See *Prudent Mesh*
§4.1 for connection ownership and simultaneous-dial selection.

The normative shapes live in `spec/cddl/core/cose.cddl`. Prudent-specific
claims are carried in standard COSE. CWT is specified in RFC 8392,
and RFC 9596 defines the COSE `typ` header. Prudent defines its own credential
claims and receiving operations. The Prudent profile provides no generic
CWT-VC wallet interoperability guarantee. See [RFC 8392](https://www.rfc-editor.org/rfc/rfc8392.html)
and [RFC 9596](https://www.rfc-editor.org/rfc/rfc9596.html). Replace pre-release
test and provisioned artifacts with the current profile.

See the [consumer cryptographic profiles](docs/consumer-cryptography.md) for
the path-specific claims and [ADR-0146](decisions/ADR-0146-consumer-crypto-profiles.md)
for the proposed pilot requirements and migration policy.

### 3.2 KEM (key encapsulation) algorithms

| Algorithm | Standard | IANA TLS/COSE | Status | Notes |
|-----------|----------|---------------|--------|-------|
| X25519 | RFC 7748 | TLS 0x001D | Finalised | |
| ML-KEM-768 | FIPS 203 | No standalone COSE KEM identifier used here | Standardised primitive | One component of the configured TLS group |
| X25519 + ML-KEM-768 hybrid | [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) | TLS 0x11EC (X25519MLKEM768) | Registered TLS group | Native mesh uses the TLS group |

Hybrid KEM follows the TLS construction: classical ECDH and PQ KEM run in parallel, shared secrets concatenated, HKDF-Extract feeds the key schedule.

### 3.3 Symmetric algorithms

| Algorithm | Standard | IANA COSE alg | Status |
|-----------|----------|---------------|--------|
| ChaCha20-Poly1305 | RFC 8439 | 24 (ChaCha20/Poly1305) | Finalised |
| AES-256-GCM | NIST SP 800-38D | 3 (A256GCM) | Finalised, NOT used by these specs |
| SHA-256 | FIPS 180-4 | -16 (SHA-256 in COSE hash registry) | Finalised |
| HKDF-SHA-256 | RFC 5869 | N/A (used inline) | Finalised |

**AEAD choice.** Both specs use ChaCha20-Poly1305 universally:
- 3–4× faster than AES-256-GCM on non-AES-NI ARM cores
- Side-channel safe in software implementations
- Uniform behaviour across all node classes (edge to server)
- No per-link cipher negotiation surface

### 3.4 Nonce discipline

For ChaCha20-Poly1305 at the protocols' signing/encryption surface:

- **Per-issuer/per-session monotonic counter**, never random
- 12-byte nonce: 4-byte salt (key-id discriminator) || 8-byte counter
- Counter starts at 0 on session establishment, increments by 1 per AEAD operation
- Implementations MUST refuse to encrypt with a counter that has wrapped (UB on counter reuse)
- Receivers track the highest-received counter per session and reject duplicates within a sliding window of 64 (OSCORE-style replay window)

## 4. Cross-protocol cryptographic identifiers

[ADR-0142](decisions/ADR-0142-scoped-identity-lifecycle.md) proposes scoped
human membership and device-key transitions while preserving this section's
current cross-binding for a device in a network. Its
[wire and test plan](docs/scoped-identity-wire.md) tracks the required
context checks and cutover evidence under #62/#79.

### 4.1 Member device key binding

Both protocols bind a member device to the same four keypairs in the current profile:

```
ed25519_priv, ed25519_pub      ← Ed25519 keygen
mldsa44_priv, mldsa44_pub      ← ML-DSA-44 keygen
x25519_priv, x25519_pub        ← X25519 keygen
mlkem768_priv, mlkem768_pub    ← ML-KEM-768 keygen
```

From these, the member derives one **pubkey thumbprint**:

```
pubkey_thumbprint = SHA-256(
    ed25519_pub ‖ mldsa44_pub ‖ x25519_pub ‖ mlkem768_pub
)
```

Where `‖` is bytewise concatenation in this fixed order. The pubkey thumbprint is:
- The `subject_pubkey_thumbprint` field in admission-layer member VCs
- The identifier in mesh-routing root election (lowest thumbprint wins)
- The identifier in mesh-routing peer advertisements

The IPv6 interface ID uses the same concatenated public-key bytes as HKDF
input, with the configured network GID in the salt. A verifier can therefore
derive the device's expected IPv6 address from the credential's public key
tuple and the configured network GID. A bare address supplies neither the
public keys nor evidence of a valid credential.

### 4.2 Site identity is also one keypair

The target long-lived Site root profile uses this four-key tuple:

```
site_ed25519_priv,  site_ed25519_pub      ← Ed25519 keygen
site_mldsa65_priv,  site_mldsa65_pub      ← ML-DSA-65 keygen
site_x25519_priv,   site_x25519_pub       ← X25519 keygen
site_mlkem768_priv, site_mlkem768_pub     ← ML-KEM-768 keygen
```

The design computes the Site root thumbprint as SHA-256 over the concatenated
public keys. The configured verifier and ADR-0142 transitions currently
authenticate Ed25519 and ML-DSA-44 Site keys through `KeySetBytes`. The
10-year ML-DSA-65 profile and its migration policy remain deployment work.
[Signing profiles](ADMISSION.md#41-signing) · [Site root transitions](decisions/ADR-0142-scoped-identity-lifecycle.md)

### 4.3 No other identity types

The protocols define exactly two identity types: members and Sites. There is no Org, no Federation, no Group. Federation between Sites is by mutual issuance of X-Site Trust Credentials; groups are derived from member capability scopes; there is no separately-rooted identity for collective entities.

## 5. Phasing roadmap

The two specifications are **independently deployable in either order**, but a clean operational sequence is:

### 5.1 Phase 1: admission layer ships first (months 0–9)

The admission layer can ship and provide value without the mesh-routing protocol existing yet. Deployments use:
- The admission layer for federated member admission and revocation
- **Nebula** or **Yggdrasil** as the data-plane IP overlay (admission-layer agents drive Nebula CA / Yggdrasil allowlists)
- **MeshCore** or **community-Reticulum** at any LoRa edge (admission-layer agents drive group PSK rotation)
- **Tor v3 onion services** for sensitive flows

This phase tests the genuinely novel parts (DID-based federation, transparency log, disaster-mode quorum, Re-Affirmation Credentials) against real members on existing data-plane infrastructure. **Most of the design risk is concentrated here.**

### 5.2 Phase 2: mesh routing ships in TOFU mode (months 6–15)

Once admission-layer fundamentals are stable, the mesh-routing protocol ships **independently of admission-layer integration**. Deployments use:
- The mesh-routing protocol with TOFU-pinned peer keys
- Operator-configured bootstrap lists
- No federated admission (operators manage membership out-of-band)

This phase tests the routing fundamentals (tree election, greedy + snake forwarding, PinSketch/Negentropy anti-entropy, QUIC hybrid handshake) without the additional moving parts of admission. **Sybil resistance is acknowledged absent in this phase.**

### 5.3 Phase 3: integrated deployment (months 12–21)

The mesh-routing protocol's admission-layer-integration mode is enabled. Members carry admission-layer VCs; mesh-routing peers verify VCs during the QUIC handshake; admission-layer revocations propagate via mesh-routing anti-entropy. Sybil resistance becomes a property of the integrated system.

### 5.4 Phase 4: scale validation and v2 (months 18+)

Empirical validation of each protocol at the 1,000-node tier. v2 spec drafts begin only after v1 conformance vectors pass on two independent implementations and one deployment reaches 100 active nodes. Candidate v2 features:

- Threshold ML-DSA when standardised (admission-layer Site roots become threshold-PQ-secure)
- DHT-based bootstrap (mesh-routing)
- Admission-layer-attested root election (mesh-routing)
- did:plc-style rotation log (admission-layer)
- Nym integration (admission-layer)
- MLS for group messaging (admission-layer + apps)

### 5.5 Operating modes summary

| Mode | Admission Layer | Mesh Routing | Sybil resistance |
|------|----------------|--------------|------------------|
| **A: Admission only** | Deployed | Not deployed (use Nebula/Yggdrasil) | Via admission VCs |
| **B: Mesh only, TOFU** | Not deployed | Deployed in TOFU mode | None at network level |
| **C: Mesh only, allowlist** | Not deployed | Deployed in TOFU mode + operator allowlist | Allowlist-bounded |
| **D: Integrated** | Deployed | Deployed in admission-integration mode | Federated VC-based |

Each mode is internally consistent. Operators MAY upgrade A → D or B/C → D when ready.

## 6. dCBOR profile compliance notes

dCBOR is a subset of CBOR; the deviations from default CBOR are small but matter for signature verification:

| Permissive CBOR | dCBOR rule |
|-----------------|------------|
| Multiple integer encodings (e.g., `1` as `0x01` or `0x1801`) | Shortest form only |
| Map keys in any order | Bytewise lexicographic order of the encoded keys |
| Indefinite-length arrays/maps | Definite-length only |
| NaN with payload bits set | NaN normalised to canonical NaN; any NaN equality semantics MUST be agnostic to payload |
| Floats stored at wider precision than needed | Smallest float type that exactly represents the value |
| Tag wrapping where unnecessary | Tags only where the receiver needs them for semantics |

Implementations MUST round-trip-verify their encoder output during conformance testing: encode → decode → re-encode → bytewise compare. Mismatch is a determinism bug.

## 7. What this document does not include

- **CDDL schemas:** see each spec's §12.1 / §10.1 (admission and mesh respectively). The CDDL files are the wire contract; this document is the algorithm contract.
- **Conformance vectors:** see each spec's vectors directory. This document does not enumerate vectors.
- **Wire layouts:** see each spec for protocol-specific message shapes.
- **Threat model:** see each spec for protocol-specific threat models. The cryptographic primitives in this document are assumed secure per NIST PQC, RFC 8439 (ChaCha20-Poly1305), RFC 8032 (Ed25519), and the hybrid composition arguments in draft-ietf-pquip-hybrid-signature-spectrums.

## 8. Known unknowns

- **dCBOR standardization** remains open. Future encoding changes require an explicit profile decision and matching conformance vectors. See the [dCBOR Internet-Draft](https://datatracker.ietf.org/doc/draft-mcnally-deterministic-cbor/).
- **Threshold ML-DSA** is a 2027–2029 candidate for standardisation; until it exists, neither spec attempts threshold-PQ signing, by deliberate choice.

## 9. prudent-l2 L2 data-plane registry (ADR-0084)

Registry for the *prudent-l2* end-to-end payload-encryption plane over flat
L2 substrates (first substrate: unmodified batman-adv). prudent-l2 is a
plane-tier artifact (ADR-0084 §1 taxonomy); this section is its codepoint
and constant registry, in the same spirit as §3 for the two original
protocols. The CDDL contracts live in `spec/cddl/l2/`.

### 9.1 Ethertypes

| Value | Use | Allocation |
|-------|-----|------------|
| `0x88B5` | prudent-l2 **data** frames | IEEE 802 Local Experimental 1 — pending a registered ethertype |
| `0x88B6` | prudent-l2 **control** frames | IEEE 802 Local Experimental 2 — pending a registered ethertype |

Frames arriving on the shim path with any other ethertype, and frames that
fail AEAD authentication, are **counted drops** (L11) — there is no
plaintext fallback, ever (ADR-0084 §1).

### 9.2 Data-frame format v1

On-wire layout after the 14-byte Ethernet header (packed binary, NOT CBOR —
`spec/cddl/l2/data-frame.cddl` is a structural enumeration only; the packed
codec's unit tests in the `prudent-l2` crate own round-trip correctness):

| Field | Size | Meaning |
|-------|------|---------|
| `ver \| flags` | 1 B | high nibble version = **1**; low nibble flags |
| `key-epoch` | 2 B | big-endian u16 (see §9.6) |
| `counter` | 8 B | big-endian u64 — the AEAD nonce counter half (§9.4) |
| `ciphertext` | var | AEAD(`inner_ethertype ‖ payload`) |
| `tag` | 16 B | Poly1305 tag |

- **Flags:** bit 0 = group-keyed (1) vs pairwise (0). Bits 1–3 are reserved
  and MUST be zero; a nonzero reserved bit is a counted drop, never
  best-effort parse.
- **AAD** = `dst_mac(6) ‖ src_mac(6) ‖ 0x88B5(2, BE) ‖ ver|flags(1) ‖
  epoch(2, BE) ‖ counter(8, BE)` — 25 bytes. Binds the cleartext header so
  MAC spoofing of an otherwise-valid ciphertext fails authentication; there
  is deliberately no sender-ID field (the cleartext src MAC selects the
  sender key; correctness rests on this AAD binding).
- **L7 caps:** `MAX_INNER_PAYLOAD` = 1502 bytes (1500 MTU + 2-byte inner
  ethertype); `MAX_L2_FRAME_LEN` = 14 + 11 + 1502 + 16 = **1543** bytes.
  Net per-frame overhead ≈ 29 bytes; batman-adv fragmentation absorbs MTU
  overflow (Gate V5 measures the cost at HaLow MTUs).

### 9.3 L2 profile codepoints

| Role | Algorithm | Codepoint | Notes |
|------|-----------|-----------|-------|
| Frame + envelope AEAD | ChaCha20-Poly1305 | COSE 24 | §3.3 universal AEAD choice; an AES-256-GCM alternate codepoint is **deferred to Gate V1** (RK3528A crypto-extensions check) |
| Pairwise + envelope KEM | X25519 + ML-KEM-768 hybrid | TLS `0x11EC`; internal combiner id `0x0F44` | the ADR-0078 concatenation combiner, promoted to `prudent_core::crypto::hybrid_kem`; secret 96 B, public 1216 B, enc 1120 B |
| Control-frame signing | Ed25519 + ML-DSA-44 hybrid | COSE −19 and −48 | `COSE_Sign` two-entry dual-verify (L4). **All four** control frames are hybrid-signed — an epoch persists until the next membership change, past the ≤ 24 h ceiling §3.1 sets for single-algorithm `COSE_Sign1` |
| KDF | HKDF-SHA-256 | inline | info strings in §9.7 |

### 9.4 Nonce discipline and replay window

Reconciles §3.4 with the frame header, which carries only the 64-bit
counter:

- The 12-byte AEAD nonce is `nonce_salt(4) ‖ counter(8, BE)` per §3.4, but
  the salt is **derived, not wire-carried**: every traffic/session key
  derivation is one HKDF-Expand of **36 bytes** = `key(32) ‖ nonce_salt(4)`.
  Cross-key nonce-space separation at zero wire cost.
- Counter starts at 0 per key, increments by 1 per frame; senders MUST
  refuse to encrypt on wrap (counted, `counter_wrap_refused`).
- **Replay window: per-(sender, epoch) sliding bitmap of 1024 frames.**
  This is a documented deviation from §3.4's window of 64: prudent-l2 rides
  a lossy, reordering, multi-hop RF multicast substrate where 64 frames of
  reorder tolerance (≈ a few ms of CoT + voice mix) is operationally too
  tight. Replay hits are counted drops (L11).

### 9.5 Control-frame message types

Control-frame payload (under ethertype `0x88B6`) is a one-byte tag ‖ body,
ADR-0048 style (`spec/cddl/l2/control-frame.cddl`). Every body is a
canonical dCBOR map wrapped in a hybrid-signed `HybridEnvelope44`.

| Tag | Body | CDDL | COSE purpose (§9.7) |
|-----|------|------|-------------------|
| `0x01` | `l2_pairwise_init` | `pairwise-init.cddl` | `l2-pairwise-init` |
| `0x02` | `l2_pairwise_resp` | `pairwise-resp.cddl` | `l2-pairwise-response` |
| `0x03` | `l2_boot_nonce` | `boot-nonce.cddl` | `l2-boot-nonce` |
| `0x04` | `l2_group_epoch` | `group-epoch-envelope.cddl` | `l2-group-epoch` |

Unknown tags are counted drops. Every body map carries `"v": 1` as its
first key per the project CBOR conventions.

### 9.6 Key hierarchy and epoch semantics

- **Epoch:** u16, carried as `uint` and range-checked at decode. Exhaustion
  (wrap past 65535) is a **full re-establishment event** — implementations
  MUST NOT compare epochs modularly.
- **Epoch authority (v1): single distributor.** Only the l2-shim agent
  co-located with the admission issuer originates `l2_group_epoch`
  envelopes; receivers accept only distributor-signed envelopes whose
  `(generation, epoch)` is strictly greater than their current pair. A
  partition without the distributor cannot bump — it also cannot learn
  revocations, so nothing is lost — and same-epoch/different-DEK merge
  collisions are impossible by construction (ADR-0084 Gate Q1).
  Multi-distributor (Disaster-Mode splits) is deferred to v2.
- **Bump policy:** member removal/revocation → mandatory bump; member
  addition → envelope at the **current** epoch, no bump. Bumps are floored
  at `MIN_EPOCH_BUMP_INTERVAL_MS` = **1 000 ms** (the ADR-0083 debounce
  pattern; suppressed bumps are counted, then coalesce on the next tick
  past the floor).
- **Grace window:** receivers accept epochs {e, e−1} for
  `EPOCH_GRACE_MS` = **60 000 ms** after receiving the bump to e. Ahead-
  and behind-window frames are counted drops (`epoch_ahead_dropped`,
  `epoch_behind_dropped`).
- **Boot nonce:** 8 random bytes drawn once per boot (caller-supplied
  randomness, L26), announced via `l2_boot_nonce`. Receivers require
  per-sender `issued_at_ms` monotonicity; non-monotonic replays are counted
  drops (replay is DoS-only — the sender never reuses a nonce — but
  key-flip drop storms must not be inducible).
- **Pairwise rekey tunables:** rekey on admission-state generation change,
  after `REKEY_AFTER_MS` = 3 600 000 ms (1 h), or at the counter soft
  threshold 2⁴⁸ frames. Revocation tears the SA down immediately — no
  grace for unicast.

### 9.7 Control authentication and HKDF info strings

The four control artifacts use the COSE purposes in §9.5 and the RFC
COSE signature structures in §3.1. For each artifact the external
binding is exactly the sixteen bytes of the locally configured L2 group
ID (ADR-0138). Both peers and the distributor use the same ID for a
group. Configure different IDs for independent groups.

HKDF-SHA-256 info strings (each Expand yields 36 bytes =
`key(32) ‖ nonce_salt(4)` per §9.4; all distinct from the MeshCore agent's
`prudent-meshcore-psk-dem-v1` so a Site running both planes never derives
the same key from the same secret):

| Info | Derives |
|------|---------|
| `prudent-l2-pairwise-sk-v1` ‖ direction(1) ‖ transcript-hash(32) | per-direction pairwise session keys (direction `0x00` = initiator→responder, `0x01` = reverse) |
| `prudent-l2-group-tk-v1` | per-sender group traffic key, from ikm = DEK_epoch, salt = `src_mac(6) ‖ boot_nonce(8)` |
| `prudent-l2-epoch-envelope-v1` | the KEM-then-DEM AEAD key inside `l2_group_epoch` |
| `prudent-hybrid-kem-derive-v1` | hybrid-KEM keypair material from ikm (shared with ADR-0078; see `hybrid_kem`) |
