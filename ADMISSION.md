# Prudent Admission — Federated, PQ-Aware Admission and Key-Rotation Layer

**Status:** Public draft, **v0.9** (Phase 1E in progress)
**Scope:** Control plane only — issues, distributes, and revokes credentials consumed by existing data-plane overlays
**Companion documents:** *Prudent Mesh* (data plane), *Prudent Protocols* (shared crypto IDs, phasing roadmap)

## 0. v0.9 release notes (Phase 1D close-out)

This is the first public draft. Every credential type, the federation graph, status-list pipeline, transparency-log integration, Disaster Mode, the four consumer agents (Nebula / Yggdrasil / MeshCore / Tor), discovery, snapshot signing, and operator metrics are designed and Rust-implemented through Phases 1A–1D. What shipped against this spec, by ADR:

- Phase 1A (ADR-0010 … 0017) — verifier core, transparency client, did:web resolver, capability + status-list + credentials wire types, chain walker, federation-group expansion.
- Phase 1B (ADR-0018 … 0023) — RAC challenge-response server, OID4VCI Pre-Authorized Code Flow issuer, offline (QR-bound) credential offer, Disaster Mode (wire types + officer quorum + issuance + walt.id interop gate), review follow-ups.
- Phase 1C (ADR-0024 … 0029) — `Agent` trait + `RevocationPoller`, four consumer agents (Nebula, Yggdrasil, MeshCore, Tor), 5-Site federation testbed with p95 propagation gate.
- Phase 1D (ADR-0030 … 0036) — conformance vectors, X-Site Trust Credential issuer, Federation Group issuer, cross-credential L25 domain separation (ADR-0033 closing a pre-existing gap), push/pull X-Site TC chain discovery, status snapshot daily-signing automation, operator metrics + `/metrics` HTTP scrape.

Phase 1D close-out is **ADR-0037**.

### Release gates

- The Phase 1D close-out recorded Rust credential fixtures and schemas.
- Phase 1E requires independent parity across every retained artifact before
  v1.0. The Go module covers selected parts of the contract. See
  [readiness and evidence](docs/readiness.md).

The 30-day external-deployment soak from the original ROADMAP §5.1 gate remains a per-release operator activity on dedicated infrastructure; the 5-Site testbed (ADR-0029) ran a 1-hour smoke at Phase 1C close-out with p95 = 29.9 s (target 60 s).

### Current COSE signing discipline (ADR-0090)

All COSE artifacts use the strict RFC 9052 profile in *Prudent Protocols* §3.1:
each signature authenticates its protected headers, payload, and operation-selected
Prudent purpose/context through external AAD. Hybrid artifacts require both
signatures. The pre-release payload-digest COSE profile and helpers are removed;
there is no legacy verification fallback. This also covers `ReAffirmChallenge`
and OID4VCI proof envelopes. Inline raw signatures retain their separate L25 rules.

## 1. What this is and what this is not

**This specification defines the federated, partition-tolerant admission layer that no existing tool provides.** It issues credentials that downstream consumers — Nebula's CA, Yggdrasil's peering allowlist, MeshCore/Reticulum group keys, Tor v3 onion client auth — use to admit, authenticate, and revoke members across organisational boundaries. It is a control plane. It does not route, transport, or carry user traffic.

**This specification does not** define an IP overlay (use Nebula or Yggdrasil), a transport (use QUIC), a LoRa edge protocol (gateway via MeshCore or community-Reticulum), or an anonymity overlay (use Tor v3 or Nym). It does not provide threshold post-quantum signatures (the primitive is not yet standardised; we substitute transparency-logged HSM-protected per-Site roots).

**The genuinely novel hard problem.** Headscale needs an online controller for admission. Nebula's CA is per-deployment but cannot federate. SCION's TRC is federated but AS-scale and heavyweight. libp2p's PSK is symmetric. None of these solve disaster-mode admission across federated organisations with PQ-aware credentials. This specification does.

## 2. Architecture

A federation of independent Site Trust Roots, each a self-sovereign DID with transparency-logged credential history. **There is no global root.** Sites federate by mutual Cross-Site Trust Credentials; trust is many-to-many.

```
                      [Sigstore Rekor v2 — transparency log]
                                     ↑ (all issuances logged)
                                     |
   +------------+         +------------+         +------------+
   |  Site A    |◄───────►|  Site B    |◄───────►|  Site C    |
   |  did:web   |  X-Site |  did:web   |  X-Site |  did:web   |
   |  HSM-root  |   TCs   |  HSM-root  |   TCs   |  HSM-root  |
   +------------+         +------------+         +------------+
        │                       │                       │
   Member VCs              Member VCs              Member VCs
        │                       │                       │
        ▼                       ▼                       ▼
   ┌─────────────────────────────────────────────────────────┐
   │ Consumers (each runs an admission-layer agent):         │
   │  • Nebula CA → derives short-lived host certs           │
   │  • Yggdrasil peering allowlist → regenerated from VCs   │
   │  • MeshCore/Reticulum gateways → group PSK rotation     │
   │  • Tor v3 onion services → client auth keys             │
   │  • (Optional) Nym credentials → anonymous service auth  │
   └─────────────────────────────────────────────────────────┘
```

## 3. Trust model

### 3.1 Per-Site DID roots, no global root

Each Site is identified by a W3C DID 1.1 (CR March 2026). Recommended method:

- **`did:web` for v1.** Operationally trivial; signing keys published at a well-known HTTPS URL; rotation requires updating the DID Document.
- **`did:plc`-style key-rotation log for v2.** Append-only log of key rotations published alongside the DID Document; rotation events are auditable without requiring a centralised registrar.

There is no Org-root, no Federation root, no global signing ceremony. Federation is by mutual issuance, not hierarchical descent.

### 3.2 Membership Verifiable Credentials

Members hold Site-issued credentials in Prudent’s custom deterministic CBOR profile, carried in standard COSE per *Prudent Protocols* §3.1. The current string-keyed payload is not an RFC 8392 CWT or a standards-conformant W3C VC serialization. JSON-LD issuance and general wallet interoperability are not implemented or established; the enrollment API below is a Prudent-specific profile.

A Member VC carries:

| Field | Type | Description |
|-------|------|-------------|
| `vc_id` | UUIDv7 (16 B) | Unique credential identifier |
| `issuer` | DID URI | Issuing Site DID (e.g., `did:web:site.example`) |
| `subject_pubkey_thumbprint` | bytes(32) | SHA-256 over the member's hybrid pubkey concatenation `(ed25519_pub ‖ mldsa_pub ‖ x25519_pub ‖ mlkem_pub)` |
| `subject_keys` | KeySet | The four public keys themselves (signing + KEM, classical + PQ) |
| `capabilities` | Scope[] | Capability scopes per §11 |
| `valid_from` | epoch ms | Issuance time |
| `valid_until` | epoch ms | Expiry (typically issuance + 1 year) |
| `status_list_ref` | StatusListRef | `(bucket_url, bucket, bucket_index)` reference per §3.3 |

The whole VC is COSE_Sign with the hybrid issuer signature per §4.1.

### 3.3 Revocation: bitstring status list with bucket rollover

**Primary mechanism: W3C Bitstring Status List 2025 with bucket rollover.**

A single Bitstring Status List has practical limits (the spec recommends ~131,072 entries per list, ~16 KB compressed). For Sites exceeding this, status lists are **bucketed**:

- Each VC is assigned a `(bucket, index)` tuple at issuance
- Each bucket is a separate signed bitstring at a deterministic URL: `https://site.example/status/{bucket}.cbor`
- Bucket size is configurable per Site; the recommended default is `2^17 = 131,072` entries per bucket
- Buckets fill in issuance order; when the active bucket fills, a new bucket is created and becomes active
- Frozen buckets are immutable in size (the index allocation is fixed) but the underlying bitstring remains mutable — revocation toggles bits, never unsets them
- Verifiers cache frozen buckets aggressively; the active bucket is fetched fresh on each verification or via a published mutation feed (§3.5)

**Authenticated reference binding (ADR-0098).** Each signed `StatusListRef`
is exactly `{ "bucket_url": tstr, "bucket": u32, "bucket_index": u32 }`.
The URL is at most 512 UTF-8 bytes. It becomes an authenticated logical list
identifier only when the returned signed bucket carries the same `bucket_url`.
Compare issuer, full canonical URL and bucket number on every use, including
cache hits; different list namespaces may reuse a number. Physical mirrors/file
adapters retain the canonical signed URL. Changing that identifier requires
credential reissuance and is not an implicit cache migration. Reject a missing
number, foreign issuer or wrong bucket; never infer the number from the URL or
default an old reference to zero. The common revocation poller applies the same
checks before emitting any state; a mismatch preserves its previous snapshot
and fails the whole tick. Per-bucket failure isolation remains #57's decision.
This binding does not establish freshness or prevent same-bucket rollback;
#80's signed time, durable generation/known-revocation and production-source
gates remain required.

**Bucket-rollover claim payload** (exactly ten fields, wrapped in RFC COSE
with the expected `StatusBucket` purpose/context; the signature is outside
this payload per *Prudent Protocols* §3.1):

```
StatusListBucket = {
  "v": 1,
  "bucket": <uint, monotonic within the logical list>,
  "bucket_url": <canonical logical list URI, at most 512 UTF-8 bytes>,
  "issuer_did": "did:web:site.example",
  "size": <uint, number of entry slots>,
  "frozen": <bool>,                 // true once the bucket can no longer accept new VCs
  "issued_at": <epoch ms>,
  "valid_until": <epoch ms, positive interval at most 24 hours>,
  "generation": <u64, increment for every publication including refresh>,
  "bitstring": <bstr, GZIP-compressed bitstring per Bitstring Status List 2025>
}
```

**Signed freshness (ADR-0101).** Every status consumption supplies the expected
issuer, complete reference and current caller time. Accept only
`issued_at <= now_ms < valid_until`, with a positive signed lifetime of at most
24 hours. Re-reading a file or freezing allocation does not extend validity.
The stock signed provider atomically rejects generation rollback, changed
same-generation payloads, publication-time regression, size changes, unfreezing
and cleared known revocations. Rejected updates preserve history.
Membership/RAC authority is also capped by every consumed bucket's signed expiry.
The poller preserves its existing all-or-nothing publication behavior on failure.

**Authorization time boundaries (ADR-0103).** Membership verification, RAC
issuance, polling and peer admission use a live caller-injected clock through a
shared `DecisionTime` context. A timestamp captured before source/storage I/O or
worker dispatch is insufficient. Sample after blocking work, reject observed
clock regression, and require current time strictly before the earliest consumed
VC/TC/Group/Delta expiry, status expiry and checkpoint freshness deadline before
publishing success. Status consumption also resamples around fetch/inflation.
Raw-time evidence queries remain snapshots, never application grants.

Authenticated membership, application verification and RAC liveness results
carry private time validity. `check_time()` checks that captured deadline and
clock floor; it does not fetch new revocations or recompute capability policy.
Refreshing a source cannot extend an already-verified result or an issued
challenge's original authority. Peer admission rechecks after the symmetric
result exchange and at the local registration boundary, after queued capacity
and relevant locks are acquired. A disaster snapshot also supplies an outer
half-open deadline and cannot be future-dated. Existing-session enforcement and
queued downstream consumers remain #72 delivery gates.

**Retained local status (ADR-0106).** Before completing authentication and each
RAC verification, the verifier MUST recheck every consumed VC/TC/Delta/Group
issuer/URL/bucket/index against a coherent retained local snapshot. The private
cached membership retains 1–97 checked references. A provider MUST implement this
query explicitly; there is no default success, empty-history or remote-fetch
fallback. Known revocations, missing/corrupt state and observation-time rollback
reject the decision. Reauthenticate selected disk observations at their original
accepted times; expired retained revocations remain authoritative denials.
The earliest retained status expiry can further tighten the original captured
ceiling, but cannot renew it. Recheck live time after the query. This is a local
point-in-time observation; updates after its read point require renewal or
withdrawal under the consumer's session policy (#72).

The poller checks end-time status validity, culls members that expire during
fetching and atomically publishes time/generation/active-set accounting. Failed
time checks preserve its prior publication (#57); they do not establish that
existing sessions have been withdrawn. All clock values here remain caller
assertions: authenticated time, uncertainty, reboot continuity and external
rollback anchors are separately required by #63/#80.

**Durable observations (ADR-0102).** History is an explicit storage choice.
Production seeded daemon provisioning MUST use the existing configured protected
store; missing, corrupt, mismatched or incompatible state MUST fail closed,
without a memory fallback or automatic initialization. Persist the full signed
bucket, configured signing-key provenance and accepted observation time before
returning a bucket. Transactions compare the latest committed observation across
connections, enforcing a global accepted-time floor and all the constraints
above. Re-authenticate retained records against configured pins on open. Expired
observations still prevent known-revocation rollback; they never become fresh
authorization evidence. Pin changes require a separately authorized migration.

The bounded SQLite store uses durable WAL commits and retains at most 1024
bucket identities / 16 MiB inflated status bits without eviction. Its local SQL
and CBOR contracts are `spec/local/status-history.sql` and
`spec/cddl/local/status-history.cddl`. Explicit initialization binds a nonzero
32-byte namespace ID and refuses overwrite. See `docs/status-history.md` for
operator setup, failure handling and the protected-filesystem assumption.
Memory history is explicitly selected for simulations or process-lifetime SDK
consumers, and provides no restart guarantee. Async production verification and
polling dispatch blocking history/source work off the async executor.

Ordinary restart/crash recovery does not detect restoration of an entire older
database and its configuration. External monotonic anchors, authorized restore,
key-epoch migration, trusted-time uncertainty, post-I/O time validation and full
cold-start provenance remain #80/#14/#63 gates.
Disaster activation does not extend this Ed25519 bucket's signed lifetime.
The 30-day outage goal requires separately authenticated, explicitly authorized
snapshot/policy evidence and algorithm coverage (#63/#79); this nominal check is
not a completed outage admission policy or existing-session withdrawal (#72).

**Partition tolerance: Re-Affirmation Credentials.** See §7 for the wire-level challenge-response protocol.

### 3.4 Content-bound transparency and private detached receipts

All Site-issued credentials, Cross-Site Trust Credentials, Federation Group
credentials, Capability Deltas, status mutations and disaster-reconciliation
batches MUST use the content-bound convention in ADR-0091 and
`spec/cddl/credentials/transparency-bundle.cddl`. Sites MAY operate federation
and Site-local Rekor v2 logs. Public logging MUST NOT disclose credentials,
membership identifiers, relationship lists, or commitment openings.

**Sign, commit, log, attach.** Sign the complete canonical artifact using its
operation-selected COSE purpose/context first. The signed claim contains no
`transparency_proof`. Package the exact COSE bytes, a private fresh 32-byte
opening, and a detached receipt in the appropriate `logged_hybrid44`,
`logged_hybrid65`, or `logged_sign1` bundle. No UUID-only proof or embedded-proof
profile is accepted. A receipt can be refreshed without changing the signed
artifact; it cannot transfer to a newly signed replacement.

The private commitment preimage is `b"prudent-transparency-v1\0"` followed by
five fields, each prefixed by its length as an unsigned 64-bit big-endian integer:

1. Expected COSE external AAD (the authenticated purpose/context from *Prudent Protocols* §3.1).
2. Authenticated issuer's full four-key identity thumbprint (*Prudent Protocols* §4.1).
3. Expected log ID.
4. Fresh 32-byte secret opening.
5. Exact encoded COSE artifact, including protected headers and every signature.

Use SHA-512 and an independent, per-entry, unprivileged Ed25519ph anchor key
(RFC 8032, empty context) to submit this commitment through Rekor v2
`hashedrekord` 0.0.2 (`SHA2_512`, `PKIX_ED25519_PH`). The root/member signing
key MUST NOT be used as the anchor. The log sees the blinded digest, ephemeral
anchor signature and SPKI public key. An anchor has no admission authority.
Compute the RFC 6962 leaf as SHA-256 over `0x00 || canonicalized Rekor entry`
(RFC 8785). Never hash the UUID or the digest alone as the leaf. The exact JSON
entry/request contract and reciprocal Rust/Go witnesses are specified in
ADR-0091. Caller-supplied entropy keeps library and simulation behavior deterministic.

**Receipt.** The detached receipt contains the anchor public key/signature and
an inclusion proof: full log ID, leaf index, at most 32 sibling hashes, and a
checkpoint reference containing only tree size and root hash. The log ID is the
full C2SP checkpoint-key identifier (SHA-256 of the pinned verifier name, newline,
and algorithm-prefixed key bytes), not the short note-signature hint. Signed
checkpoint notes are authenticated separately against the configured log key
and origin. Receipt-provided timestamps, signatures or roots cannot establish
checkpoint trust or freshness.

**Verifier behavior.** Strictly decode the bundle and claim; authenticate the
issuer through local trust or the verified chain; verify both hybrid signature
legs with the expected purpose/context; and retain the ordinary validity,
revocation and capability checks. Recompute the commitment using those
**authenticated** issuer keys, the expected context/log, the presented private
opening and exact COSE bytes. Verify the anchor and reconstructed canonical
Rekor entry. Check its inclusion against a fresh independently authenticated
checkpoint. Every accepted federation link, group and delta needs the same
check under its own authenticated signer. Any changed claim, signature,
issuer/key context, opening, purpose or log invalidates the original receipt.

**Checkpoint and cache rules.** Authenticate C2SP notes, preserve the pinned
origin and key, and enforce monotonic tree size with equal-size root equality.
In the process-local cache, a checkpoint with unchanged size and root retains
its original observation time and deadline (ADR-0119). A forward advance
requires a nonregressing observation time. Online fetch records the
observation after receiving the bounded response from the configured HTTPS
origin. The normal and durable checkpoint histories use a 24-hour freshness
window. The programmatically selected mesh snapshot verifier constructs a
separate cache with its own 30-day ceiling. Verification of an individual
disaster authorization leaves both profiles unchanged. See
[ADR-0147](decisions/ADR-0147-isolate-disaster-verification.md). The cache
exports the actual consumed checkpoint's
half-open freshness deadline. Future observations and overflowing deadlines
fail closed (ADR-0103); an unsigned observation field is not a time attestation.
Use the verifier's configured local observation source, never a presenter's
claimed observation time. Authenticity/uncertainty of that clock remains #63. A receipt for another checkpoint
must be refreshed to the selected authenticated checkpoint or verified using
an authenticated append-only consistency path. The stock daemon's durable mode
verifies proofs for checkpoint advances and retains a bounded chain of up to
32 prior checkpoints (ADR-0123/0124). It can verify a receipt against that
retained chain. An older reference outside the retained chain needs updated
proof material. The process-local cache accepts receipts against its selected
checkpoint. Independent continuity across whole-store recovery, deployment
witness policy and distribution beyond the retained history remain #14/#63 gates.

**Checkpoint input profile (ADR-0093).** The current log pin uses the C2SP
Ed25519 signature type `0x01`. The complete note is at most 16 KiB, with at most
100 signatures, 255-byte key names, 512-byte origins, 4096-byte text/signature
lines, and 32 extension lines; an encoded verifier key is at most 4096 bytes.
Enforce byte/count bounds before the upstream note/checkpoint parsers allocate
fields. Canonical decimal sizes, padded base64, fixed eight-character lowercase
hexadecimal verifier hints, and complete framing are mandatory. Reject repeated
(signer name, key ID) pairs even for unknown witnesses. Unknown signer pairs do
not authenticate a note; an expected pair still requires verification using its
full pinned key. Only the first two `+` characters delimit a verifier key;
base64 key material can itself contain `+`. Signed extensions remain opaque and
cannot supply the verifier's observation time. Other log signature suites and
witness authorization require explicit profiles (#14/#79).

**Issuance and retry.** Persist the same pending signed artifact, opening and
public request across transient log failures. Never return an ordinary logged
credential before its validated receipt is available. Validate requests before
consuming single-use allowances; consume the issuance allowance only after a
complete logged response can be delivered. A later log observation does not
extend the credential's signed validity or retrospectively justify disaster authority.

**Confidential audit access.** The holder and issuer retain their private
artifact/opening. Disclose openings only to authorized auditors under the
community's explicit governance and applicable audit capability; possession of
a log checkpoint or a network-admin role grants no disclosure authority.
Use protected storage and channels, scoped access, and minimum necessary
retention. Do not publish openings or membership lists in public log entries,
metrics or routine diagnostics. This permits an authorized auditor to match an
exact disclosed artifact to public evidence without making public guessing of
low-entropy membership claims practical. Submission timing, IP addresses and
counts remain observable metadata; this is not submission anonymity or protection
against an authorized party redisclosing material it already holds.

### 3.5 Status list distribution

Status list buckets are published at predictable URLs. A Site MAY additionally publish a **mutation feed** — a separately-signed sequence of `(bucket, index, new_value, timestamp)` tuples — for low-latency revocation propagation:

```
StatusMutation = {
  "v": 1,
  "seq": <uint, monotonically increasing>,
  "bucket": <uint>,
  "index": <uint, 0..size-1>,
  "new_value": <bool, true = revoked>,
  "timestamp": <epoch ms>,
  "site_sig": <COSE_Sign1>
}
```

Consumers SHOULD subscribe to the feed when available; absence falls back to periodic polling of the active bucket. Each signed mutation is content-committed to Rekor per §3.4, with a private `logged_sign1` bundle delivered to authorized subscribers. A public log observer sees blinded evidence rather than member/status plaintext. The signature and its log commitment both use the status catalogue binding from §8.1. Subscribers check the expected Site and catalogue, then apply the event only to a bucket and index from a reference authorized in that catalogue. Single-signature authorization is bounded to 24 hours from the signed timestamp; reject future/stale events and attempts to clear a revoked bit. Consumers still enforce sequence and gap handling per Site and catalogue; log inclusion does not establish those policies.

## 4. Cryptography

### 4.1 Signing

| Role | Algorithm | Notes |
|------|-----------|-------|
| Site root (10-year) | **ML-DSA-65 + Ed25519 hybrid** | NIST Level 3 (~AES-192). Sized for long-lived roots. |
| Per-member (1-year) | **ML-DSA-44 + Ed25519 hybrid** | Level 2 acceptable for credentials with bounded validity. |
| Re-Affirmation (1–24 hour) | **Ed25519 only** | Bounded liveness assertion with classical authentication. |

The Site-root row describes the intended long-lived root profile. The
current verifier and stock mesh provisioned Site keys use
`KeySetBytes` with ML-DSA-44 for the Member VC and X-Site credential paths.
That implementation does not establish the long-lived ML-DSA-65 root
profile. Root and issuing-key migration remain
[#62](https://github.com/bobby/prudent-network/issues/62) and
[#79](https://github.com/bobby/prudent-network/issues/79).

See *Prudent Protocols* for registered COSE algorithm identifiers. Hybrid
authentication requires both signatures to verify.

### 4.2 KEM (for consumers)

The admission layer does not establish sessions, but publishes member KEM keys for consumers:

- **X25519 and ML-KEM-768** public keys are carried in the Prudent identity profile. The native mesh combines them for TLS using the group defined in [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html).

### 4.3 Symmetric and AEAD

- ChaCha20-Poly1305 for any encrypted artifact (e.g., Site-private status-list mirrors)
- WireGuard-style nonce discipline: per-issuer monotonic counter, never random, key-id field if multiple keys may verify
- SHA-256 for transcript hashing

### 4.4 What we deliberately do not do

- **No threshold root signing.** Mis-issuance detection via transparency log replaces mis-issuance prevention via threshold cryptography until threshold ML-DSA is standardised and audited.
- **No CGA-style hash-extension on identifiers.** Admission-layer identifiers are DIDs and VCs, not hash-of-pubkey addresses.

## 5. Federation: cross-Site trust

### 5.1 Cross-Site Trust Credentials (X-Site TCs)

Two Sites federate by exchanging X-Site TCs. Site A issues "Site B is recognised by A for capabilities {x, y, z}" as a VC signed by A's root, logged to the federation transparency log, and published in A's DID Document `XSiteTrustBundle` service entry.

X-Site TC contents:

| Field | Type | Description |
|-------|------|-------------|
| `tc_id` | UUIDv7 (16 B) | Unique TC identifier |
| `issuer` | DID URI | Issuing Site |
| `subject` | DID URI | Recognised Site |
| `subject_root_pubkeys` | KeySet | The recognised Site's current root signing keys (snapshot at issuance) |
| `recognised_capabilities` | Scope[] | Subset of capabilities the issuer recognises from the subject |
| `valid_from` / `valid_until` | epoch ms | Validity window (typically 1–2 years) |
| `status_list_ref` | StatusListRef | Pointer to the issuer's TC-status list bucket |
| `issuer_sig` | COSE_Sign | Hybrid signature, issuer Site root |

### 5.2 Trust path resolution and chain discovery

A member from Site C is recognised by Site A only through a published,
non-revoked X-Site TC chain from A to C, bounded by the intersection of the
capability scopes at every link (L8), and the transitivity rule below.

**Per-link revocation is mandatory.** After authenticating a candidate chain's
signatures, issuer/key continuity, temporal validity and capability subsets,
the production verifier MUST check every link's signed `status_list_ref`,
including the first and final link. The returned status bucket MUST be
authenticated by the status provider and its signed `issuer_did` MUST equal
that link's authenticated issuer. Use the link's own URL and bit index;
the member VC's status is a separate check. A set bit, missing or rejected
bucket, malformed bitstring, or out-of-range index MUST prevent authorization.
Apply the same issuer binding to the member VC's status bucket. Cached
credentials and a successful signature-only chain walk do not bypass these
checks. Every link also requires its own content-bound transparency validation
under §3.4. Network refresh can precede this deterministic verification, but
does not replace it.

Implementation tracking: ADR-0095 adds per-link revocation and issuer binding;
ADR-0096 adds revocable group authorization for transitive paths.
Status freshness/rollback (#80), trusted publication refresh (#14), and effective
existing-session removal (#67/#72) remain separate completion gates; this
procedure is not evidence that those gates have already been met.

**Chain discovery uses both push and pull, with verifier-side caching:**

1. **Push path (faster):** the member presents an `XSiteTCBundle` inline with their VC during a peer authentication attempt. The bundle is a CBOR sequence of X-Site TCs in chain order: `[A→B, B→C]`.
2. **Pull path (canonical):** the verifier validates each TC in the bundle by fetching the issuer's DID Document and confirming the TC is currently published in the `XSiteTrustBundle` service entry (§9). The verifier MUST validate at least one chain link via the pull path; the rest MAY be cache-validated.
   For a host-only `did:web` Site, the bundle endpoint uses HTTPS on the same
   host and default HTTPS port as the DID Document. The operator supplies the
   Sites eligible for network traversal. A discovered link cannot expand this
   set. Redirects are refused. A
   pulled bundle is limited to 1 MiB and its declared issuer must equal the
   requested Site. The live pull compares the exact published credential
   bytes. Apply the normal signature, status and transparency checks before
   using a discovered credential. The fresh-publication verifier pulls every
   presented federation link and rechecks authority after the pulls. Directly
   trusted issuers do not require a federation link.
3. **Caching:** The mixed publication verifier requires at least one successful
   live pull per federated decision. It may reuse a source-local observation of
   the exact carrier bytes for other links. Each successful pull replaces the
   Site's cached publication, so a carrier absent from a newer bundle is
   immediately unavailable from that cache. A transport timeout or temporary
   service unavailability may use fresh cache evidence if another link is
   confirmed live. An invalid publication is a rejection. Cache age uses the
   caller's bounded decision time and is checked again before approval.
   The nominal cache duration is 24 hours and the maximum Disaster Mode
   duration is 30 days. All links still require current authenticated
   status, signatures and transparency receipts.

**No transitive trust by default.** A → B and B → C does not imply A → C. Operators who want transitivity publish a **Federation Group Credential** explicitly enumerating the transitive group's members and capability scope.

### 5.2.1 Revocable authorization of a transitive path

A chain containing more than one X-Site TC MUST have at least one authenticated,
current, unrevoked Federation Group Credential issued by that chain's configured
trusted-root anchor. That **single group** MUST explicitly list every Site in
the path, including the anchor, each intermediate Site, and the final issuer.
Combining partial member lists from different groups does not authorize a path.
A group is an additional authorization and scope ceiling; it never replaces a
TC, authenticates an otherwise unknown key, or widens a link's authority.
Directly trusted issuers and one-TC relationships do not require a group.

The mandatory payload fields are:

| Field | Contract |
|-------|----------|
| `v` | 1 |
| `group_id` | 16-byte credential identifier |
| `issuer` | Group administrator's Site DID |
| `member_sites` | 1–64 unique Site DIDs, each at most 256 UTF-8 bytes |
| `unified_capabilities` | At most 64 scopes, each at most 256 UTF-8 bytes |
| `valid_from`, `valid_until` | Epoch milliseconds; positive validity window |
| `status_list_ref` | Administrator-issued bucket URL (at most 512 bytes), u32 bucket number and u32 bit index |

Use the `FederationGroup` COSE purpose and a detached private logged bundle
under §3.4. The issuer allocates a distinct status entry; the signed reference
is mandatory, with no unrevocable legacy format. Validate a presented group's
trusted administrator, signature, validity, own status reference/issuer, and
content-bound receipt before using it. Invalid presented groups cause a
discriminated rejection, rather than disappearing during scope composition.

Apply credential deltas, re-intersect the chain authority ceiling, then apply
the relevant authenticated presented groups' capability intersections last.
The selected operation must remain in the final set. This is authorization
through presented evidence, not a global group-based deny policy: withholding
a group cannot be assumed to enforce an administrator's mandatory restriction
on independently authorized direct trust or another permitted path. Such
mandatory restrictions require verifier-controlled policy/evidence acquisition.

Discovery assembles candidate paths; it does not authorize transitivity or
replace `Verifier::verify`. Revocation prevents fresh authorization through the
group; existing-session withdrawal and status freshness/rollback remain the
separate #67/#72 and #80 completion gates.

### 5.3 Governance is out of scope

Who can issue X-Site TCs within a Site, what review is required, how disputes resolve — these are operational policy decisions, not protocol decisions.

## 6. VC issuance

### 6.1 OpenID4VCI Pre-Authorized Code Flow (primary)

Member enrolment uses a Prudent-specific OpenID for Verifiable Credential
Issuance pre-authorized code flow.

1. The device creates its hybrid key set locally and retains its private keys.
   A Site witness verifies the person's identity and the device's full four-key
   thumbprint before authorizing the credential.
2. The Site creates a credential offer bound to that thumbprint, the approved
   scopes, status slot and credential window. The offer carries the approved
   HTTPS issuer, the `MeshMembershipCredential` configuration, and a
   single-use 32-byte random pre-authorized code. If the Site requires a PIN,
   the offer carries its input format and the witness shares the PIN separately.
3. The wallet presents the pre-authorized code and any required PIN to
   `/token`. A valid exchange consumes the code and returns a single-use
   bearer token and challenge.
4. The wallet presents the token and its four public keys to `/credential`,
   with an Ed25519 COSE_Sign1 proof over the issuer DID and token challenge.
   The issuer compares the full thumbprint with the witnessed binding.
5. The issuer signs the credential per §3.2 and §4.1, commits it to the
   content-bound log per §3.4, and returns the detached logged bundle.

One issuer clock sets and checks the offer, bearer token and challenge
deadlines. Offers default to ten minutes and tokens and challenges to five
minutes. The witnessed credential deadline can shorten either interval.
Equality with the expiry denies use. The token response reports the
remaining lifetime in whole seconds. The issuer rechecks time around
reservation, consumption and logged credential release.
[Enrollment deadlines](decisions/ADR-0160-enrollment-deadlines.md)

**Interoperability scope.** The current enrollment API uses Prudent-specific credential and COSE proof formats. Standard COSE signature verification does not establish OID4VCI conformance or compatibility with existing wallets; those require separate profile mapping and independent integration evidence.

### 6.2 QR-bound Credential Offer (offline / disaster path)

When the OID4VCI HTTPS endpoint is unreachable, a Site can deliver a
pre-issued Member VC in an offline Credential Offer. The following closed
dCBOR map is the payload of a `COSE_Sign1` envelope. The Site root signs the
RFC 9052 signing structure with the authenticated `offline-offer` purpose
defined in *Prudent Protocols* §3.1.

```
OfflineCredentialOffer = {
  "v": 1,
  "type": "offline_credential_offer",
  "issuer_did": "did:web:site.example",
  "credential": <pre-issued logged Member VC carrier bytes>,
  "offer_id": <16-byte UUIDv7>,
  "expires_at": <epoch ms>
}
```

Use the full configured Admission audience as the COSE external binding.
Before recording redemption, the receiver MUST authenticate the delivery
signature, the logged Member VC for the same issuing Site and audience, and
the full expected device thumbprint. Verify the credential against retained
status and checkpoint policy. The receiver checks that its trusted time
interval ends strictly before the offer and membership deadlines immediately
before and after recording redemption.

The store atomically records `(issuer_did, offer_id)` and allows one
successful redemption for that pair. A decision that expires after commit
leaves the offer claimed. The Site allocates offer IDs uniquely across its
deployments. Receivers that require single use across processes or restart
share a durable store with atomic claims. On one host the SDK's SQLite
replay cache can supply that store under the `durable-status` feature.
See ADR-0139 and ADR-0140.

The Site must know the witnessed device's full public keys before issuing
the credential. Each device generates and retains its own private keys.

### 6.3 Member key generation requirements

Members SHOULD generate keys in hardware where available (Apple Secure Enclave, Android Keystore, TPM 2.0, YubiKey/Nitrokey). On Linux without a TPM, keys live in encrypted files under `~/.local/share/admission/keys/` with filesystem permission `0600`.

Key generation is a single ceremony producing four keys:

```
ed25519_priv, ed25519_pub    ← Ed25519 keygen
mldsa44_priv, mldsa44_pub    ← ML-DSA-44 keygen (FIPS 204)
x25519_priv, x25519_pub      ← X25519 keygen
mlkem768_priv, mlkem768_pub  ← ML-KEM-768 keygen (FIPS 203)

pubkey_thumbprint = SHA-256(ed25519_pub ‖ mldsa44_pub ‖ x25519_pub ‖ mlkem768_pub)
```

**The `pubkey_thumbprint` is the member's stable identifier across all protocols in this stack** and feeds the companion routing protocol's address derivation (see *Prudent Mesh* §2.1; the same hybrid keypair is the single root of identity, used for both admission credentials and mesh-address derivation).

## 7. Re-Affirmation Credential challenge-response

### 7.1 Credential-bound messages

ADR-0100 replaces the pre-release UUID/key-registry flow. The issuer requires
complete signed member evidence at **both** request and proof: the member VC,
its TC path, presented Capability Deltas and Federation Groups, and detached
content receipts. A local cache or confidential admission carrier may supply
this package; the compact messages below identify it without repeating it.
A raw key registration, signature-only chain walk or optional revocation check
is insufficient. Caller-selected evidence does not establish completeness of
an issuer's Delta feed; authoritative feed/publication policy remains required
by §11 and the production-source gates. Issuer, client and receiver require
an independently configured Admission audience. The Site verifies membership
under that policy. The challenge and RAC each authenticate the full 32-byte
Admission audience as their COSE external binding.

`credential_digest` is:

```text
SHA-256(b"prudent-member-credential-v1\0" || u32_be(len(inner_COSE)) || inner_COSE)
```

`inner_COSE` is the exact canonical hybrid-signed member envelope. Its detached
transparency receipt and opening are excluded, so refreshing inclusion paths
preserves this binding. A reused VC UUID with different signed contents cannot
reuse a challenge or RAC. All messages are strict dCBOR maps; there is no
old-format/default-digest acceptance. Normative schemas are
`spec/cddl/credentials/reaffirmation-flow.cddl` and `reaffirmation.cddl`.

**Message 1 — Member → Site**, seven fields:

```cddl
reaffirm_request = {
  "v": 1, "type": "reaffirm_request",
  "vc_id": bstr .size 16, "credential_digest": bstr .size 32,
  "subject_pubkey_thumbprint": bstr .size 32,
  "member_timestamp": uint .size 8, "target_site_did": tstr .size (1..256)
}
```

**Message 2 — Site → Member**, a `COSE_Sign1` with authenticated purpose
`reaffirmation-challenge`, whose payload has ten fields:

```cddl
reaffirm_challenge = {
  "v": 1, "type": "reaffirm_challenge",
  "challenge_id": bstr .size 16, "nonce": bstr .size 16,
  "site_timestamp": uint .size 8, "valid_until": uint .size 8,
  "authority_valid_until": uint .size 8,
  "vc_id": bstr .size 16, "credential_digest": bstr .size 32,
  "site_did": tstr .size (1..256)
}
```

`authority_valid_until` is the minimum signed expiry of the member VC, every
TC in the authenticated path, presented Groups/Deltas, and every consumed status
bucket (ADR-0101), further bounded by consumed checkpoint freshness (ADR-0103).
This includes local freshness constraints, not just signed credential expiry.
`valid_until` is the
minimum of that ceiling and five minutes after issuance. The client verifies
the expected Site DID, pinned COSE key, purpose and audience, exact credential/subject key,
and bounded time interval before signing. It must not sign an arbitrary
unverified challenge supplied by a peer.

**Message 3 — Member → Site**, four fields:

```cddl
reaffirm_proof = {
  "v": 1, "type": "reaffirm_proof",
  "challenge_id": bstr .size 16, "member_sig": bstr .size 64
}
```

The raw Ed25519 member proof directly signs
`b"prudent-rac-proof-v3\0"` followed by a **u32 big-endian length before every
field**, in this exact order: challenge ID, nonce, Site timestamp, challenge
expiry, authority expiry, VC ID, credential digest, Site DID UTF-8 bytes and the pinned Site Ed25519 public key (32 bytes), and the full Admission audience (32 bytes). All
three times are eight-byte big-endian values. The issuer reconstructs the
challenge from immutable cached state; redundant nonce/time/VC echoes are
removed. The Site key is selected from the verified challenge pin, not from untrusted proof data; this prevents in-flight consent from transferring between keys for one Site DID. The shared signer/verifier helper is `proof_signing_input_with_audience` ([ADR-0144](decisions/ADR-0144-rac-member-signing-input.md), L25).

On a valid proof the issuer returns `COSE_Sign1` under purpose `reaffirmation`,
with this eight-field payload:

```cddl
reaffirmation_credential_claim = {
  "v": 1, "type": "reaffirmation_credential",
  "rac_id": bstr .size 16, "vc_id_ref": bstr .size 16,
  "credential_digest": bstr .size 32,
  "issued_at": uint .size 8, "valid_until": uint .size 8,
  "issuer_did": tstr .size (1..256)
}
```

RAC expiry is the minimum of one hour after issuance, the original challenge's
signed authority ceiling and the proof-time authenticated ceiling. A new path
cannot extend the original ceiling, and a shorter current path shortens the RAC.
Reject empty/reversed intervals and deadline overflow. All RAC decoders enforce
the absolute ≤24-hour single-algorithm lifetime limit in *Prudent Protocols* §3.1.
These are credential-authority ceilings; they do not substitute for signed
status freshness, trusted time or durable rollback policy (§8).

### 7.2 Replay protection and resource limits

- Member request timestamps must be within ±60 seconds of the Site clock.
  Client challenge verification permits at most 60 seconds of future clock skew.
  Server proof acceptance requires `site_timestamp <= now < valid_until`.
- Retain every issued nonce and challenge ID until original expiry, including
  redeemed records. Reject duplicate IDs/nonces and capacity exhaustion without
  replacing existing state. ADR-0099's exact set replaces the earlier proposed
  Bloom filter; the stock backend has 1–4,096 fixed-size records. Explicit
  eviction frees expired records. Transport rate limits remain necessary for
  availability under unauthenticated Message 1 traffic.
- Lookup must not consume. Validate current full membership and proof, prepare
  the signed response, then atomically redeem the exact active snapshot/revision.
  The backend rechecks the shared decision clock and current authority/challenge
  deadline inside its atomic consumption boundary, after preceding I/O. Expiry
  or regression there preserves the challenge. Recheck after response storage
  and signing; release no expired response. If a valid redemption committed but
  its response is delayed past expiry, suppress the response without resurrecting
  the single-use token (ADR-0103). Invalid proofs or pre-consumption source
  failures preserve legitimate challenges. Concurrent workers release at most
  one response; stale snapshots cannot consume replacements. Backends must
  implement this contract transactionally and surface failures explicitly.
- Messages are capped at 4 KiB. The programmatic membership package is capped
  at 32 path links, 32 Deltas, 32 Groups, 64 KiB per signed artifact and 512 KiB
  aggregate before copying/verification. Directly trusted issuers carry no
  unused TC path. These limits match the deployed admission carrier budget.

### 7.3 Cross-Site issuance and relying-party use

The issuing Site authenticates membership under a policy rooted only in its own
Site key. A foreign home Site therefore requires a complete, non-revoked TC path
from that Site, content receipts and any required multi-hop Group authorization.
The same production pipeline runs at request and proof; source failure or a
revoked member/link/Group denies issuance. There is no mutable member-key
registry to race or replace. Source signature/reference checks are mandatory;
nominal/disaster freshness and durable observation consistency remain §8 gates.
The RAC names the issuing Site, not the home Site.

RAC verification requires the exact previously authenticated member, the expected
pinned issuing Site and a current time within the token's half-open interval.
A cached authentication may be used while disconnected, but its policy context
must match the verifier (clones share it); another policy instance must validate
its own evidence. Usable liveness expiry is clamped to local path authority.
Clock regression before that authentication fails closed.

The helper rechecks all privately retained authority references through the
configured provider's local history, including updates committed by independent
SQLite connections (ADR-0106). It does not fetch a remote source while checking
cached liveness. A shorter current retained expiry tightens the result; a later
refresh cannot extend the original membership/RAC ceiling or revive an already
returned expired result. Use `verify_rac_async` on async workers; synchronous
verification may perform blocking local storage I/O.

A RAC is **liveness evidence, not an application capability grant**. Empty scopes
can be authenticated/re-affirmed without granting a service. Relying parties must
still enforce known local revocations, current capability policy and explicit
stale-trust ceilings. The current helper returns `VerifiedRac`, never
`VerifiedClaim`; it does not disable the normal verifier's status checks. Full
outage admission, trusted-time uncertainty, adversarial whole-store rollback
protection and established-session withdrawal remain implementation/pilot gates.
ADR-0102 persists authenticated status observations across ordinary restart and
crash recovery; it does not provide an external restore anchor. ADR-0101 adds
nominal signed freshness and includes each consumed status expiry in authority.

## 8. Disaster mode

The design aims to preserve communication within explicit authority limits
during a partition. The stock native daemon uses current retained status and
checkpoint evidence within their signed deadlines and has no automatic
disaster-mode configuration. A source failure cannot extend a signed lifetime.
[ADR-0141](decisions/ADR-0141-bounded-outage-policy.md) proposes the pilot
operation policy and verification requirements.

### 8.1 Pre-distributed status snapshots

Each Site publishes a daily-signed snapshot of every current status list bucket in the selected catalogue:

```
StatusSnapshot = {
  "v": 1,
  "type": "status_snapshot",
  "issuer_did": "did:web:site.example",
  "buckets": [
    { "bucket": 0, "frozen": true,  "merkle_root": <32 B>, "url": "..." },
    { "bucket": 1, "frozen": true,  "merkle_root": <32 B>, "url": "..." },
    { "bucket": 2, "frozen": false, "merkle_root": <32 B>, "url": "..." }
  ],
  "snapshot_at": <epoch ms>,
  "roughtime_proof": <bytes>               // Roughtime attestation per §8.2
}
```

The Site wraps this payload in COSE_Sign1 with purpose `status-snapshot`.
The 64-byte external binding is SHA-256 of the pinned Site DID's UTF-8 bytes,
followed by the independently provisioned nonzero 32-byte status catalogue ID.
The receiver checks the configured Site key, catalogue binding and issuer DID.
Reusing a catalogue across deployments is an explicit operator decision and
means the bucket and sequence namespace is shared in full. Use different
catalogue IDs for independently maintained bucket or sequence namespaces.
Each bucket number occurs once at most. Admission still checks the applicable
signed bucket, an authorized status reference and current bounded time.

An explicit mesh transition to a cached verifier retains the approved
Admission audience, trust anchors, Site-root lineage and checkpoint log pin.
The cached verifier must enforce the live status age limit or a stricter one.
The endpoint uses the ordinary peer scope in both modes. A mismatched fallback
is rejected before the endpoint or the runner enters Disaster Mode.

During mesh Disaster Mode, the same authenticated status history supplies
current buckets and retained withdrawals without fetching from a publisher.
Each decision requires a local observation for every applicable reference.
A later authenticated withdrawal in that history applies to new decisions
even when the verifier entered Disaster Mode before the withdrawal arrived. The explicit
disaster lookup checks the exact receipt against the current authenticated
checkpoint head and retained ancestry. It measures the disaster freshness
window from the original observation and leaves ordinary checkpoint freshness
policy in force for other verifiers.

The target outage policy lets edge devices cache authenticated snapshots for a
bounded, explicitly authorized partition window of at most 30 days. This remains
gated by #63/#79/#80: the stock Ed25519 bucket's signed lifetime is at most 24
hours, and disaster activation does not override it. Snapshot age alone is not
sufficient authorization. Trusted-time uncertainty, durable known revocations,
algorithm coverage and operation-specific ceilings must be enforced before
claiming the target 30-day admission behavior.

### 8.2 Time source

[Roughtime (RFC 10049)](https://www.rfc-editor.org/rfc/rfc10049.html) is a
candidate for authenticated time evidence. A proof included in an old snapshot
does not establish current time. Decisions still require a trustworthy current
time interval, including an upper bound for expiry and freshness. The stock
daemon uses the host wall clock. Source selection, uncertainty, offline
holdover and restart continuity remain #63 requirements.

### 8.3 Out-of-band Re-Affirmation

Members refresh Re-Affirmation Credentials by presenting Message 1 (§7.1) over QR code or NFC at any Site with a valid X-Site TC chain to their home Site. The challenge-response runs over the local out-of-band channel (member's device scans Site QR; Site scans member QR). The Re-Affirmation Credential is delivered as a final QR code from Site to member.

### 8.4 Local-quorum disaster issuance: wire format

Rekor mirror unreachability is an operational signal. It cannot authorize a
disaster round on its own. ADR-0141 proposes the conditions for Site activation and local issuance. This section describes the round
and issuance artifacts.

**Officer co-signature structure:**

```
DisasterAuthorization = {
  "v": 1,
  "type": "disaster_authorization",
  "issuance_id": <16 B UUIDv7>,
  "target": {                             // what's being authorized
    "subject_pubkey_thumbprint": <32 B>,
    "subject_keys": <KeySet>,
    "capabilities": [<scope strings>],
    "valid_from": <epoch ms>,
    "valid_until": <epoch ms>             // ≤ 30 days from valid_from
  },
  "site_did": "did:web:site.example",
  "round_id": <8 B>,                      // disaster-round counter
  "officer_signatures": [
    { "officer_id": "alice", "ed25519_sig": <64 B> },
    { "officer_id": "bob",   "ed25519_sig": <64 B> },
    { "officer_id": "carol", "ed25519_sig": <64 B> },
    { "officer_id": "david", "ed25519_sig": <64 B> }
  ],                                       // N-of-M (here N=4, M=7)
  "site_root_sig": <inline hybrid signatures> // Site root co-signs the disaster authorization
}
```

Officers sign `b"prudent-disaster-officer-v1\0" ‖ u64_be(len(payload)) ‖ payload`.
Their canonical dCBOR payload excludes both signature fields. The Site root
countersigns using `b"prudent-disaster-site-root-v1\0" ‖ u64_be(len(payload)) ‖ payload`.
Its canonical payload includes the officer signatures and excludes
`site_root_sig`. Verification requires the inline Site root countersignature
and the officer quorum. The two signature roles sign their tagged bytes
directly, as specified by [ADR-0143](decisions/ADR-0143-disaster-signing-inputs.md).
The verifier recomputes the subject thumbprint from the authorized four
public keys. Each officer signature must come from a distinct identifier in
the issuing Site's `DisasterOfficerSet` service entry (§9). The roster must
assign a different Ed25519 public key to each officer. The full current-time
interval must fit within the authorization's half-open window and each signing
officer's inclusive window. The issuer samples time before the local audit
append and again before returning the signed authorization. The verifier
resamples before returning the claim. A loss of time evidence after the append
leaves the committed record available for reconciliation and prevents release.

**Local append-only log structure:**

```
DisasterLogEntry = {
  "seq": <uint, monotonically increasing per round>,
  "prev_hash": <32 B>,                    // SHA-256 of canonical(previous entry)
  "round_id": <8 B>,
  "timestamp": <epoch ms>,
  "roughtime_proof": <bytes>,
  "entry_type": "round_open" | "officer_change" | "issuance" | "round_close",
  "payload": <DisasterAuthorization or other>,
  "site_root_sig": <COSE_Sign1>
}
```

Genesis entry (`seq: 0`) has `prev_hash = SHA-256("disaster-log-v1-genesis")`. Subsequent entries chain by hash. The Site root signs every entry in addition to officer co-signatures on issuance entries.

Sites can persist one signed round in the protected SQLite store provided by
the `durable-status` feature. On restart the store verifies its signed records
and checks the independently retained prefix before permitting new appends.
Operators retain the prefix fingerprint outside the backup of the log itself.
[ADR-0167](decisions/ADR-0167-durable-disaster-log.md) specifies the floor and
storage contract.

**Retroactive Rekor submission envelope:**

When connectivity recovers, the Site bundles the disaster log for submission:

```
DisasterBatch = {
  "v": 1,
  "type": "disaster_batch",
  "site_did": "did:web:site.example",
  "round_id": <8 B>,
  "round_opened_at": <epoch ms>,
  "round_closed_at": <epoch ms>,
  "log_entries": [<bstr: original COSE_Sign1 DisasterLogEntry>, ...],
  "log_head_hash": <32 B>                 // hash of last entry payload
}
```

The complete batch is hybrid-signed using `DisasterBatch` COSE purpose/context, committed and submitted as a private `hashedrekord` 0.0.2 entry per §3.4, and carried in a detached logged bundle. Authorized auditors receive the private batch and opening and validate the original entry signatures and the hash chain. A batch starts with one open record and ends with one close record, both with empty payloads. The timestamps must be nondecreasing. Each intervening entry must contain a canonical, Site-countersigned authorization with a unique issuance ID, the same Site and round, and a record timestamp within the authorization window. Officer changes require a separate round until roster history can be authenticated. Audit inclusion leaves credential validity and issuance authority subject to the original authorization checks. No custom Rekor entry type or publicly disclosed membership batch is used. A retroactively-rejected issuance (e.g., the federation revokes recognition of disaster-issued credentials) is handled via normal X-Site TC revocation, not via batch repudiation.

A provisioned deployment pins the Admission audience, network GID, current
Site root and SHA-256 of the canonical officer roster independently of any
presented evidence. Its round records, inline authorization and logged batch
use the binding in [the scoped identity profile](docs/scoped-identity-wire.md#deployment-scoped-disaster-issuance).
The Site publishes a Site-signed roster. Every deployment-scoped authorization
grants exactly `mesh.peer` within that deployment. A roster or authority change
requires a fresh round. A verifier configured with an Admission audience
requires the scoped profile for both direct and recovered authorization.

An auditor reconciling against retained records pins the expected Site,
round, and nonempty prefix fingerprint. A validly logged competing history
fails reconciliation if its original signed records differ within that
prefix. Both bounds of the decision interval must support the completed
round and the freshness of the checkpoint that authenticates it.

### 8.5 What we explicitly do not promise

**No coordinated partition-mode root rotation.** If a Site root is compromised during partition, the federation accepts the loss until recovery; the transparency log provides the audit trail. This is a known limitation, documented honestly.

### 8.6 Capability scope of disaster-issued credentials

The library disaster-mode path uses the ordinary `mesh.peer` scope per
[ADR-0065](decisions/ADR-0065-disaster-mode-scope.md). The 30-day snapshot age
is an outer design ceiling. Effective authority also depends on the signed
evidence deadlines and the deployment policy proposed in ADR-0141.

## 9. did:web Document schema

Each Site publishes its DID Document at `https://site.example/.well-known/did.json`. The document follows W3C DID Core 1.1 (CR March 2026) plus admission-layer service entries:

```json
{
  "@context": [
    "https://www.w3.org/ns/did/v1.1",
    "https://example.com/admission-layer/v1"
  ],
  "id": "did:web:site.example",
  "verificationMethod": [
    {
      "id": "did:web:site.example#root-sign-1",
      "type": "HybridEd25519MLDSA65",
      "controller": "did:web:site.example",
      "publicKeyMultibase": "z<multibase ed25519 pub><multibase mldsa65 pub>"
    },
    {
      "id": "did:web:site.example#root-kem-1",
      "type": "HybridX25519MLKEM768",
      "controller": "did:web:site.example",
      "publicKeyMultibase": "z..."
    }
  ],
  "assertionMethod":     ["did:web:site.example#root-sign-1"],
  "authentication":      ["did:web:site.example#root-sign-1"],
  "keyAgreement":        ["did:web:site.example#root-kem-1"],
  "service": [
    {
      "id": "#status-list",
      "type": "BitstringStatusList2025",
      "serviceEndpoint": "https://site.example/status/"
    },
    {
      "id": "#status-mutation-feed",
      "type": "StatusMutationFeed2025",
      "serviceEndpoint": "wss://site.example/status/feed"
    },
    {
      "id": "#x-site-bundle",
      "type": "XSiteTrustBundle",
      "serviceEndpoint": "https://site.example/x-site/bundle.cbor"
    },
    {
      "id": "#transparency-log",
      "type": "RekorV2",
      "serviceEndpoint": "https://rekor.federation.example"
    },
    {
      "id": "#disaster-officers",
      "type": "DisasterOfficerSet",
      "serviceEndpoint": "https://site.example/disaster/officers.cbor"
    },
    {
      "id": "#vc-issuance",
      "type": "OID4VCIIssuer",
      "serviceEndpoint": "https://site.example/.well-known/openid-credential-issuer"
    },
    {
      "id": "#rotation-log",
      "type": "KeyRotationLog2025",
      "serviceEndpoint": "https://site.example/rotation-log/"
    }
  ]
}
```

**Field requirements:**

- `verificationMethod`: For the long-lived root profile in §4.1, this field MUST include
  a hybrid Ed25519 and ML-DSA-65 signing key and a hybrid X25519 and ML-KEM-768
  KEM key. Multiple entries may support rotation. The deployed verifier uses
  provisioned ML-DSA-44 and Ed25519 Site keys and authenticated Site root
  transitions per ADR-0142.
- `service`: MUST include `BitstringStatusList2025`, `XSiteTrustBundle`, `RekorV2`. SHOULD include `OID4VCIIssuer`. MAY include the others.
- The `rotation-log` service entry is v1-optional / v2-required.
- The `disaster-officers` service entry, when present, contains the current officer set as a signed CBOR document — see §8.4.

**Discovery JSON profile.** A document is one JSON object with a nonempty string
`id`. Verification methods, relationship references and services are arrays when
present. Verification methods use string `id`, `type` and `controller`, with
optional `publicKeyMultibase`. Service entries use string `id`, `type` and
`serviceEndpoint`. Relationship references are strings. Duplicate JSON object
members are rejected, including in extensions, and at most 127 JSON containers
may be nested, counting the document itself. The first service entry of a
requested type supplies the endpoint. The caller establishes authority for
keys and endpoints separately.

**Document signing.** For host-only `did:web` identifiers, Prudent fetches the
document directly from the requested host over HTTPS and rejects redirects.
The resolver enforces a 64 KiB body limit while receiving the response and
checks the document's `id` before caching. Sites may publish a `did.json.sig`
companion to authenticate a provisioned revision during offline verification.
The companion uses COSE_Sign1 with purpose `did-document`. Its 64-byte
external binding is SHA-256 of the configured `did:web` identifier's UTF-8
bytes followed by the current Site root's full four-key thumbprint. Prudent
derives the canonical HTTPS origin from that Site identifier. The current
Site root signs the exact JSON bytes using its Ed25519 key. The offline
verifier enforces the 64 KiB body and 96 KiB companion limits, verifies the
signature and document ID against its independently pinned Site and root, and
requires SHA-256 of the exact body to match the revision provisioned through
trusted local state. A valid document can supply discovery metadata. Admission
and Site authority changes still require their respective verification.

**DisasterOfficerSet wire format:**

```
DisasterOfficerSet = {
  "v": 1,
  "site_did": "did:web:site.example",
  "officers": [
    {
      "officer_id": "alice",
      "ed25519_pub": <32 B>,
      "valid_from": <epoch ms>,
      "valid_until": <epoch ms>
    },
    ...
  ],
  "quorum_M": 7,                          // total officers
  "quorum_N": 4,                          // required for issuance
  "issued_at": <epoch ms>,
  "site_root_sig": <COSE_Sign1>
}
```

## 10. Consumer integration

**Enforcement contract (ADR-0104).** Credential verification, poller observation,
artifact projection, upstream application and effective traffic denial are
separate boundaries. `Agent::apply_state` does not by itself establish that a
running consumer applied or enforced its output. The per-consumer identity,
application/session, revocation and stale-state contracts are recorded in
[`docs/consumer-enforcement.md`](docs/consumer-enforcement.md). Adapters remain
experimental for the trusted-community pilot until their pinned upstream apply
and actual traffic-denial tests pass (#71/#72). The synthetic federation testbed
measures poller observation, not this enforcement gate. Its historic smoke
artifacts do not establish complete consumer revocation or a seven-day gate.

**Consumer taxonomy (ADR-0084 §1).** Admission's consumers split into three tiers, and where obligations attach differs by tier:

- **Adapter agents** — thin projections of the admission decision into security machinery someone else builds and maintains: Nebula (§10.1), Yggdrasil (§10.2), MeshCore (§10.3), Tor (§10.4), and the prudent-l2 shim's control-plane module (`agent-l2-shim`). These carry adapter-tier obligations only.
- **In-house data planes** — planes Evident owns the forwarding-path correctness and cryptographic protocol for: `prudent-mesh` (the reference L3 overlay) and `prudent-l2` (the L2 payload-encryption plane, §10.6). Their frame formats, key hierarchies, and daemons carry **plane-tier** obligations — the same conformance, security-review, and maintenance commitment as the mesh, roughly an order of magnitude beyond an adapter agent.
- **Substrates** — routing/link machinery a plane runs over but does not modify: batman-adv, 802.11s, Ethernet.

### 10.1 Nebula

The current agent projects caller-authenticated member views into manifests
for a deployer to sign short-lived Nebula host certificates, with mapped group
claims and bounded duration. It does not itself validate an incoming VC, invoke
`nebula-cert`, configure receiver firewalls or distribute revocation blocklists.
The admission verifier and authenticated enrollment path must establish those
views before registration. Nebula remains the data-plane authority.

The adapter rounds remaining authorization down to whole seconds and applies
the configured lifetime cap. A member with less than one whole second left
gets no new issuance manifest. The adapter removes any previous manifest and
reports the skip while processing other members normally. Previously issued
certificates retain their signed deadlines.

Revocation requires mapping each member to **all** still-valid issued certificate
fingerprints, including renewal and CA overlap, and activating receiver-side
blocklists throughout the relevant network. Deleting a CA-side file or emitting
`NebulaRemovalMarker` cannot revoke a certificate retained by a client.
The selected Nebula pilot uses the [issuance inventory and signed publication](dev/federation-testbed/README.md#operate-the-local-nebula-issuance-inventory)
and the [signed receiver apply path](dev/federation-testbed/README.md#verify-snapshots-distributed-between-hosts)
to put each fingerprint into the running receiver's deny list. Each receiver
reports the target generation, last acknowledged generation and pending reload.
The pinned upstream lab checks fresh traffic and an established session
separately from configuration acknowledgement. Field acceptance repeats the
checks on the approved endpoints and paths.
[Consumer enforcement](docs/consumer-enforcement.md#required-enforcement-evidence) ·
[Operator runbook](docs/pilot-operator-runbook.md#exercise-issuance-and-publication)

### 10.2 Yggdrasil

Yggdrasil v0.5 supports peering allowlists by Ed25519 public key. An admission-layer agent maintains the allowlist from VC state. When a VC is issued, the agent adds the member's Yggdrasil pubkey; when a VC is revoked or expires, the agent removes it.

The current agent emits that intended list; deployment/reconfiguration remains
external. Incoming peering restrictions do not authorize services reached
through another peer. An empty upstream `AllowedPublicKeys` list is not deny-all.
Endpoint/service access control, existing-session behavior and transit tests are
required before claiming a private membership boundary (#72).

### 10.3 MeshCore / Reticulum (LoRa edge)

Each LoRa group is a single trust domain identified by a rotating group PSK. The admission-layer agent:
- Generates a new group PSK on member churn
- Distributes the new PSK to current members via their existing IP-overlay session, or out-of-band QR for offline members
- Coordinates with the LoRa gateway node

**Honest limitation.** Neither MeshCore nor Reticulum has first-class post-quantum primitives in 2026. The LoRa segment inherits whatever those protocols provide.

The adapter emits encrypted per-recipient PSK envelopes. Each successful
rotation reports one random 32-byte rotation ID shared by its envelopes.
Provision the currently approved ID at the receiver through the local
operator's authenticated control path, independently of any presented
envelope. The COSE external binding covers SHA-256 of the expected Site DID,
the 16-byte group ID, the recipient's full four-key thumbprint, and the
approved rotation ID, in that order. The receiver checks the pinned Site
signing key, this external binding, the canonical signed fields and both
bounds of the current decision interval before recovering a key. Each
envelope's interval is at most 24 hours and its expiry cannot exceed the
projected member authorization deadline.

The receiver API returns recovered key material for the independently approved
rotation. A radio integration, delivery confirmation, old-key cutoff,
durable recovery of the operator's rotation pin and effective removal still
require consumer implementation and testing (#72/#79).

### 10.4 Tor v3 onion services

The current agent projects `service.client` member views' existing X25519 public
keys into Tor v3 client-authorization files. Authenticated enrollment and the
verifier must establish the VC/path binding; the agent does not independently
validate a federation chain or control Tor's process.

A deployer must verify application and revocation using its pinned Tor version,
including cached descriptors and existing circuits. Removing the last valid
client file can disable client authorization rather than deny all access. A
tested private zero-member posture, stale-file cleanup across restart and
effective retained-key denial are pilot blockers (#72). File emission/unlink
alone does not establish current-members-only access.

### 10.5 Nym (optional, v1.5)

For flows requiring GPA resistance, this protocol issues Coconut-style anonymous credentials redeemable at Nym-protected services. v1 defers; v1.5 scope.

### 10.6 prudent-l2 (L2 payload-encryption plane, ADR-0084)

An **in-house data plane** (not an adapter agent — see the taxonomy above), for multicast-native flat-L2 site deployments (unmodified ATAK over WiFi HaLow + batman-adv). The admission decision drives two things:

- The control-plane module `agent-l2-shim` projects the admitted `mesh.l2e2e` membership into the plane's key material: pairwise hybrid-KEM session establishment (unicast E2E), an epoch-numbered group DEK distributed via KEM-then-DEM envelopes (multicast, confidential to the membership), and immediate teardown/epoch-bump on revocation. As the single distributor (`PROTOCOLS.md §9.6`), the admission-co-located node originates all epoch bumps.
- The plane-tier `prudent-l2` crate + `prudent-l2d` daemon own the on-wire frame protocol (`PROTOCOLS.md §9`) and the forwarding path: packed AEAD data frames under experimental ethertype 0x88B5, seal/open, the replay window, and the substrate-resolver boundary (batman-adv TT lookup).

Revocation is decoupled from the RF layer: a status-list update tears down pairwise SAs immediately and bumps the group epoch (seconds-to-minutes, no SAE rotation, no mesh re-formation). See ADR-0084 for the full design, the honest security boundary (group traffic authenticates to the membership, not the claimed sender), and the blocking verification gates.

This is the target live-feed contract. The daemon on the ADR-0103 baseline uses
static bench membership; #50/#56 live-feed integration, #58 persistent generation
and #30/#49 physical gates must be reconciled and verified before claiming that
a production status update enforces this behavior. No observation-only smoke
closes those gates (ADR-0104).

## 11. Capability scope registry

The starter scope registry is the table below. The implementation validates
scope syntax and set operations in
[`prudent_core::capability`](crates/prudent-core/src/capability.rs).

**v1 admission-layer-namespaced scopes** (lowercase, dot-separated; the namespace is implicit when no `:` is present):

| Scope | Meaning |
|-------|---------|
| `mesh.peer` | Peer in the data-plane routing protocol |
| `mesh.gateway` | Operate as an IP gateway / route exit for the overlay |
| `mesh.relay` | Operate as a transit relay node |
| `mesh.bootstrap` | Sign `BootstrapList`s served via the Site's `MeshRoutingBootstrap2025` DID-Document entry. Delegated by the Site root to one or more operational keys; rotation is normal credential rotation. ADR-0064. |
| `mesh.l2e2e` | Member of the prudent-l2 L2 payload-encryption plane (ADR-0084) — admits the member to pairwise SAs + the group DEK epoch |
| `lora.member` | Member of a LoRa group |
| `lora.gateway` | Operate a LoRa↔IP gateway |
| `service.host` | Host a Tor v3 onion / Nym anonymous service |
| `service.client` | Authenticate as a client to admission-layer-recognised services |
| `admin.site` | Site administration (issue/revoke member VCs) |
| `admin.officer` | Disaster Mode officer (co-sign disaster authorizations) |
| `admin.issuer` | Delegated VC issuer (sub-authority within a Site) |
| `admin.federation` | Issue/revoke X-Site Trust Credentials |
| `audit.read` | Read access to Site audit logs and Rekor entries |

**Site-namespaced scopes** use the form `site:site.example/scope-name`. These are opaque to the admission-layer protocol; only the issuing Site's services interpret them.

**Composability.** A VC's capabilities are a flat list; the verifier matches the requested operation against the list. Hierarchical scope semantics (e.g., `admin` implies `admin.site` implies `mesh.peer`) are NOT defined at the protocol layer — verifiers MAY implement local expansion rules, but on-the-wire scopes are literal.

**Scope updates without re-issuance.** A Site MAY issue a **Capability Delta
Credential** that augments or restricts an existing VC's scope. The Delta
references the original VC ID, names the change, and has normal validity and
revocation semantics. Its signed claim MUST carry a bounded `status_list_ref`
with canonical bucket URL, explicit bucket number and selected index (ADR-0105;
`spec/cddl/credentials/capability-delta.cddl`). A verifier MUST check every
presented Delta's authenticated issuer/reference, revocation bit, signed
freshness and retained rollback state before applying it. Missing, foreign,
expired or revoked status rejects the decision; no optional or implicit
reference and no silent dropping of failed Deltas is permitted. Consumed Delta
status expiry also bounds membership and RAC authority.

Composition remains `(base ∪ added) ∖ removed` in Delta validity order, followed
by the chain-tail authority ceiling and finally the Federation Group ceiling.
This does not discover omitted restrictive Deltas: an authoritative complete
Delta feed and operation-specific policy remain #14/#63/#72 requirements.
For witnessed Nebula projection, [ADR-0168](decisions/ADR-0168-nebula-delta-set.md)
specifies independently provisioned complete sets, including explicitly
empty sets. The issuer remains responsible for approval currency and
withdrawal on later restrictive changes.

## 12. Wire formats and conformance

All admission-layer artifacts are CBOR per RFC 8949 with **dCBOR deterministic encoding** (draft-mcnally-deterministic-cbor or equivalent canonical-form discipline). Signed artifacts are COSE_Sign / COSE_Sign1.

### 12.1 CDDL schema files

The contract includes [core COSE](spec/cddl/core/cose.cddl),
[credentials and transparency bundles](spec/cddl/credentials/),
[status publications](spec/cddl/status-list/),
[federation discovery](spec/cddl/discovery/),
[disaster artifacts](spec/cddl/disaster/) and
[daemon admission provisioning](spec/cddl/admission/).

### 12.2 Conformance vectors

The checked-in corpora cover [credentials](spec/vectors/credentials/),
[Re-Affirmation flows](spec/vectors/reaffirmation/),
[status](spec/vectors/status-list/),
[transparency commitments](spec/vectors/transparency/) and
[checkpoints](spec/vectors/checkpoint/). Shape, deterministic encoding
and authorization semantics have separate checks.

### 12.3 Two-implementation gate

v1 is not considered frozen until at least two independent implementations pass the conformance vectors byte-for-byte. The Rust
reference implementation is primary and the Go implementation supplies the
independent check for the pilot profile. The
[conformance inventory](spec/conformance-inventory.toml) identifies the retained
pilot contracts and the remaining evidence. The
[Conformance workflow](.github/workflows/conformance.yml) checks the inventory
and exercises the locked test corpus. A pilot freeze candidate runs that
workflow with the `require_pilot_v1` input enabled.

### 12.4 Versioning

Every top-level CBOR map carries `v` at key 0. Map keys [0, 23] reserved for the spec; [24, 65535] for registered extensions; negative integers for vendor extensions.

## 13. Addressing

**This protocol does not define IPv6 addressing for the data plane.** Consumers handle addressing per their respective protocols. **There is no claim on `fd00::/8`, no claim on `fc00::/8`, no claim on any IPv6 prefix.**

## 14. Threat model

### 14.1 Provides

- **Credential integrity and authenticity** against any adversary not holding a Site's signing keys
- **Public auditability of mis-issuance** via the federation transparency log
- **Federation-time-bounded blast radius** for Site compromise
- **Operational continuity under partition** within authenticated evidence deadlines. Longer emergency windows up to 30 days remain a design target under §8 and ADR-0141.
- **Disaster-mode emergency issuance** via local-quorum officers with retroactive audit

### 14.2 Does not provide

- **Anonymity.** The federation knows who is in it.
- **Data-plane confidentiality.** That is the consumer's responsibility.
- **Resistance to single-Site root compromise.** Mitigated by transparency log audit, not prevented.
- **PQ-secure threshold root signing.** Out of scope until threshold ML-DSA standardises.
- **Coordinated key rotation under partition.** See §8.5.
- **Resistance to officer-quorum compromise during partition.** Operational defence (geographic distribution of officers, hardware tokens, mandatory dual control) is a deployment concern.

## 15. Known unknowns

- **did:plc-style key-rotation log governance** for self-hosted federations is not standardised
- **Re-Affirmation Credential cadence** under high-churn membership depends on deployment-specific hardware capacity
- **Transparency-log operational governance** is a federation-bylaws decision
- **Threshold ML-DSA standardisation timeline** is genuinely uncertain (2027–2029 range)
- **Enrollment interoperability** requires a client that implements the Prudent enrollment and credential profiles. Verify a selected client before the pilot.

## 16. What we deferred

- Threshold-PQ signing when standardised (v2)
- Nym integration for anonymous service auth (v1.5)
- MLS-based group key agreement for group-scoped member messaging (v1.5)
- did:plc-style key-rotation log as upgrade path from did:web (v2)
- Cross-federation trust (federation-of-federations) — indefinite

## 17. Bottom line

This specification fills the one genuinely unaddressed gap in the sovereign-mesh ecosystem: a federated, disaster-tolerant, PQ-aware admission and revocation layer that sits between identity and existing data-plane overlays. It composes with what works rather than reinventing it.

The novel hard parts — DID-based per-Site roots, transparency-logged Site issuance, offline-mode key rotation under partition, VC-based revocation with Re-Affirmation under partition, disaster-mode quorum issuance with retroactive audit — are concentrated in one document and roughly 12–18 months of focused implementation work. Everything else (transport, routing, edge protocols) is someone else's problem already.
