# ADR-0011 — `prudent_core::credentials` + `capability` (Phase 1A.1)

**Status reference/bucket identity layout: Superseded by [ADR-0098](ADR-0098-status-reference-binding.md).** References require an explicit bucket number; signed buckets bind the canonical list URL. Historical two-field references below are not accepted.

**Transparency receipt/leaf convention: Superseded by [ADR-0091](ADR-0091-content-bound-private-transparency.md).** Historical embedded-proof/UUID claims below are not the current protocol.

**COSE profile/signing status: Superseded by [ADR-0090](ADR-0090-strict-standard-cose-profile.md).** Unrelated raw-signature rules remain in force.

**Status:** Accepted

**Partially superseded by ADR-0105:** Capability Delta claims now require their
own signed `status_list_ref`; the earlier missing-reference shape is rejected.
**Date:** 2026-05-18
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0005 (codec::cose hybrid envelope), ADR-0010 (prudent-admission crate scaffold); ADMISSION.md §3.2 (Member VC), §5.1 (X-Site TC), §7.1 (RAC), §11 (Capability scope registry), §5.2 (Federation Group); ROADMAP §5.1 (Phase 1A deliverables); lessons **L4** (hybrid envelope two-entry), **L7** (size caps at decode time), **L8** (chain ⊆ parent capability), **L11** (silent failures visible), **L15** (cross-protocol identity binding)

## Context

ADMISSION.md §3.2 / §5.1 / §7.1 / §11 / §5.2 specify five credential
shapes that flow across the admission protocol: Member VC, X-Site TC,
Re-Affirmation Credential (RAC), Capability Delta, Federation Group.
Each is a typed CBOR map wrapped in a signature envelope —
[`HybridEnvelope44`] for long-validity credentials (1-year typical) and
[`Ed25519Envelope`] for short-validity RAC (1-hour default).

Phase 0.F (ADR-0005) landed the envelope structure but not the typed
contents. The Phase 1A verifier (1A.5) needs typed credentials to
walk; the issuer (Phase 1B) needs them to mint; the consumer agents
(Phase 1C) need them to inspect.

Three coupled gaps close in this sub-batch:

1. **The five credential types as Rust structs + encode/decode**, so
   the verifier / issuer / agents have a typed surface to operate on
   without re-deserializing CBOR by hand.
2. **A capability scope grammar** (`Scope` + `ScopeSet` with
   `is_subset_of`) — the L8 enforcement primitive the verifier calls
   at every X-Site TC chain hop.
3. **The `COSE_Sign1` envelope** — Ed25519-only single-signature
   variant for short-validity artifacts (RAC, status-bucket sigs,
   `did.json.sig`, snapshot sigs).

## Decision

Two new modules in `prudent-core` + one in `codec`.

### 1. `prudent_core::capability` (unconditional)

Path: `crates/prudent-core/src/capability.rs`. Not gated by `crypto`
— the verifier (which is `crypto`-gated) uses it, but the credential
parser needs it too, and we want the parser-only build to still
expose scope grammar.

```rust
pub enum Scope {
    Admission(String),                          // "mesh.peer", "admin.site"
    Site { domain: String, name: String },      // "site:example.com/scope"
}

pub struct ScopeSet { /* Vec<Scope> */ }

impl ScopeSet {
    pub fn is_subset_of(&self, parent: &ScopeSet) -> bool;  // L8 primitive
    pub fn union(&self, other: &ScopeSet) -> Self;          // Capability Delta resolution
    pub fn contains(&self, scope: &Scope) -> bool;
}
```

**L7 caps:** `MAX_SCOPE_LEN = 256`, `MAX_SCOPES_PER_SET = 64`.
Enforced at parse time (`Scope::from_str`, `ScopeSet::from_strings`).

**L11 errors:** `ScopeError::{Empty, TooLong, InvalidAdmissionChar,
MalformedSiteScope}` and `ScopeSetError::{TooMany, InvalidScope {
position, source }}`. Each variant names the position + reason so
downstream code can produce precise diagnostics.

### 2. `prudent_core::credentials` (crypto-gated)

Path: `crates/prudent-core/src/credentials/{mod,member_vc,x_site_tc,rac,capability_delta,federation_group}.rs`.

Gated by `crypto` because every credential embeds a
`HybridSignature44` or Ed25519 envelope (from `crypto::hybrid` /
`crypto::primitives`).

Each credential has the same shape:

```rust
impl MemberVC {
    pub fn encode_payload(&self) -> Vec<u8>;
    pub fn encode_to_envelope(&self, sig: HybridSignature44) -> HybridEnvelope44;
    pub fn decode_from_envelope(env: &HybridEnvelope44) -> Result<Self, CredentialError>;
    pub fn decode_payload(payload: &[u8]) -> Result<Self, CredentialError>;
}
```

The `decode_payload` separation matters for testability — the
verifier (1A.5) decodes the envelope structurally first (via
`HybridEnvelope44::decode`, which enforces L4), then asks the
credential to extract typed fields from the envelope's `payload`
bytes. Cryptographic verification (`verify_hybrid_44`) is a separate
step the verifier calls between envelope-decode and credential-
decode.

**Common types** live in `credentials/mod.rs`: `DidUri` (with
prefix + length validation), `StatusListRef`, `InclusionProof`,
`SthRef`. Plus the shared `CredentialError` enum with discriminated
variants per failure class (L11).

**L7 caps:** `MAX_DID_URI_LEN = 256`, `MAX_BUCKET_URL_LEN = 512`,
`MAX_MERKLE_PATH_LEN = 32`, `MAX_CREDENTIAL_PAYLOAD = 64 KiB`.

**L15 enforcement at the type level:** `MemberVC::subject_pubkey_thumbprint`
is `PubkeyThumbprint` (not `[u8; 32]`); the verifier (1A.5) confirms
that the thumbprint equals `KeySetBytes::thumbprint(&subject_keys)`
before accepting the credential.

### 3. `prudent_core::codec::cose_sign1` (crypto-gated)

Path: `crates/prudent-core/src/codec/cose_sign1.rs`. The Ed25519-only
single-signature envelope, mirrored after `codec::cose`'s
HybridEnvelope but type-enforced to:

```rust
pub struct Ed25519Envelope {
    pub payload: Vec<u8>,
    pub signature: [u8; ED25519_SIG_LEN],   // type-enforced 64 bytes
}
```

Decoder enforces the three structural rules from `PROTOCOLS §3.1`:
- `protected.alg = -8` (EdDSA / Ed25519)
- `signature.len() = 64`
- `payload != nil` (detached signatures rejected, same posture as
  `EnvelopeError::DetachedPayloadRejected` from the codec::cose
  commit `36d663d`)

### 4. Choice: dCBOR `Map` with string keys

ADMISSION.md describes every credential as a CBOR map with string
keys (`"v"`, `"vc_id"`, `"issuer"`, etc.). We encode this directly via
`dcbor::Map` — keys are CBOR text strings, values are typed
(integers, byte-strings via `dcbor::ByteString`, nested maps for
sub-structures like `subject_keys` / `status_list_ref` /
`transparency_proof`).

CLAUDE.md "Conventions" mentions integer keys: "Every top-level
CBOR map carries `v` at key 0. Map keys [0, 23] reserved for the
spec." That's the convention for *Prudent's own* protocol messages.
The credential maps follow ADMISSION.md's prose verbatim (string
keys); both are valid dCBOR, and changing later is a wire-format
break we'd handle with a vN spec rev. Defer the integer-key
migration to a future ADR when the verifier ecosystem can rotate.

### 5. CDDL files

Five new files under `spec/cddl/credentials/`:

- `member-vc.cddl`
- `x-site-tc.cddl`
- `reaffirmation.cddl`
- `capability-delta.cddl`
- `federation-group.cddl`

Each declares the claim-map shape that fills the signature
envelope's payload. The `cddl compile-cddl` CI lane (Phase 0.J)
parses all five per PR.

**One quirk:** The `cddl` CLI we use (`cddl` 0.x crate) doesn't accept
range-bounded sizes like `tstr .size (..256)` — only exact sizes.
The CDDL files use unbounded `tstr` / `bstr` for variable-length
fields; the L7 size caps live in the Rust source (the canonical
location anyway, since the CDDL CLI rule binding for our `cddl
compile-cddl` lane only checks syntax, not vector validation).

### 6. Locked conformance vectors: deferred to 1A.5

The Phase 1A plan called for ~78 hand-pinned vectors across the five
credential types. **This sub-batch lands the wire types + ~10 round-
trip + negative-case unit tests embedded in the credential modules,
not the full vector corpus.** Rationale: the 50-negative-vector gate
(ROADMAP §5.1) is most-meaningfully exercised when the verifier
state machine lands (1A.5) — that's where the attack-scenario matrix
becomes concrete (expired, revoked, replayed-nonce, stale-STH,
cross-Site chain break, capability-subset violation, etc.). Producing
78 hand-pinned vectors now means generating bytes against an as-yet-
unwritten verifier; producing them in 1A.5 means each vector
corresponds to a specific verifier branch. The latter is L5 in
spirit (every primitive ships byte-exact test vectors) — the
"primitives" we're protecting at gate-time are the verifier's
decision branches, not the credential round-trip itself (which is
unit-test-covered here).

The credential CDDL files DO land in this sub-batch; CDDL is the
normative wire contract (L1) regardless of when the vector corpus
fills out.

## Consequences

### Positive

- **Five credential types are typed Rust + on-wire dCBOR.** Issuers
  (Phase 1B) can mint them; verifiers (Phase 1A.5) can decode +
  inspect; agents (Phase 1C) can plug them into their respective
  drivers.
- **L8 has a primitive: `ScopeSet::is_subset_of`.** The verifier
  loop walks X-Site TC chains and calls this at every hop; the
  capability-subset enforcement is a one-line check.
- **`COSE_Sign1` lands as a sibling envelope to `COSE_Sign`.** RAC,
  status-bucket sigs, `did.json.sig` (Phase 1A.3), and the daily
  status snapshot all need it; one common type covers everything.
- **L11 discriminator pattern continues.** `CredentialError`,
  `ScopeError`, `ScopeSetError`, `CoseSign1Error` each have variants
  per failure class — never silent coercion. Same posture as
  `EnvelopeError` (Phase 0.F) and `VerifyError::MalformedSignature`
  (commit `94cab2b`).
- **All seven CI lanes green.** workspace test (19 groups, 76 unit
  tests in prudent-core including 10 new credential + scope tests),
  multi-seed madsim lane, no-default-features check, the embedded
  `cargo check`, clippy, fmt, rustdoc, and the cddl-compile lane (5
  new credential CDDL files all conformant).

### Negative

- **`cddl` CLI's size-range limitation** forced us to drop on-wire
  size annotations from the CDDL files. The L7 caps live in Rust;
  the CDDL is shape-only. If we ever swap CDDL CLIs (e.g., to one
  that supports `.size (n..m)` from RFC 8610), we can tighten the
  CDDL files; documented here so a future contributor doesn't think
  the cap-free CDDL is intentional design choice.
- **78 vectors not produced here.** The plan called for them; ADR-0011
  defers to 1A.5 with the rationale captured above. Trade-off:
  earlier vector locking would catch encoding-side regressions
  before the verifier exists, but the cost is producing bytes
  against an unwritten consumer. L5 still gets enforced — just at
  the verifier-decision level in 1A.5, not at the credential-shape
  level here.
- **String keys, not integer keys.** Follows ADMISSION.md prose
  literally but diverges from CLAUDE.md's general "integer keys
  [0,23] reserved" convention. Wire-format migration is a future
  ADR.
- **Federation Group + Capability Delta wire formats are designer-
  reasonable extensions, not spec-quoted.** ADMISSION.md §11 and
  §5.2 describe the concept but not the field-by-field shape;
  this ADR pins reasonable defaults consistent with the prose.
  Marked as such in the module docs.

### Residual risks

- **No CWT-VC binding yet.** ADMISSION.md §3.2 says "credentials
  use the CWT-wrapped VC format (RFC 9596)". RFC 9596 isn't an
  off-the-shelf crate; we ship the structural shape (claim-map
  in `HybridEnvelope44` payload), which is *equivalent* to CWT-VC
  in substance but doesn't carry the formal RFC 9596 envelope
  tags. ADMISSION.md prose is the source of truth; a future ADR
  can fold the RFC 9596 tags in.
- **Capability scope hierarchy not enforced.** Per §11: "Hierarchical
  scope semantics (e.g., `admin` implies `admin.site` implies
  `mesh.peer`) are NOT defined at the protocol layer." The verifier
  matches exact strings. Operators who want hierarchy can implement
  locally; not our concern.

## Alternatives considered

### Use `serde` + `serde_cbor` for the credential encode/decode

Rejected. `serde_cbor` is permissive CBOR; we'd lose the L2 strict-
subset discipline `dcbor` enforces. The hand-rolled
`dcbor::Map::insert` + `extract::<K, V>` pattern is more verbose
but byte-exact under dCBOR's deterministic profile.

### Generate the credential types from CDDL via a code generator

Considered. `cddl-codegen` exists. Rejected because (1) it would
generate `serde_cbor`-style types, defeating point above; (2) the
credential surface is small enough (~120 LoC per type) that hand-
writing is clearer than generating; (3) we'd still want the typed
`encode_to_envelope` / `decode_from_envelope` adapter layer on top
of any generated types, which is most of the work anyway.

### Defer Federation Group + Capability Delta to Phase 1D

Considered. Both are under-specified in ADMISSION.md. Rejected
because the verifier (1A.5) needs the typed wire shapes to *handle*
these credentials when they appear in a chain — the L8 union logic
calls `ScopeSet::union(base.capabilities, active_delta)`, which
needs the delta type to exist. Better to ship a reasonable default
shape now and refine when ADMISSION.md tightens.

### Produce all 78 vectors in this sub-batch

Considered (the plan's original scope). Deferred per "Negative
consequences" — vector generation against an unwritten verifier
produces bytes that may need to change once the verifier shape
solidifies. Better to lock vectors against the verifier's actual
decision branches in 1A.5.

## Implementation notes

This sub-batch:

1. **`crates/prudent-core/src/capability.rs`** — new; 11 unit tests.
2. **`crates/prudent-core/src/credentials/mod.rs`** — new; shared
   types (`DidUri`, `StatusListRef`, `InclusionProof`, `SthRef`),
   error enum, dcbor extract helpers.
3. **`crates/prudent-core/src/credentials/member_vc.rs`** — new;
   round-trip test + 3 negative tests (wrong protocol version,
   oversize Merkle path, bad DID URI).
4. **`crates/prudent-core/src/credentials/x_site_tc.rs`** — new;
   round-trip test.
5. **`crates/prudent-core/src/credentials/rac.rs`** — new; round-
   trip test + wrong-type-field rejection test.
6. **`crates/prudent-core/src/credentials/capability_delta.rs`** —
   new; round-trip test.
7. **`crates/prudent-core/src/credentials/federation_group.rs`** —
   new; round-trip test.
8. **`crates/prudent-core/src/codec/cose_sign1.rs`** — new;
   `Ed25519Envelope` with round-trip + 4 negative tests (oversize,
   detached payload, wrong alg, wrong sig length).
9. **`crates/prudent-core/src/lib.rs`** — declare `capability` (uncond)
   + `credentials` (crypto-gated).
10. **`crates/prudent-core/src/codec/mod.rs`** — declare `cose_sign1`
    (crypto-gated).
11. **`crates/prudent-core/src/codec/cose.rs`** — promote two helpers
    (`alg_label`, `alg_int`) to `pub(crate)` so `cose_sign1` can
    reuse them.
12. **`spec/cddl/credentials/*.cddl`** — five new CDDL files, all
    pass `cddl compile-cddl`.
13. **`decisions/ADR-0011-credentials-wire-types.md`** — this file.
14. **`decisions/README.md`** — index ADR-0011.

**Tests at this commit:** prudent-core lib unit jumped from 48 (after
commit `36d663d`) to 76, +28: 11 capability + 7 cose_sign1 + 5 round-
trip + 5 negative-case credential tests. Workspace total: 19 test
groups, all green under both lanes.

## Follow-up items

- **78-vector credential corpus** lands in 1A.5 alongside the verifier's
  attack-scenario matrix.
- **CWT-VC RFC 9596 envelope tagging** — track upstream; ADR follow-up
  when an off-the-shelf crate matures or the formal envelope is
  needed.
- **CDDL size-range syntax** — when the cddl CLI gains range support
  (or we swap to a different tool), re-add `.size (..N)` annotations
  to the credentials CDDL files; the Rust-side L7 caps stay
  authoritative either way.

## References

- ADMISSION.md §3.2 (Member VC field list)
- ADMISSION.md §3.3 (status-list bucket shape + the `StatusListRef`
  this credential carries)
- ADMISSION.md §3.4 (Rekor inclusion proof + STH shape)
- ADMISSION.md §5.1 (X-Site TC field list)
- ADMISSION.md §5.2 (Federation Group concept)
- ADMISSION.md §7.1 (RAC field list + the 3-message protocol shape)
- ADMISSION.md §11 (Capability scope registry)
- ADR-0005 §"Decision" — `HybridEnvelope44` / `HybridEnvelope65` that
  every long-validity credential wraps in
- ADR-0010 — `prudent-admission` crate scaffold that the
  verifier (1A.5) consuming these types will live in
- commit `36d663d` — `EnvelopeError::DetachedPayloadRejected`; mirrored
  in `CoseSign1Error::DetachedPayloadRejected`
- commit `94cab2b` — `VerifyError::MalformedSignature` precedent for
  parse-vs-value discrimination, followed here by
  `CredentialError::{WrongField, WrongByteLen, WrongProtocolVersion}`
- CLAUDE.md "Wire format" + lessons L1, L3, L7, L8, L11, L15
