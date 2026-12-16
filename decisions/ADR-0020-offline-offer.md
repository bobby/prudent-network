# ADR-0020 — Offline (QR-bound) Credential Offer (Phase 1B.3)

The deployed profile in Admission §6.2 requires a configured audience and a
logged Member VC. The scoped issue and redemption functions replace the
initial function names below. ADR-0140 specifies the current durable
redemption and interval-time boundary.

> ADR-0139 supersedes the replay-cache and redemption procedure in this record.

**Status:** Accepted
**Date:** 2026-05-19
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0011 (credential wire types — `MemberVC` / `HybridEnvelope44` already shipped), ADR-0018 (Rac envelope precedent), ADR-0019 (OID4VCI issuer — sibling Phase 1B issuance flow); ADMISSION.md §6.2 (QR-bound Credential Offer); feedback memories `validate-before-consume`, `per-field-l7`, `domain-separation`; lessons **L7** (size caps), **L11** (discriminated errors), **L15** (cross-protocol identity binding)

## Context

ADMISSION.md §6.2 specifies a fully-offline credential delivery path for environments where the OID4VCI HTTPS endpoint is unreachable (disaster, partition, in-person ceremony, deliberate air-gap). The Site pre-issues a `MemberVC`, wraps it inside an `OfflineCredentialOffer` envelope, and hands the bytes off as a QR code, DataMatrix, or sneakernet payload.

The Phase 1B.3 deliverables are:

1. The `OfflineCredentialOffer` wire type — a thin envelope around the pre-issued `HybridEnvelope44`-encoded `MemberVC` bytes.
2. An issuer-side `build_offer` helper that signs the envelope with the Site root's Ed25519 key.
3. A receiver-side `validate_offer` helper that verifies the signature, enforces the `expires_at` field, and rejects replays via a pluggable `ReplayCache`.
4. A `base64url`-no-pad QR codec.

## Decision

### 1. Wire type lives in `prudent-core::credentials::offline_offer`

Same crate-placement pattern as `Rac` (Phase 1A.1): the wire type and canonical-dCBOR codec live in `prudent-core` so any consumer that needs to decode an offer (wallet, audit tool, future Disaster Mode replay) can do so without depending on `prudent-admission`. The issuer-side builder + receiver-side validator live in `prudent-admission::issuer::offline_offer` because they need access to admission-layer primitives (the Site root signing key, the replay cache trait, the `DidUri` pinning).

### 2. At-rest wire form: `Ed25519Envelope` (COSE_Sign1) over canonical-CBOR offer fields

ADMISSION.md §6.2 specifies the offer as a CBOR map with an embedded `delivery_proof: COSE_Sign1` field. The implementation flattens the nested envelope into the outer envelope: the offer at-rest is a single `Ed25519Envelope` whose `payload` is the canonical-dCBOR encoding of `{v, type, issuer_did, credential, offer_id, expires_at}`. The Site root's Ed25519 signature over that payload is the delivery proof.

**Why flatten:**

- **Consistency with the Rac / MemberVC precedent.** Every other Site-signed artifact in the codebase follows the same `signed-envelope-around-canonical-cbor` discipline (`Rac` per ADR-0018, `MemberVC` per ADR-0011, status snapshots per ADR-0012). A single deviating shape for one artifact is a refactoring trap.
- **No recursive shape.** A nested `delivery_proof` inside an offer map raises "what does the proof sign over?" — natural answers are either "the offer minus the proof" (canonicalisation gymnastics) or "the proof signs nothing" (lol). The flattened shape sidesteps both.
- **Domain separation is preserved.** The signed payload carries `"type": "offline_credential_offer"` as a discriminator inside the dCBOR map, which (because dCBOR is deterministic and canonicalising) gives byte-distinct payloads from any other Site-signed artifact under the same Ed25519 root key. No cross-protocol forgery path: an attacker who captures a Site's signature over the offer's canonical bytes cannot reuse it as a Rac signature because the Rac's canonical encoding starts with `"type": "reaffirmation_credential"` and the two CBOR encodings diverge in the first few bytes.

### 3. L7 caps

Two per-artifact caps in `prudent-core::credentials::offline_offer`:

- `MAX_OFFER_PAYLOAD = 48 KiB` — the outer payload after envelope unwrap.
- `MAX_OFFER_CREDENTIAL_BYTES = 32 KiB` — per-field cap on the embedded `credential` byte string (the `HybridEnvelope44`-encoded `MemberVC`). Sized for a typical envelope (~10 KiB) with ample headroom for credentials carrying large `ScopeSet`s.

The per-field cap is independent of the outer cap by the L7-per-field-corollary discipline (`feedback_per_field_l7`): without it an adversary can pack the full 48 KiB outer budget into the `credential` field alone. The outer cap protects parse-boundary memory; the per-field cap protects post-parse handling.

### 4. Domain-separation discipline (deferred to type discriminator)

Unlike the RAC Message-3 signing input (which uses `b"prudent-rac-proof-v1\0"` + length-prefixed fields per `feedback_domain_separation`), the offline offer does NOT prepend an explicit domain tag. The justification:

- **The signing input is canonical dCBOR, not a hand-rolled byte concatenation.** The L15 shared-key concern in `feedback_domain_separation` applies when the same Ed25519 key signs *fixed-size SHA-256 digests over hand-rolled inputs*. Two different protocols hashing different fields can collide on the same 32-byte digest output. dCBOR canonical encoding does not collide across distinct map shapes.
- **`"type"` discriminators provide structural domain separation.** Every Site-signed artifact carries a different `"type"` literal at a stable canonical position. The Rac is `"reaffirmation_credential"`, the offline offer is `"offline_credential_offer"`, etc. dCBOR's map canonicalisation makes those payload bytes byte-distinct from one another.
- **Consistency with Rac + MemberVC.** Neither of those artifacts uses an explicit domain tag either; both rely on the type discriminator inside the canonical CBOR encoding. Adding a tag here while leaving them unchanged would be inconsistent.

This is a deliberate, documented exception to the per-cross-protocol-binding domain-tag rule. The rule itself stands; the offer's signing input has structural separation by virtue of being canonical-CBOR-with-type-discriminator. A future protocol that signs hand-rolled bytes under the same Site root key MUST still use a domain tag.

### 5. `ReplayCache` follows validate-before-consume

The receiver-side `validate_offer` enforces single-use of `offer_id` through a pluggable `ReplayCache` trait with `contains` (non-consuming peek) + `record` (atomic insert). Engine call order is `contains → expiry check → Ed25519 verify → record`, so a malformed-but-replay-cached offer cannot burn a legitimate offer slot for a retry. Matches the validate-before-consume discipline applied to OID4VCI access tokens in the Phase 1B.2 post-review (commit `0a48252`).

### 6. base64url-no-pad for QR transport

The QR codec uses `base64::engine::general_purpose::URL_SAFE_NO_PAD` (RFC 4648 §5, no padding) for envelope encoding. Same alphabet OID4VCI credential-offer URLs use, same alphabet Sigstore tooling uses. A ~10 KiB envelope encodes to ~14 KiB of ASCII — within a Version-40 QR's alphanumeric capacity, or one high-density DataMatrix.

The codec does NOT use a URL scheme prefix (e.g. `prudent-offline://?offer=...`) because the offline path is by definition not URL-bound — the bytes are scanned directly into the wallet's offline-offer handler. A future Phase 1C work item may add a URL-scheme variant for online fallback rendering.

## Consequences

**Positive:**

- One canonical artifact shape across all Site-signed Phase 1B issuance flows; no special-case in the verifier.
- Receivers can decode + verify offers offline using only `prudent-core` (no async, no network, no admission-layer state).
- The pluggable `ReplayCache` lets production deployments swap in a Redis-backed implementation without touching the validator surface.

**Negative / residual:**

- The implementation's offer shape (single COSE_Sign1) does not byte-match the spec's literal nested-`delivery_proof` shape. Documented here; ADMISSION.md §6.2 should be updated to match in a future spec-revision pass.
- No URL-scheme rendering. Production deployments that want a QR-with-fallback-URL pattern will need to ship that in Phase 1C.
- The `ReplayCache::contains` non-consuming peek means a multi-process deployment must serialise on the cache backend (Redis SETNX, Postgres advisory lock) — single-process `InMemoryReplayCache` is the only impl shipped today.

## Alternatives considered

### A. Honour the spec's nested `delivery_proof: COSE_Sign1` shape

**Rejected** because of the recursive-signing problem (delivery_proof signs over the offer; what does the offer's canonical encoding include for the delivery_proof slot during signing?) and the inconsistency with the Rac / MemberVC envelope discipline. The flattened shape preserves all security properties and is operationally simpler.

### B. Put the wire type in `prudent-admission::issuer::offline_offer`

**Rejected** because that places the canonical-CBOR codec behind the admission crate's API surface, forcing every consumer that wants to decode an offer (wallets, audit tooling, future replay tools) to depend on admission. The `prudent-core::credentials` location mirrors the Rac / MemberVC pattern: wire types in core, issuance state machines in admission.

### C. Explicit domain-separation tag prefixed to the signing input

**Rejected** as redundant with the canonical-CBOR type discriminator (see Decision §4). Could be revisited if a future protocol introduces hand-rolled byte signing under the same Ed25519 root key.

## Implementation notes

- `crates/prudent-core/src/credentials/offline_offer.rs` — `OfflineCredentialOffer` wire type, canonical-CBOR encode/decode, two L7 caps (`MAX_OFFER_PAYLOAD`, `MAX_OFFER_CREDENTIAL_BYTES`).
- `crates/prudent-admission/src/issuer/offline_offer/issuer.rs` — `build_offer` helper.
- `crates/prudent-admission/src/issuer/offline_offer/validator.rs` — `validate_offer`, `ReplayCache` trait, `InMemoryReplayCache`.
- `crates/prudent-admission/src/issuer/offline_offer/qr.rs` — base64url-no-pad codec.
- `crates/prudent-admission/src/issuer/offline_offer/error.rs` — `OfferError` discriminated enum (envelope decode / payload decode / DID mismatch / expired / replayed / QR decode).
- `crates/prudent-admission/tests/offline_offer_e2e.rs` — 11 tests covering happy round-trip, tampered bytes, expired, wrong DID, wrong key, replayed `offer_id`, QR alphabet rejection, oversized credential, MITM byte-swap, exact-expiry edge case.

## References

- `ADMISSION.md §6.2` — specification of the offline offer.
- `PROTOCOLS.md §3.1` — "Re-Affirmation (1–24 hour): Ed25519 only. PQ resistance bounded by short validity; size matters at QR scale." applied here.
- ADR-0011 — `MemberVC` / `HybridEnvelope44` wire types this offer wraps.
- ADR-0018 — Rac envelope precedent the offer follows.
- ADR-0019 — sibling OID4VCI issuer for the online flow.
- `feedback_validate_before_consume` — the `contains → verify → record` discipline applied to `ReplayCache`.
- `feedback_per_field_l7` — the per-field cap discipline applied to `MAX_OFFER_CREDENTIAL_BYTES`.
- `feedback_domain_separation` — exception documented in Decision §4.
