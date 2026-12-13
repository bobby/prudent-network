# ADR-0019 — OID4VCI Pre-Authorized Code Flow issuer (Phase 1B.2)

**Status:** Accepted
**Date:** 2026-05-19
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0001 (DEPENDENCIES §J — OID4VCI "at-risk, hand-roll required"), ADR-0010 (prudent-admission crate scaffold), ADR-0011 (`MemberVC` wire type), ADR-0014 (L15 thumbprint at decode), ADR-0015 (Rekor transparency client — verifier-side; this ADR adds the submitter trait the issuer needs), ADR-0017 (Phase 1A deferrals closed), ADR-0018 (RAC server precedent for state-machine + pluggable-store pattern); ADMISSION.md §6.1 (OID4VCI Pre-Authorized Code Flow), §6.3 (member key generation requirements); lessons **L7** (size caps + per-token TTL), **L10** (zeroize discipline — `SecretKeyBundle` carries `ZeroizeOnDrop`), **L11** (discriminated error variants), **L15** (cross-protocol identity binding enforced at the issuance boundary)

## Context

Phase 1B.2 implements the primary issuance path per `ADMISSION.md §6.1`: a wallet redeems a pre-authorized code from a `CredentialOffer`, demonstrates key possession via a COSE_Sign1 proof, receives a `MemberVC` envelope. Per DEPENDENCIES §J the existing Rust OID4VCI crates are abandoned or unstable — hand-rolling the Pre-Authorized Code Flow subset is the only viable path.

The Phase 1B planning round locked four decisions that apply here:
- Walt.id interop is the gate (Phase 1B.5 close-out, not this batch).
- Capability Delta + Federation Group semantics already locked (ADR-0017).
- Roughtime defers to 1C — timestamps here are wall-clock.

## Decision

Five sub-modules under `prudent_admission::issuer::oid4vci`:

### 1. `types` — JSON wire types

Field-for-field implementation of OID4VCI 1.0 Final's Pre-Authorized Code Flow shapes:
- `CredentialOffer` + nested `GrantConfig` / `GrantParams` / `TxCodeConfig`
- `TokenRequest` / `TokenResponse`
- `CredentialRequest` + `ProofOfPossession` + `SubjectKeysWire`
- `CredentialResponse`
- `IssuerMetadata` + `CredentialConfiguration` (for the 1B.5 `/.well-known` endpoint)

Field names match the spec exactly — `pre-authorized_code` (hyphen), `urn:ietf:params:oauth:grant-type:pre-authorized_code` (full URI as JSON key), etc. — so walt.id-class wallets round-trip without surprises.

Custom proof type: `"cose_sign1_admission_vc"`. The OID4VCI spec accommodates custom proof types; using COSE_Sign1 over `SHA-256(c_nonce ‖ issuer_did)` matches ADMISSION §6.1's "Proof of key possession: COSE_Sign1 over the credential request" verbatim. JWT proof-type compatibility deferred to 1B.5 if walt.id requires it.

Custom credential format: `"cose_sign_admission_vc"`. The issued credential is the canonical `HybridEnvelope44` bytes base64url-encoded in the `credential` field; the wallet stores those bytes verbatim and presents them at relying parties.

### 2. `store` — pluggable backing stores

Two traits + two in-memory impls, mirroring the 1B.1 RAC server's pattern:

- `PreAuthCodeStore { insert, take, evict_expired, len, is_empty }` — atomic single-use semantics on `take`.
- `AccessTokenStore { insert, take, evict_expired, len, is_empty }` — same shape.

`PreAuthCodeEntry` carries:
- The `subject_pubkey_thumbprint` the issued VC binds to (out-of-band registration anchor).
- `ScopeSet` of granted capabilities.
- Optional `tx_code` (PIN — kept server-side; the offer advertises only the SHAPE).
- 10-min expires_at.
- `StatusListRef` for the issued VC's revocation slot.
- VC validity window (`valid_from`, `valid_until`).

`AccessTokenEntry` carries the c_nonce + the inherited `PreAuthCodeEntry` context. The /token endpoint moves context across atomically.

### 3. `rekor` — submitter trait

`RekorSubmitter::submit(leaf_input, envelope_bytes, now_ms) → Result<InclusionProof, OID4VCIError>`. The issuer doesn't know HOW the proof is obtained — it just calls the trait. In-memory test impl returns canned proofs that match the verifier's one-leaf-tree convention; production-shaped HTTP submitter lands with 1B.5 walt.id gate when we know the exact Rekor v2 deployment shape.

### 4. `issuer` — state machine

Three sync methods + a tick-evict + an accessor:

- `generate_offer(...)` — caller has performed out-of-band registration; this stamps a fresh pre-auth code into the store and returns the `CredentialOffer`. Random material (the 32-byte code, the PIN shape detection) is computed deterministically from caller-supplied bytes for test pinning.
- `handle_token_request(...)` — validates grant type, takes the pre-auth entry, checks expiry + PIN, mints access_token + c_nonce, stores the access-token entry, returns `TokenResponse`.
- `handle_credential_request(access_token, req, vc_id, now_ms)` — takes access token, validates configuration ID + proof type, decodes `subject_keys`, enforces L15 thumbprint match against the stored pre-auth, decodes + verifies the proof envelope's payload + signature, builds the `MemberVC`, submits to Rekor for the inclusion proof, re-builds with the final proof, signs hybrid, returns `IssuedCredential { vc, envelope, response }`.

The issuer holds `Arc<SecretKeyBundle>` for the site root signing material — using the existing prudent-core type avoids leaking `ml_dsa::SigningKey<MlDsa44>` across the crate boundary (the wrong-pattern attempt did, and was refactored before commit). `SecretKeyBundle` carries `ZeroizeOnDrop` per L10.

### 5. `error` — discriminated `OID4VCIError`

20 variants — one per silent-drop path in the three-step flow:

| Step | Variant | Trigger |
|------|---------|---------|
| Generic | `Json` | serde_json parse failure |
| /token | `UnsupportedGrant` | grant_type != pre-authorized_code |
| /token | `PreAuthCodeNotFound` | unknown code OR replay (single-use take) |
| /token | `TxCodeRequired` | offer had PIN; request omitted it |
| /token | `TxCodeMismatch` | wrong PIN |
| /token | `PreAuthCodeExpired` | past 10-min TTL |
| /credential | `MissingAccessToken` | (HTTP-layer; reserved) |
| /credential | `AccessTokenNotFound` | unknown OR expired |
| /credential | `UnsupportedConfiguration` | wrong configuration_id |
| /credential | `UnsupportedProofType` | proof_type != "cose_sign1_admission_vc" |
| /credential | `ProofBase64` | base64 decode failure |
| /credential | `ProofEnvelope` | envelope decode / shape rejection |
| /credential | `ProofPayloadMismatch` | payload != SHA-256(c_nonce ‖ issuer_did) |
| /credential | `SubjectKeysDecode` | base64 / length failure |
| /credential | `L15ThumbprintMismatch` | presented keys' thumbprint ≠ pre-auth's |
| /credential | `ProofSignatureFailed` | Ed25519 verify failure |
| Build | `HybridSig` | (internal — invariant breakage) |
| Build | `CredentialBuild` | credential-layer field error |
| Build | `EnvelopeEncode` | envelope encode failure |
| Rekor | `Rekor` | submitter-side failure |

### 6. Scope explicitly NOT shipped in 1B.2

- **axum HTTP routes.** The state machine ships as sync methods returning typed JSON values; the HTTP wrapper lands with 1B.5 walt.id interop where we'll see header / framing expectations from a real wallet. Mirrors the Phase 1A.4 pattern (transparency client shipped, HTTP-bearing tests deferred to 1A.5).
- **JWT proof types.** Phase 1B.2 supports only the `cose_sign1_admission_vc` proof. If walt.id requires JWT, 1B.5 adds a parallel proof variant.
- **Authorization Code Flow.** Out of scope per ADMISSION §6.1; Pre-Authorized only.
- **Wallet Attestation, DPoP, dynamic discovery.** Phase 2 or later.
- **Production HTTP-shaped Rekor submitter.** The trait is in place; the in-memory test impl drives 1B.2's tests. Real submitter lands in 1B.5.

## Consequences

### Positive

- **Primary issuance path lives end-to-end.** A caller can drive `generate_offer → handle_token_request → handle_credential_request` synchronously and get a `HybridEnvelope44` that round-trips through `Verifier::verify`.
- **L15 enforced at the issuance boundary** (`L15ThumbprintMismatch`). The Phase 1A.5 verifier already re-checks L15 at decode (ADR-0014); the issuance-side counterpart closes the loop: "what we issued is what the verifier accepts."
- **Pluggable randomness.** Both the pre-auth code (32 bytes) and the access_token + c_nonce (32 bytes each) are caller-supplied per call. Tests pin determinism; production fills from `rand::random()`. Matches the 1B.1 RAC server pattern.
- **L7 caps + TTLs at every store boundary.** 10-min pre-auth, 5-min access_token, 5-min c_nonce. Single-use semantics on every `take()` defeats replay even if a TTL window is wider than needed.
- **L10 zeroize.** Site root secret material held as `Arc<SecretKeyBundle>` — the bundle's `ZeroizeOnDrop` fires when the last issuer clone drops.
- **14 e2e tests cover the attack matrix.** Happy round trip (with verifier-side acceptance), PIN-required path, plus 12 negative scenarios (replayed code, expired code, missing PIN, wrong PIN, unknown token, wrong configuration, unsupported proof type, wrong c_nonce, bad signature, L15 mismatch, unknown grant, unknown access token).
- **No new prudent-core types.** All wire-type discipline lives in `prudent_core` already; the issuer's JSON shapes are 1B.2-local.

### Negative

- **No HTTP routes shipped.** The 1B.5 walt.id gate is the next sub-batch; until then, the state machine is library-only. A consumer that wants HTTP today wires axum themselves around the sync methods (the surface is `&self` + `&request → Result`).
- **JWT proofs not supported.** If walt.id needs JWT, 1B.5 adds it. Documented as a known unknown.
- **Pre-auth registration is out-of-band.** The issuer doesn't ship a registration UI / API; the caller is expected to map `member_email → pubkey_thumbprint` through whatever channel the deployment uses (web form, in-person enrolment, email-with-key-attachment). 1B.5 or Phase 2 may add a typed enrolment flow.
- **No persistent stores in tree.** Both `InMemoryPreAuthCodeStore` and `InMemoryAccessTokenStore` are test-grade. Production deployments wire their own (Redis / RocksDB / SQLite) impls behind the existing trait shape.
- **Wall-clock timestamp tolerance only.** Roughtime defers to 1C per the locked planning decision.

### Residual risks

- **OID4VCI 1.0 Final corner cases.** The spec has implementation traps (proof-of-possession variants, c_nonce rotation, transactional codes with one-time replacement). 1B.2 implements the simplest correct subset; 1B.5 walt.id interop is the test of whether the subset is wallet-compatible. If walt.id rejects, the ADR documents the deviation + we either adapt or substitute a different reference wallet.
- **No discovery doc served.** The `IssuerMetadata` struct exists; the `/.well-known/openid-credential-issuer` endpoint that returns it doesn't (1B.5). A wallet that requires discovery before redemption can't redeem against 1B.2-only.

## Alternatives considered

### Use the existing `oid4vci` crate (v0.1.0)

Rejected per DEPENDENCIES §J: last touched June 2023, abandoned, doesn't track the spec's January 2026 Final version.

### Use the `impierce/openid4vc` crate family

Considered. Rejected: no stable release; API churn would force us to track a moving target. Hand-rolling the subset we need is the same effort with no upstream dependency.

### Wallet-attestation flow (OID4VCI 1.0 §8)

Out of scope. Wallet Attestation requires a separate trust framework for wallet-binding; admission-layer credentials already bind to specific member keys via the L15 thumbprint, so the attestation surface adds complexity without security benefit for our threat model.

### Issuer holds raw `Ed25519SigningKey + ml_dsa::SigningKey<MlDsa44>` instead of `SecretKeyBundle`

Tried first. Rejected because it leaked `ml_dsa::SigningKey<MlDsa44>` across the crate boundary. `SecretKeyBundle` is the existing canonical "Site root identity" carrier in `prudent_core::identity`; using it keeps the issuer's public API ml-dsa-free.

### Combine `PreAuthCodeStore` + `AccessTokenStore` into one trait

Considered. Rejected because the two stores have distinct lifecycles (10-min vs 5-min TTL; pre-auth survives token issuance via the inherited entry). Keeping them separate makes the lifecycle explicit.

### Defer the proof-of-possession check to the verifier

Rejected. The verifier doesn't know about wallets — it consumes signed credentials. The issuance-side proof of possession is what establishes that the wallet possesses the keys the credential will bind to. Without this check at the issuance boundary, anyone with a stolen pre-auth code could issue a credential for their own keys.

## Implementation notes

This sub-batch:

1. **`crates/prudent-admission/src/issuer/oid4vci/{mod,types,store,rekor,error,issuer}.rs`** — new module (~1400 LoC).
2. **`crates/prudent-admission/src/issuer/mod.rs`** — `pub mod oid4vci`.
3. **`crates/prudent-admission/tests/oid4vci_e2e.rs`** — 14 e2e tests covering full round-trip + 12 attack scenarios.
4. **`crates/prudent-admission/Cargo.toml`** — promote `sha2` from dev-deps to deps (consumed by the proof payload hash).
5. **`decisions/ADR-0019-oid4vci-issuer.md`** — this file.
6. **`decisions/README.md`** — index ADR-0019.

**Tests at this commit:**
- `prudent-admission` lib: 85 (no change — module unit tests are inline).
- `prudent-admission` `oid4vci_e2e` integration: 14 new tests.
- `prudent-admission` `rac_e2e` integration: 15 (unchanged from 1B.1).
- `prudent-admission` `verifier_e2e` integration: 31 (unchanged from 1B.0).
- All seven CI lanes green: workspace tests, no-default-features, multi-seed madsim (5 seeds + determinism), clippy `-D warnings`, fmt, rustdoc `-D warnings`, no_std core check.

## Phase 1B.2 follow-up items

- **axum HTTP routes wrapper.** Phase 1B.5 walt.id gate.
- **`/.well-known/openid-credential-issuer` route handler** that serves the `IssuerMetadata` struct. Phase 1B.5.
- **JWT proof type compatibility** — if walt.id requires it. Phase 1B.5.
- **Production HTTP Rekor submitter** — the trait is in tree; the impl lands when an admission Site's Rekor v2 deployment is reachable.
- **Member enrolment surface** — typed API for the out-of-band registration step that populates `subject_pubkey_thumbprint → member_metadata`. Phase 1C operations work.
- **OID4VCI batch issuance** (multiple credentials in one request). Out of scope until a deployment surfaces the need.

## Post-merge review follow-ups (2026-05-19)

Applied in the immediate review-fix commit:

- **PoP signing input is now a real COSE_Sign1 payload.** The
  wallet signs `POP_DOMAIN_TAG ‖ len_be(c_nonce) ‖ c_nonce ‖
  len_be(issuer_did) ‖ issuer_did` (no SHA-256 wrap — the
  Ed25519 inside `Ed25519Envelope` signs the payload bytes
  directly). Domain separation + length prefixes defeat both
  cross-protocol re-signing and the variable-length boundary
  ambiguity the prior bare-concat layout admitted. Matches the
  `proof_type = "cose_sign1_admission_vc"` claim that the prior
  format drifted away from.
- **PIN comparison uses `subtle::ConstantTimeEq`.** Length-prefix
  check first (length leakage is already public via the offer's
  `tx_code.length` field); constant-time byte compare on equal-
  length inputs.
- **Validate-before-take on /credential.** The access token is
  read via the new `AccessTokenStore::get` first, every
  validation runs (TTL, configuration_id, proof_type, L15
  thumbprint, proof signature), and only then is the token
  consumed via `take`. A wallet whose proof is rejected can
  retry against the same token instead of having its allowance
  burned by an attacker firing malformed /credential requests at
  a guessed token. New regression test
  `access_token_survives_failed_validation_for_retry`.
- **L7 caps on every JSON `String` field** in `types.rs` via
  `#[serde(deserialize_with)]` helpers + four size constants
  (1 KiB / 4 KiB / 16 KiB / 16 entries). Defence in depth ahead
  of the 1B.5 axum body cap.
- **`RekorSubmitter::submit` trait surface cleaned.** Dropped
  the `envelope_bytes: &[u8]` parameter (the leaf-hash input is
  what determines inclusion per ADR-0016; the envelope wasn't
  load-bearing). Issuer's `handle_credential_request` now
  submits before building the envelope, removing the prior
  placeholder-then-replace dance.
- **Historical clock-skew tolerance** (superseded by ADR-0160).
  `DEFAULT_CLOCK_SKEW_TOLERANCE_MS =
  60_000` originally extended the pre-auth-code and access-token expiry
  checks by 60 seconds.
- **`OID4VCIError::as_oauth_code()`** maps every variant to an
  OAuth 2.0 / OID4VCI standard error code (`invalid_grant`,
  `invalid_token`, `invalid_proof`, `unsupported_grant_type`,
  `unsupported_credential_format`, `server_error`) for the
  Phase 1B.5 HTTP wrapper.
- **New `TxCodeUnexpected` discriminator** — wallet presents a
  PIN against an offer that didn't require one (L11 visibility).
- **New `AccessTokenExpired` discriminator** distinct from
  `AccessTokenNotFound` so wallets can tell "expired → re-run
  /token" from "never existed → give up."
- **New e2e tests**: `access_token_survives_failed_validation_for_retry`,
  `rejects_cross_issuer_proof_transplant`,
  `rejects_expired_access_token_distinct_from_not_found`,
  `tx_code_unexpected_surfaces_l11_discriminator`,
  `oauth_error_codes_cover_expected_variants`.

Tests: prudent-admission `oid4vci_e2e` 14 → 19 tests. All seven
CI lanes green.

## References

- ADMISSION.md §6.1 — OID4VCI Pre-Authorized Code Flow
- ADMISSION.md §6.3 — Member key generation requirements
- OID4VCI 1.0 Final (OIDF, January 2026) — the spec being implemented
- DEPENDENCIES.md §J — Rust OID4VCI landscape (abandoned crates)
- ADR-0011 — `MemberVC` wire type
- ADR-0014 — L15 thumbprint at decode (verifier side)
- ADR-0018 — RAC server pattern (state machine + pluggable stores, mirrored here)
- Phase 1B planning decision log (walt.id gate scope, Roughtime deferral, Delta + Federation Group locked semantics)
