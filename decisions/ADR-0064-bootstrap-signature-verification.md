# ADR-0064 — Admission-served bootstrap signature verification (v1)

**Status:** Accepted — wire carriers superseded by [ADR-0097](ADR-0097-federation-evidence-carriers.md); signing profile by ADR-0090
**Date:** 2026-05-25
**Author:** Bobby Calderwood

## Context

`MESH_ROUTING.md §5` defines three bootstrap paths for a node joining a Prudent Mesh network:

- **§5.1 Operator-configured static list** — bytes on disk; trust comes from the operator's local fs.
- **§5.2 mDNS** — link-local discovery; bounded to the LAN.
- **§5.3 Admission-served** — the Site's DID Document advertises a `MeshRoutingBootstrap2025` service endpoint; new nodes HTTP-GET the endpoint and obtain a `BootstrapList` of well-known peers for the network.

Phase 2E.3 (ADR-0057) shipped the admission-served fetch path with the comment "signature verification is deferred to Phase 3 once signature verification is available." Phase 3 shipped the admission `Verifier` (3A) and the trust modes (3D/3E) but did not change the `BootstrapList` wire format — it still has no signature field. Today:

- `prudent_mesh::bootstrap::admission::fetch_bootstrap_list` does an HTTP GET, decodes CBOR, validates L7 caps, returns the list.
- The result is *trust-on-fetch*: any party that can MITM the HTTP request (or compromise the issuer's web infrastructure) can inject arbitrary peer addresses pointing nodes at adversary-controlled QUIC endpoints.
- The production runner (`prudent_mesh::bootstrap::manager`) knows this is unsafe and emits `tracing::debug!` instead of consuming the result.

The production admission-served bootstrap path is structurally dark — wired but not active — and will stay that way until the wire format carries a signature. This ADR closes that gap.

The project is pre-release, so this is a non-additive wire-format change: v1 ships with the signed format from the start, not a v1→v2 migration.

## Decision

**The admission-served `BootstrapList` ships as a signed envelope in v1. The signer holds a `MemberVC` carrying the new admission scope `mesh.bootstrap`, delegated by the Site root.**

Concretely:

### 1. Wire format

```cddl
SignedBootstrapList = {
    0 => uint,                          ; v: format version (= 1)
    1 => HybridEnvelope44,              ; envelope: signed BootstrapList payload
    2 => HybridEnvelope44,              ; signer_credential: MemberVC issued to the signer
    3 => [* HybridEnvelope44]           ; chain: X-Site TC envelopes if cross-Site (typically [])
}

BootstrapList = {
    0 => uint,                          ; v: payload version (= 1)
    1 => bstr .size 5,                  ; network_gid: NetworkGid
    2 => uint,                          ; valid_from: epoch ms (L26, caller-supplied now_ms compares)
    3 => uint,                          ; valid_until: epoch ms (replay window)
    4 => [* BootstrapPeer]              ; peers: up to MAX_BOOTSTRAP_PEERS
}
```

The existing `BootstrapPeer` shape is preserved. `BootstrapList` adds `valid_from` + `valid_until`; the rest of the body is identical to the Phase 2E shape.

**Domain separation (L25).** The hybrid signature in `envelope` is computed over `bootstrap_list_signing_input(payload_bytes)`:

```
b"prudent-bootstrap-list-v1\0" ‖ len_be(payload_bytes) ‖ payload_bytes
```

The signing input helper is a `pub` function in `prudent_mesh::bootstrap::types`, shared by signer and verifier. The canonical-CBOR `"v" + "type"`-discriminator argument explicitly does NOT apply — per L25, signing inputs under shared keys require explicit tag + length prefix.

### 2. Capability scope

**New admission scope `mesh.bootstrap`.** No registry edit is required — `prudent_core::capability::Scope::admission(s)` accepts any well-formed admission scope string; this ADR conventionally registers `mesh.bootstrap` as the name. Spec amendments:

- `ADMISSION.md §5` adds a paragraph documenting the `mesh.bootstrap` scope and its delegation pattern.
- `PROTOCOLS.md` capability registry table gets the new row (admission scope, description, owning protocol = mesh-routing).

The scope is *site-scoped* in practice: each Site delegates `mesh.bootstrap` to one or more operational keys (typically a single ops key per Site, rotating freely under normal credential rotation). Cross-Site `BootstrapList` signing is possible but expected to be rare; the `chain: [* HybridEnvelope44]` field accommodates it without becoming a hot path.

### 3. Signer credential model

The signer holds a `MemberVC` whose `subject_pubkey_thumbprint` is the signer's hybrid keypair thumbprint and whose `capabilities` include `mesh.bootstrap`. This `MemberVC` is the `signer_credential` field in `SignedBootstrapList`.

**Delegation, not Site-root direct.** The Site root never signs `BootstrapList`s directly — that would require an officer quorum per ADMISSION.md §6.1 every time peer addresses change, which is operationally infeasible. Instead the Site root issues a long-lived `MemberVC` to one or more operational keys with `mesh.bootstrap` capability; those keys sign `BootstrapList`s with short validity windows (24h–7d recommended) and rotate via normal credential rotation.

**The `chain` field is for cross-Site bootstrap.** A federation member can publish a `BootstrapList` signed under their own Site's `mesh.bootstrap` key but covering peers in a federated Site, if the X-Site TC chain proves the signer is recognized by the federated Site for that scope. Typical deployments leave `chain: []`.

### 4. Consumer verification path

`prudent_mesh::bootstrap::admission::fetch_signed_bootstrap_list(did_uri, resolver, http_client, verifier, now_ms) -> Result<BootstrapList, AdmissionBootstrapError>`:

1. HTTP GET the DID Document's `MeshRoutingBootstrap2025` service endpoint.
2. L7-cap the response body (`MAX_ADMISSION_BOOTSTRAP_BYTES = 64 KiB` stays; the signed envelope adds maybe 4 KiB hybrid sig + 6 KiB MemberVC + ~6 KiB chain ≤ 16 KiB headroom).
3. Decode `SignedBootstrapList`.
4. Verify the signer's `MemberVC`:
   ```rust
   let signer_input = VerifierInput::new(
       signed.signer_credential.clone(),
       Scope::admission("mesh.bootstrap")?,
       now_ms,
   );
   // Plus signed.chain when non-empty (Phase 1D X-Site TC discovery path).
   let signer_claim = verifier.verify(signer_input)?;
   ```
   This runs the full admission 8-step pipeline (envelope → claim → temporal → chain walk → hybrid sig → status list → Rekor → capability match) against the signer's credential. If the signer has been revoked, this step fails.
5. Verify the bootstrap envelope's hybrid signature against the signer's pubkeys from `signer_claim.claim.subject_keys`:
   ```rust
   verify_hybrid_44_bytes(
       &signer_claim.claim.subject_keys.ed25519,
       &signer_claim.claim.subject_keys.mldsa,
       &bootstrap_list_signing_input(&signed.envelope.payload),
       &signed.envelope.signature,
   )?;
   ```
6. Decode `BootstrapList` from `signed.envelope.payload`.
7. Check `valid_from <= now_ms < valid_until` (per L26 the consumer takes `now_ms` as a parameter; rejects expired or not-yet-valid lists).
8. Check `BootstrapList.network_gid` matches the consumer's expected GID (defence against cross-network confusion attacks).
9. Validate L7 caps on `peers` (per-peer validity + length cap).
10. Return the `BootstrapList`.

Any failure between steps 1 and 9 returns a discriminated `AdmissionBootstrapError` variant (L11) — the consumer logs the specific cause; the production runner declines the list and falls back to the other bootstrap paths.

### 5. Static-list path stays unsigned

Operator-configured static lists (`MESH_ROUTING §5.1`) keep the unsigned `BootstrapList` shape. Operators writing their own `bootstrap.cbor` and pinning it on disk have direct fs-level trust over their config; requiring a signature there is friction without security gain. The two consumers (`bootstrap::static_list` and `bootstrap::admission`) accept different shapes via distinct decode paths — the static-list path decodes `BootstrapList` directly; the admission path decodes `SignedBootstrapList` and verifies before extracting the inner `BootstrapList`.

### 6. Issuer-side helper

`prudent_mesh::bootstrap::sign::sign_bootstrap_list(payload, signer_secrets, signer_credential, chain) -> Result<SignedBootstrapList, BootstrapError>`:

- `payload: &BootstrapList` — the body to sign.
- `signer_secrets: &SecretKeyBundle` — the signer's hybrid keypair (Ed25519 + ML-DSA-44).
- `signer_credential: HybridEnvelope44` — the signer's own MemberVC carrying `mesh.bootstrap`.
- `chain: Vec<HybridEnvelope44>` — X-Site TC chain (empty for within-Site signing).

The helper canonical-encodes the payload, computes the L25 signing input, calls `prudent_core::crypto::hybrid::sign_hybrid_44`, and packages the result. Used by operator tooling (not invoked by the routing data-plane).

Lives in `prudent-mesh` rather than `prudent-admission` because the result type (`SignedBootstrapList`) is a mesh wire format — the dependency direction `prudent-admission → prudent-mesh` would be wrong. Operator tooling depends on `prudent-mesh` directly to mint these.

## Alternatives considered

**(a) Site-root direct signing.** Every `BootstrapList` update requires an officer quorum signature event per ADMISSION.md §6.1. Rejected: operationally infeasible — bootstrap lists change with peer churn (multiple updates per week in active federations), and gating each on a multi-officer signature would make the path effectively static.

**(b) Detached signature alongside the unsigned body** (e.g., `/bootstrap.cbor` + `/bootstrap.cbor.sig`). Rejected: adds a second HTTP fetch and a body/signature coupling problem (old-body-fresh-sig replay vectors, partial-fetch failure modes); CDN-fronting the body separately is not a v1-scale concern.

**(c) Use the existing Capability Delta mechanism** to delegate bootstrap-signing authority. Rejected: Capability Deltas are designed for *narrowing* a holder's effective scope on the consumer side (Phase 1B.0), not for delegating signing authority to a separate key. Repurposing the mechanism would conflate two distinct trust-delegation patterns.

**(d) v1 → v2 wire-format migration.** Rejected per pre-release status: the project ships v1 from the signed format, with no compatibility burden for an empty user base.

## Implementation footprint

Roughly partitioned across the two affected crates:

**`prudent-core`** — no source change. Reuses existing `HybridEnvelope44`, `Scope::admission`, and `verify_hybrid_44_bytes`. The `mesh.bootstrap` scope is a string, not a code-level constant.

**`prudent-mesh::bootstrap::types`** —
- `BootstrapList` gains `valid_from: u64`, `valid_until: u64`.
- New type `SignedBootstrapList { v, envelope, signer_credential, chain }`.
- New `pub fn bootstrap_list_signing_input(payload: &[u8]) -> Vec<u8>` (L25 helper).
- Decode/encode for both via dCBOR with the L7 caps already in place.

**`prudent-mesh::bootstrap::admission`** (feature `admission-bootstrap`) —
- `fetch_bootstrap_list` → `fetch_signed_bootstrap_list` with the signature added to the signature plus the `Verifier` + `now_ms` arguments.
- New discriminated `AdmissionBootstrapError` variants (signer-revoked, envelope-sig-failed, expired, not-yet-valid, wrong-network-gid).

**`prudent-mesh::bootstrap::manager`** — the production runner now consumes the verified `BootstrapList` instead of `tracing::debug!`-ing a no-op. The admission fetch loop is feature-gated on `admission-bootstrap` and takes a `Verifier` handle at construction time.

**`prudent-mesh::bootstrap::sign`** — new module with `sign_bootstrap_list` helper. (Originally specced for `prudent-admission::issuer::bootstrap`; moved to `prudent-mesh` because the result type lives there and the reverse crate dependency would be wrong.)

**CDDL** —
- `spec/cddl/bootstrap/signed_bootstrap_list.cddl` (new).
- `spec/cddl/bootstrap/bootstrap_list.cddl` updated for the new fields (or replaces the existing one).

**Locked vectors** —
- One positive vector at `spec/vectors/bootstrap/signed_bootstrap_list_001.cbor`.
- Negative vectors: revoked-signer, expired (`now_ms > valid_until`), wrong-network-gid, missing-capability, stripped-signature. Each is a separate file with an inline CDDL comment naming what it tests.

**Tests** —
- `prudent-mesh/tests/bootstrap_signature.rs`: end-to-end integration test (issuer mints a signed list, fetcher verifies, all positive + negative cases above).
- `prudent-mesh/tests/bootstrap_sign.rs`: byte-equality test for `sign_bootstrap_list` (lives in mesh per §6).
- Unit tests in `prudent-mesh::bootstrap::types` for the L25 signing input + dCBOR round-trip.

## Gate disposition (target)

- `cargo test --workspace --release --all-features`: clean (existing tests + new bootstrap_signature suite).
- `RUSTFLAGS="--cfg madsim" cargo test --workspace --release`: clean.
- `cargo test --no-default-features`: clean.
- `cargo clippy --workspace --all-features --tests -- -D warnings`: clean.
- `dev/check-l5-witness.sh`: clean (unchanged).
- Locked positive + negative bootstrap vectors round-trip byte-identical.

## Lessons applied

- **L7**: per-field caps on `BootstrapList.peers` and on `SignedBootstrapList.chain` (cap chain length at `MAX_XSITE_TC_CHAIN_LEN` already used elsewhere in the admission verifier).
- **L11**: every fetch-and-verify failure path is a discriminated `AdmissionBootstrapError` variant.
- **L15**: the signer is identified via the same four-pubkey thumbprint used everywhere else in the system; no truncation, no auxiliary identifier.
- **L25**: explicit `b"prudent-bootstrap-list-v1\0" ‖ len_be(payload) ‖ payload` signing input. The canonical-CBOR `"v"` discriminator is defence-in-depth, not primary.
- **L26**: `now_ms` is caller-supplied throughout the fetcher + verifier path; no internal `SystemTime::now()`.
- **L27**: the negative vector set covers the failure modes the operator must alert on — signer-revoked, expired, wrong-network, stripped-sig. The positive vector is necessary but insufficient.

## What this ADR does not do

- Does not change `MESH_ROUTING §5.1` (operator-configured static list) or `§5.2` (mDNS). Those paths keep their existing trust roots.
- Does not specify how operators provision the signer's `MemberVC`. That follows the standard ADMISSION.md §6 issuance flow; operator tooling and provisioning are out of scope for the protocol ADR.
- Does not address DHT-based bootstrap (deferred to v2 per `MESH_ROUTING §5` and `ROADMAP §8`).
- Does not address `BootstrapList` distribution beyond DID-served HTTP. Multicast / pinned IPFS / etc. are out of scope.
