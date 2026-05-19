# walt.id ↔ Prudent OID4VCI Interop Harness

Phase 1B.5 gate per `ROADMAP.md §5.1` / `ADR-0022`.

## Status

**Pre-automation scaffold.** This directory holds the runnable plan
for the walt.id Wallet ↔ Prudent OID4VCI Pre-Authorized Code Flow
interop check; the automated `interop-test.sh` is shipped as a
documented sequence rather than a CI-callable script because walt.id
Wallet's release cadence (~weekly) makes pinning an image hash inside
CI counter-productive. The Phase 1B gate is "a maintainer runs this
sequence locally and the issuance round-trip succeeds at least once,"
not "CI runs this on every push."

## What this exercises

The Phase 1B.2 OID4VCI issuer (`prudent_admission::issuer::oid4vci`)
ships a hand-rolled Pre-Authorized Code Flow per OID4VCI 1.0 Final
(OIDF, January 2025) with a custom `cose_sign_admission_vc` credential
format and `cose_sign1_admission_vc` proof type. The interop test
confirms walt.id's wallet can drive that flow end-to-end:

1. Boot the Prudent OID4VCI issuer on `https://localhost:8443`.
2. Generate a Credential Offer (with optional `tx_code` PIN) →
   render as `openid-credential-offer://...` URL or QR.
3. walt.id Wallet scans the offer + fetches issuer metadata from
   `/.well-known/openid-credential-issuer`.
4. Wallet sends `POST /token` with the pre-authorized code + PIN →
   receives a 5-minute access token + c_nonce.
5. Wallet generates the four-key hybrid keyset locally (Ed25519 +
   ML-DSA-44 + X25519 + ML-KEM-768).
6. Wallet sends `POST /credential` with proof-of-possession over
   `expected_proof_payload(c_nonce, issuer_did)`.
7. Issuer validates the proof + builds + signs + Rekor-submits a
   `MemberVC` wrapped in `HybridEnvelope44`.
8. Wallet decodes the returned credential.

## Known shape divergences

walt.id Wallet expects W3C VC Data Model 2.0 or SD-JWT VC formats.
Prudent ships dCBOR-encoded `HybridEnvelope44`-wrapped CWT credentials
with a custom format identifier. The interop test does NOT yet
demonstrate walt.id consuming the credential past the response
return — it demonstrates walt.id driving the protocol end-to-end. A
full bi-directional walt.id-consumes-our-format check requires either:

- A walt.id format adapter (Phase 1C — ~3 days of work to map our
  CWT credential into the SD-JWT-VC envelope walt.id can present),
  OR
- A different reference wallet that supports CWT credentials natively
  (Mattr, Hyperledger Aries — both Phase 2).

The Phase 1B.5 gate accepts "walt.id drives our protocol correctly"
as sufficient evidence of OID4VCI compliance; format-adapter work is
explicitly tracked as a Phase 1C follow-up in ADR-0022.

## Running the test

Prerequisite: Docker + a working `cargo` toolchain.

```bash
# From repository root.

# 1. Boot the issuer.
cargo run --release -p prudent-admission --example oid4vci-issuer-server -- \
    --site-did did:web:localhost --listen 127.0.0.1:8443 \
    --tls-cert dev/walt-id-interop/localhost.crt \
    --tls-key  dev/walt-id-interop/localhost.key

# 2. In a separate terminal: boot walt.id Wallet.
docker run --rm -p 7001:7001 waltid/wallet-api:latest

# 3. Generate a Credential Offer (with a 6-digit PIN).
cargo run --release -p prudent-admission --example oid4vci-issuer-cli -- \
    --site-did did:web:localhost --subject-thumbprint "$(openssl rand -hex 32)" \
    --capability mesh.peer --tx-code 123456

# Copy the printed `openid-credential-offer://` URL — feed it to walt.id Wallet
# via the web UI at http://localhost:7001 (Wallet → Add → Scan QR / paste URL).

# 4. Confirm walt.id requested and received a credential by inspecting the
#    issuer's stdout log + the wallet's stored-credentials list.
```

### Expected outcome

- Issuer logs: `token issued` → `credential issued` → `rekor submitted`.
- walt.id Wallet displays a new credential with type
  `MeshMembershipCredential` issued by `did:web:localhost`.
- The issued credential's `subject_pubkey_thumbprint` matches the
  walt.id-generated keyset thumbprint.

If any step fails, capture the issuer's stderr log + walt.id's network
trace and file an issue under `interop-1b5`. The Phase 1B gate
**requires** at least one clean run; subsequent format-adapter work
is Phase 1C.

## Files

- `README.md` — this file.
- `docker-compose.yml` — convenience stub for the walt.id stack;
  pinned at `:latest` because the wallet's API surface is stable
  while the implementation churns weekly. Bump if walt.id ships a
  breaking API change.
- `interop-checklist.md` — the per-release runbook a maintainer
  walks through to record the gate pass.

The `oid4vci-issuer-server` / `oid4vci-issuer-cli` examples land as
part of the Phase 1C operational tooling; pre-1C, the manual test
exercises the issuer through the existing `oid4vci_e2e.rs` integration
test + a small helper bin a maintainer writes locally.
