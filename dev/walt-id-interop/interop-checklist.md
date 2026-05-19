# walt.id Interop Gate — Per-Release Checklist

Phase 1B.5 close-out per `ADR-0022`. Run this before declaring a
Prudent release "OID4VCI-compliant in the walt.id ecology."

## Prerequisites

- Docker + `cargo` (Rust 1.89+).
- A maintainer-issued localhost TLS cert pair at
  `dev/walt-id-interop/localhost.{crt,key}` (generate with `mkcert`
  if your OS trusts it; otherwise use `openssl req` + ignore wallet
  cert warnings since `WALTID_DEV=true` accepts self-signed in dev).

## Steps

- [ ] `docker compose -f dev/walt-id-interop/docker-compose.yml up -d`
      — boots walt.id Wallet API at http://localhost:7001.
- [ ] `cargo test -p prudent-admission --release --test oid4vci_e2e`
      — confirms the issuer's pre-authorised flow passes the canned
      integration tests before involving the external wallet.
- [ ] Open http://localhost:7001 → Wallet UI → create a new wallet.
- [ ] Generate a Credential Offer via the Prudent issuer (see the
      `oid4vci-issuer-cli` recipe in `README.md`).
- [ ] Paste the `openid-credential-offer://` URL into the walt.id
      "Add credential" flow.
- [ ] Walk the PIN prompt + watch the issuer's stdout for
      `token issued` → `credential issued`.
- [ ] Confirm walt.id shows the new credential in the wallet UI.
- [ ] **If walt.id rejects the credential format**: capture the
      walt.id error message + the credential bytes, file under
      `interop-1b5/format-rejection`, and mark the gate as
      "issuer-side OID4VCI compliant" with an annotated reservation.
      (Per ADR-0022, that's still the Phase 1B gate condition.)

## Recording the pass

A clean run produces three artifacts the maintainer commits as a
release attestation:

- `dev/walt-id-interop/last-pass.txt` — date + commit hash + walt.id
  image SHA.
- `dev/walt-id-interop/last-pass-issuer.log` — issuer stdout/stderr
  captured during the test.
- `dev/walt-id-interop/last-pass-wallet.png` — screenshot of the
  walt.id wallet showing the imported credential.

A failing run produces an issue under `interop-1b5` instead. The
gate is satisfied iff the most recent commit on `main` has a passing
attestation.
