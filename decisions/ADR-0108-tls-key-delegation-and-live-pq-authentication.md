# ADR-0108 — Standard ML-DSA live TLS authentication and COSE key delegation

**Status:** Accepted (staged implementation; runtime migration still required)
**Date:** 2026-12-11
**Related:** #65, #79, #62, #77, #81; ADR-0049, ADR-0050, ADR-0087, ADR-0090

## Problem

The current certificate carries a hybrid signature delegating identity to an
Ed25519 TLS key. Its live CertificateVerify is Ed25519 only. Possession of that
delegated classical secret suffices for the connection even without a long-term
ML-DSA secret. Hybrid key exchange does not repair that authentication boundary.
The delegation also signs a SHA-256 digest instead of the literal tagged bytes
required by L25 for raw signatures. Its raw two-signature extension predates
the standard COSE repair and binds only a truncated address and validity end.

The pinned rustls 0.23.46/aws-lc-rs provider supports standard ML-DSA-44 TLS
authentication (SignatureScheme 0x0904). rcgen 0.14.12 supports the corresponding
RFC 9881 certificate algorithm and Rust 1.88, within this project's Rust 1.89
MSRV. No custom TLS signature scheme or session protocol is necessary.

## Decision

Use a dedicated ML-DSA-44 TLS key, separate from the member's long-term four-key
identity. Keep X25519MLKEM768 as the only key-exchange group and TLS 1.3 as the
only version. Both peers must prove possession of the dedicated ML-DSA key
through the standard TLS CertificateVerify operation; reject classical-only
offerings and mismatched signature schemes. Do not implement an unregistered
composite scheme or an application proof layered over QUIC. Disable resumption
and 0-RTT in this profile so every new connection completes the live proof.

This is **ML-DSA live authentication**, not a claim of a dual-signature live
proof. Long-term identity delegation still requires Ed25519 AND ML-DSA-44. A
break of ML-DSA or its implementation can defeat the live proof; the Ed25519
delegation leg does not hedge that failure. Composite TLS signature support is
a separate standards/backend migration, not a silent fallback. Admission,
revocation, trusted time and application E2E guarantees remain separate.

Replace the raw delegation extension with a strict two-entry `COSE_Sign`
`HybridEnvelope44`, using the operation-selected `tls-key-delegation` purpose
and standard RFC 9052 Sig_structure. This uses the existing approved COSE-only
L25 amendment, with no new exception. Its canonical payload is the bounded
numeric-key map in `spec/cddl/tls/key-delegation.cddl`:

- protocol version and fixed artifact type;
- fixed TLS ML-DSA-44 scheme 0x0904 and 1312-byte dedicated public key;
- full 32-byte four-key identity thumbprint, 5-byte network GID and 16-byte
  derived IPv6 address;
- validity start and end in UNIX seconds, both authenticated and bound to the
  certificate. The interval is half-open and nonempty; timestamps fit X.509's
  four-digit calendar range.

Cap payloads at 2048 bytes and encoded delegations at 5120 bytes before decoding.
Reject extra/missing fields, wrong byte-string types or lengths, unknown versions,
unsupported schemes, noncanonical CBOR and invalid time intervals. At verification
the local operation supplies the expected full identity, GID, SPKI and validity;
never obtain expected trust context from the untrusted delegation. Verify both
COSE signatures under that identity's signing keys and compare every binding.
The full thumbprint, rather than the 80-bit address alone, anchors identity.

Keep dedicated TLS key rotation independent of long-term identity/address
rotation. Caller-supplied seeds and time keep certificate construction
deterministic; use rcgen's public SigningKey adapter with the existing pure
ML-DSA signer for certificate self-signing, and rustls's stock provider for live
handshake signatures. Wrap seed/PKCS#8 material, redact secret debug output and
zeroize key holders. The certificate verifier must enforce SPKI/algorithm and
validity, reject duplicate binding extensions and preserve mutual authentication.

## Delivery and cleanup

1. This contract slice adds the CDDL, bounded core type, purpose registry and
   deterministic positive/negative corpus with an independent Go COSE peer.
   Existing runtime authentication is still classical; adding a type is not
   proof that a deployed connection uses it. Keep #65/#79 open.
2. The immediately following stacked runtime slice upgrades rcgen, migrates the
   certificate builder/verifier and every caller to dedicated ML-DSA TLS keys,
   uses this COSE contract, and deletes the old raw signing helper, raw-extension
   acceptance and Ed25519 TLS-key configuration. No compatibility aliases or
   dual-format fallback. Mark ADR-0050 superseded when that slice is implemented.
3. Demonstrate real mutual TLS/QUIC success and rejection of classical-only
   signatures/keys, altered bindings, replay across identities/networks/validity,
   and downgrade attempts through production APIs. Independent authentication
   review (#65/#77), per-consumer profiles (#79), full Go semantics and pilot
   gates remain required; implementation tests cannot substitute for review.

The CDDL and core parser ship before the runtime adopts the wire contract (L1).
The old runtime remains explicitly identified until the second slice removes it;
it is not a compatibility feature added by this decision.

## Sources checked 2026-12-11

- [ML-DSA in TLS, draft-ietf-tls-mldsa-06](https://datatracker.ietf.org/doc/html/draft-ietf-tls-mldsa-06)
  — work in progress; standard CertificateVerify construction and codepoints.
- [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html) — ML-DSA X.509
  identifiers and seed/private-key encoding.
- [rustls 0.23.46 provider signing implementation](https://github.com/rustls/rustls/blob/v/0.23.46/rustls/src/crypto/aws_lc_rs/sign.rs)
  — confirmed against the exact downloaded crate; ML-DSA key loading/signing.
- [rcgen 0.14.12](https://crates.io/crates/rcgen/0.14.12) — exact downloaded
  crate supports ML-DSA-44 and a public deterministic signing adapter, MSRV 1.88.
- [Composite ML-DSA in TLS draft](https://datatracker.ietf.org/doc/html/draft-ietf-tls-composite-mldsa-00)
  — work in progress; not implemented by this decision.

Lessons: L1–L4, L7, L9–L12, L15, L22–L27, L29.
