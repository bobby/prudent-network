# TLS identity delegation and live authentication (ADR-0108/0109)

Mesh connections require TLS 1.3, X25519MLKEM768 key exchange and standard mutual
ML-DSA-44 CertificateVerify (`0x0904`). Each member has a dedicated ML-DSA TLS key,
separate from its long-term four-key identity. Both long-term Ed25519 and ML-DSA
keys sign its delegation in standard two-entry COSE. This gives PQ live
authentication under the ML-DSA implementation/security assumption. It is not a
dual-signature live hedge: the Ed25519 delegation cannot compensate for a broken
ML-DSA live proof. Independent review #65/#77 remains required.

`prudent_core::cert::TlsKeyDelegation::for_identity` derives the full thumbprint
and IPv6 address through the shared L15 functions, binding the four-key identity,
local GID, dedicated TLS public key, fixed scheme and both certificate validity
endpoints. It signs under `CosePurpose::TlsKeyDelegation` using RFC COSE signing
structures, per the COSE-only L25 amendment. The old raw signing helper and
classical TLS-key path have been deleted; no fallback or compatibility aliases.
The historical raw tag is retired and must not be reused.

The single self-signed X.509 v3 profile requires absent parameters on ML-DSA
SPKI/signature identifiers, a 1312-byte public key and 2420-byte self-signature.
Its single CN and IPv6 SAN must match the derived address. Both delegation legs
and the ordinary self-signature must verify. Validity is a nonempty half-open
interval: `not_before <= now < not_after`. Intermediates, duplicate extension
OIDs and critical extensions are rejected. The certificate is capped at 16 KiB,
extensions at 16, delegation at 5120 bytes before copying/decoding and claim at
2048 bytes. CN/SAN and subject counts have explicit budgets. The five custom
extension OIDs remain provisional (PEN 99999).

Rustls performs the standard transcript-bound live proof with its stock
aws-lc-rs provider. Both directions advertise and require ML-DSA-44; the owned
certificate/key must match. Client resumption and early data, server session
storage/tickets and server early data are disabled. Every new connection makes
a fresh mutual proof. Time comes from the TLS caller; neither this verifier nor
the pure delegation codec authenticates a clock. Active sessions still need
separate authorization withdrawal; certificate expiry is not continuous admission.

The core contract corpus has four independently signed byte-equal Rust/Go
positives and 28 negatives. The runtime corpus adds six deterministic standard
ML-DSA certificates and a captured historical Ed25519 certificate as a frozen
negative. Go independently checks standard X.509 self-signatures, embedded COSE
cryptography, full L15 bindings, validity and embedded-envelope byte equality;
it does not claim full DER writer parity or a complete Go admission/QUIC peer.
Real QUIC tests reject classical peers in both directions using external stock
rustls configurations, as well as testing mutual ML-DSA and independent TLS-key
rotation. Pure certificate verification runs in the deterministic lane too.

TLS attests the adjacent peer's key identity. Credentials, capabilities, status,
trusted time/outage/recovery, session withdrawal, per-consumer security profiles,
application E2E and physical deployment remain separate milestone gates.
