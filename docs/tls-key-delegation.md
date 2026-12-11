# TLS key delegation contract and runtime migration (ADR-0108)

`prudent_core::cert::TlsKeyDelegation` implements the successor wire contract,
not the runtime handshake. Current mesh connections still use delegated Ed25519
CertificateVerify. A hybrid identity signature on that delegation does not make
the live connection PQ authenticated. #65 remains open.

Construct the expected successor binding with `TlsKeyDelegation::for_identity`
from the full expected four-key identity, local network GID, dedicated ML-DSA-44
TLS public key and the certificate's validity endpoints. It derives the full
thumbprint and IPv6 address through the shared L15 functions. The scheme is
fixed to TLS ML-DSA-44 (`0x0904`); unsupported schemes cannot be selected through
the constructor.

Encode the claim and sign it with `HybridEnvelope44` under
`CosePurpose::TlsKeyDelegation`, using both long-term signing keys and the
standard RFC COSE signing structure. This is the existing COSE-only L25
amendment. Do not sign the old tagged SHA-256 digest or wrap a raw signature.

On receive, `decode_envelope` enforces 5120 encoded bytes before generic COSE
decoding and the 2048-byte claim budget before parsing. The parser-only core
build also exposes the bounded claim codec without enabling PQ dependencies.
`verify_bound` verifies both COSE signatures, full identity/address consistency,
all expected fields and the half-open validity interval. Decoding alone is not
authentication. Never choose expected network/key/time context from the received
claim. Callers supply current time; this pure codec does not authenticate a clock.

The four positive witnesses are independently encoded and signed by Rust and
Go, with complete byte equality. Twenty-eight negatives distinguish signed-but-
wrong bindings from malformed encodings and corrupt/stripped signatures. The
independent CDDL oracle checks shape; Rust/Go check canonicality, cryptography,
interval order and local expectations. This is not the full Go admission peer.

The following stacked runtime change must adopt this contract, use standard
mutual ML-DSA CertificateVerify, disable resumption/0-RTT in that profile, preserve
hybrid-only key exchange and purge the old raw/Ed25519 delegation path. There
will be no dual-format fallback or compatibility alias. Independent TLS review,
per-consumer security profiles, trusted-time/outage/recovery policy, effective
session revocation and application E2E remain separate milestone gates.
