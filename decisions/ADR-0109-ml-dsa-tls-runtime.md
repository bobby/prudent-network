# ADR-0109 — Adopt the ML-DSA TLS runtime and remove classical delegation

**Status:** Accepted
**Date:** 2026-12-11
**Related:** #65, #79, #77, #81; ADR-0049, ADR-0050, ADR-0108

## Decision and boundary

Implement ADR-0108's second delivery slice. Require standard ML-DSA-44
CertificateVerify in both directions, while retaining TLS 1.3 and
X25519MLKEM768-only key exchange. The dedicated TLS key is independent of the
member's long-term four-key identity. Both long-term Ed25519 and ML-DSA-44
signatures remain mandatory on its COSE delegation. This is ML-DSA live
authentication, not a dual-signature live hedge. Independent review and the
other consumer/admission/application guarantees remain separate gates.

Use pinned rcgen 0.14.12 (MSRV 1.88) with the existing pure ML-DSA signer through
its public SigningKey adapter for deterministic certificate construction. Use
the pinned rustls/aws-lc-rs provider for standard live TLS signing/verification.
No private-use TLS signature scheme, composite primitive or extra application
proof/session protocol is introduced. Caller-supplied seed, serial and validity
keep the builder deterministic. Enable zeroize, redact parameter debug output,
zeroize seed/PKCS#8 holders and borrow protected DER while loading the backend
signing key rather than leaving unprotected serialized-secret copies in config
builders. Make the necessary ML-DSA/zeroize dependencies explicit in all mesh
feature lanes.

Adopt the bounded `TlsKeyDelegation` COSE contract from ADR-0108 in the fifth
custom certificate extension. Bind the dedicated SPKI, full four-key thumbprint,
local GID, derived IPv6 and both certificate validity endpoints. The certificate
profile requires ML-DSA-44 SPKI and signature algorithm identifiers with absent
parameters, byte-aligned 1312-byte public keys and 2420-byte signatures. Verify
its standard self-signature as well as both identity-delegation signatures.
Require one CN and one IPv6 SAN matching the derived address; reject duplicate
extension OIDs, unexpected critical extensions and oversized extension lists.
Keep the 16 KiB certificate cap and apply the 5120-byte delegation cap before
copying/decoding that field. Reject intermediates in the single self-signed
certificate profile. Header, payload and semantic caps from ADR-0108 still apply.

Both certificate validity endpoints use the profile's nonempty half-open
interval, `not_before <= now < not_after`. The previous runtime checked only
`now > not_after`; it omitted the start boundary. Add direct negative regressions
for a future certificate and exact expiry, plus signed binding tampering.
Several old native test fixtures started in 2030 and passed only because the
start check was missing. Give native fixtures valid fixed windows; do not retain
that missing check to accommodate an invalid fixture. Injected-time unit tests
continue to test exact boundaries.

Require the ML-DSA-44 signature scheme explicitly at both CertificateVerify
callbacks and advertise only that scheme. Stock config builders reject an owned
classical certificate/key before attempting a connection. Remote checks remain
mandatory for peers using other software. Disable client resumption/early data,
server session storage/tickets and server early data so every new connection in
this profile completes a fresh mutual proof. Preserve channel binding through
TLS's standard handshake transcript, rather than a new Prudent transcript.

## Purge and rotation

Remove the old raw TLS delegation signing helper, tag/payload constants and
raw-signature extension acceptance. Rename the TLS seed/public-key fields to
ML-DSA names and delete the Ed25519 PKCS#8 adapter. No compatibility aliases,
dual-format acceptance or classical fallback. Historical ADR-0050 retains its
old rationale but is superseded by ADR-0108, implemented here; its old domain tag
is retired and must not be reused for a new raw-signature purpose.

Dedicated key rotation changes the TLS certificate/key while retaining the same
long-term identity and IPv6 address. Changed identity, network, SPKI or validity
cannot reuse an old delegation. Admission still separately verifies credentials,
status, scopes and policy; a successful TLS handshake is not a capability grant
or continuous session authorization. This decision does not authenticate the
clock, implement outage/recovery policy or conceal network metadata.

## Evidence and rollout gate

Before migration, a 5488-byte public synthetic legacy certificate was captured
from commit `bb105c60101421490252d41c2589735c8f1b720e`. Stock mutual QUIC succeeded
after both long-term secret bundles were dropped; only dedicated Ed25519 TLS
keys remained in the connection configuration. This demonstrates the old
delegated-key boundary, not a cryptanalytic break. Its SHA-256 is
`2ef946009ad6c5e15dc3034dc172dd9c4280d46675e1a00c7577a79db626cca7`.
Keep the public certificate as a frozen negative witness with seed/provenance
documentation. Production code must not retain an old decoder to regenerate it.

Exercise the production config/verifier and real QUIC endpoints for positive
mutual authentication, independent delegated-key rotation, both directions of
classical-only rejection, captured legacy certificate/key rejection, altered
bindings/signatures, future/exact-expiry certificates, SAN/duplicate/cap failures
and disabled resumption. Test remote classical peers with standard external
rustls configs so rejection is not merely cooperation by our own constructor.
Client-local handshake completion may precede server client-auth rejection;
assert the receiving side never accepts/registers the unauthenticated peer.

Run both runtimes, all feature/no-default lanes, independent witnesses and
dependency gates. Keep #65/#77 open for independent review; tests and an internal
implementation review do not satisfy that requirement. Per-consumer profiles,
authoritative sources, time/outage/recovery, session withdrawal, full Go admission
semantics, E2E integration and the physical pilot remain milestone gates.

Lessons: L1–L4, L7, L9–L12, L15, L22–L29.
