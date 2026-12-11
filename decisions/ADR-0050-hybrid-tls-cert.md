# ADR-0050 — Hybrid Ed25519+ML-DSA-44 self-signed end-entity cert + verifier (Phase 2C.3)

**Status:** Accepted
**Correction and staged successor:** ADR-0108 specifies standard ML-DSA live
authentication and COSE key delegation. The current dedicated Ed25519
CertificateVerify remains a classical live proof; a hybrid delegation does not
make it PQ authentication. An attacker holding that delegated secret can reuse
an existing valid certificate without forging its delegation. The core successor
contract is implemented before the separate runtime migration; this ADR is
marked superseded when that migration removes its old runtime path (#65/#79).
**Date:** 2026-05-22
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0049 (TLS 1.3 hybrid KEX config), ADR-0047 (Yggdrasil-class IP overlay), ADR-0039 (`prudent_core::address`), ADR-0040 (project-wide L25 tag-and-length-prefix pin), `MESH_ROUTING.md §4.1` (inter-peer TLS); lessons **L4** (hybrid is mandatory — single-sig stripping rejected at the type system), **L7** (size caps), **L11** (discriminated outcomes), **L15** (cross-protocol identity binding), **L25** (domain separation on signing inputs — no structural-separation exceptions), **L26** (no internal non-determinism), **L27** (negative invariants in tests)

## Context

ADR-0049 pinned the inter-peer TLS 1.3 KEX to `X25519MLKEM768`-only. The handshake authentication side is `MESH_ROUTING.md §4.1`'s mandate: *"Authentication is the node's long-term hybrid Ed25519 + ML-DSA-44 signature, presented as a self-signed end-entity certificate whose Subject Common Name is the node's IPv6 address (per §2.1)."*

Translating that mandate into a working cert builder + verifier surfaced one structural question that the spec text leaves unstated:

**Which Ed25519 key signs the per-handshake TLS 1.3 `CertificateVerify` message?**

If the cert's `SubjectPublicKeyInfo` (SPKI) is the node's **long-term** Ed25519 (the one in the four-pubkey thumbprint per L15), then rustls — which uses the SPKI key to sign `CertificateVerify` — produces a per-handshake signature over an RFC 8446-defined signing input (`"TLS 1.3, server CertificateVerify\x00…transcript_hash"`). That input is not domain-separated under any `b"prudent-..."` tag, so the long-term Ed25519 key would be signing inputs governed by a non-Prudent protocol's format.

The project's "Crypto + state-machine design discipline" rule (CLAUDE.md) — sharpened by the L25 meta-rule in `feedback_no_security_rule_relitigation.md` — is unambiguous: *"Any signing input where the key is shared with another protocol... MUST be prefixed with `b\"prudent-<purpose>-v<n>\\0\"`..."*. **Reusing the long-term Ed25519 key for TLS `CertificateVerify` would violate L25.** Arguing "TLS owns its own signing-input prefix" is exactly the structural-separation argument the meta-rule forbids.

The honest options are:

1. Implement a **dedicated TLS Ed25519 keypair** that is cryptographically bound to the long-term identity via an in-cert hybrid delegation signature. The dedicated key is the *only* Ed25519 that signs `CertificateVerify`; the long-term Ed25519 never participates in TLS handshakes.
2. Escalate to the user / document a TODO. (Per the meta-rule: don't ship the exception silently.)

This ADR records the result of option 1. The implementation lands in `prudent_core::cert` (signing-input helper) + `prudent_mesh::tls::{cert,verifier,oid}` (X.509 builder + verifier + OID registry).

## Decision

### Two-key architecture

- **Long-term keys (per node, lifetime of the node):** the four-pubkey set (Ed25519 + ML-DSA-44 + X25519 + ML-KEM-768) that defines the node's L15 identity. These keys sign every Prudent-protocol artefact: member VCs, RootAnnouncement, PeerAdvertisement, RAC, etc.
- **Dedicated TLS Ed25519 keypair (per cert, ≤ 1 year):** the keypair whose pubkey appears in the cert's SPKI. Used **only** for TLS `CertificateVerify` signatures. Not part of any Prudent signing input; not in the four-pubkey thumbprint; never signs anything outside the TLS handshake state machine.

The dedicated TLS Ed25519 keypair is derived deterministically from a caller-supplied 32-byte seed (`HybridCertParams::tls_ed25519_seed`, L26). Production callers source the seed from `OsRng`; tests source it from a seeded RNG for reproducibility.

### Hybrid delegation signature

The cert carries a **hybrid Ed25519 + ML-DSA-44 delegation signature** in a custom X.509 extension. The signed payload is the canonical signing input defined in `prudent_core::cert::tls_cert_delegation_signing_input`:

```text
payload = tls_ed25519_pub (32 B) ‖ ipv6_address (16 B) ‖ not_after_unix_secs.to_be_bytes() (8 B)
digest  = SHA-256(b"prudent-mesh-tls-cert-delegation-v1\0" ‖ u32_be(56) ‖ payload)
```

The signature is computed by `prudent_core::crypto::hybrid::sign_hybrid_44` using the long-term Ed25519 + ML-DSA-44 secret keys. The wire encoding is `64-byte Ed25519 sig ‖ 2420-byte ML-DSA-44 sig` (2484 B total).

The verifier walks the cert, reconstructs the digest from the cert's SPKI + the derived IPv6 + the cert's `not_after`, and runs `verify_hybrid_44_bytes` against the long-term Ed25519 + ML-DSA-44 pubkeys (carried in three sibling extensions). Both inner signatures MUST verify (L4 — `HybridSignature44`'s constructor enforces non-optional fields; the verify helper enforces both legs).

### X.509 envelope

The cert is a standard X.509 v3 self-signed end-entity cert built via `rcgen 0.13`:

- **SubjectPublicKeyInfo:** dedicated TLS Ed25519 pubkey (32 bytes raw).
- **SubjectCommonName:** IPv6 address as a string (e.g. `fdab:cdef:102:...`), derived from `derive_address_rfc4193(network_gid, four_pubkey_keyset)`.
- **SubjectAltName:** `iPAddress` entry carrying the same IPv6 in raw 16-byte form.
- **NotBefore / NotAfter:** caller-supplied UNIX seconds (L26).
- **SerialNumber:** caller-supplied 20-byte random (L26).
- **Custom extensions** (non-critical — see "Why non-critical" below):
  - `1.3.6.1.4.1.99999.1.1.1` — long-term Ed25519 pubkey (32 B)
  - `1.3.6.1.4.1.99999.1.1.2` — long-term ML-DSA-44 pubkey (1312 B)
  - `1.3.6.1.4.1.99999.1.1.3` — long-term X25519 pubkey (32 B)
  - `1.3.6.1.4.1.99999.1.1.4` — long-term ML-KEM-768 pubkey (1184 B)
  - `1.3.6.1.4.1.99999.1.1.5` — hybrid delegation signature (2484 B)

The cert's *own* outer signature (over its TBS bytes) is the standard rcgen Ed25519 sig using the dedicated TLS keypair — i.e., the cert is also self-signed in the X.509 sense, by the dedicated TLS key. This is purely structural; the load-bearing binding is the hybrid delegation extension, which our verifier walks.

### Why non-critical extensions

The first cut marked extensions critical so that any standards-tracked validator (rustls, webpki, browsers) would reject the cert by definition. Testing surfaced that **rustls itself rejects unrecognised critical extensions BEFORE delegating to a custom `ServerCertVerifier`** — i.e., our own configs refused our own certs with `UnsupportedCriticalExtension`. Marking them non-critical was the necessary fix. The interop-accident risk is mitigated by other means: the cert's SubjectCN is an IPv6 ULA address (`fdXX:...`), the SAN is an IP entry (not a DNS name), no chain to a standard trust root exists, and the prudent-mesh `HybridCertVerifier` is the only path that recognises these OIDs.

### Verifier flow

`prudent_mesh::tls::verifier::HybridCertVerifier::verify_server_cert` does the following, in order:

1. **L7 cap.** Reject if cert DER > `MAX_CERT_DER_LEN` (16 KiB).
2. **X.509 parse.** Decode via `x509-cert 0.2`. Surface parse errors as `VerifyRejection::DerParse`.
3. **SPKI extract.** Read the dedicated TLS Ed25519 pubkey (32 bytes) from `SubjectPublicKeyInfo`.
4. **Extension extract.** Walk the five OIDs; strip the inner OCTET STRING wrapper; assert each is exactly the expected length (32 / 1312 / 32 / 1184 / 2484).
5. **L15 binding.** Reconstruct the four-pubkey `KeySetBytes` from the extensions; derive the expected IPv6 via `derive_address_rfc4193(verifier_gid, keyset)`; assert it byte-matches the SubjectCN's parsed IPv6.
6. **Hybrid verify.** Reconstruct the delegation signing input from `(tls_ed25519_pub, expected_address, not_after)`; verify the `HybridSignature44` against the long-term Ed25519 + ML-DSA-44 pubkeys (L4 — both legs MUST verify).
7. **Trust-mode gate.** `TrustMode::TofuOpen` accepts. Future modes (e.g., admission-VC-gated in Phase 2F) layer additional checks AFTER the L15 + hybrid checks; they never replace them.

The per-handshake `CertificateVerify` signature is then verified by rustls' default helper `rustls::crypto::verify_tls13_signature` against the cert's SPKI (the dedicated TLS Ed25519). The long-term Ed25519 is never invoked at the TLS layer.

### Discipline anchors

- **L4** — `HybridSignature44::new` rejects wrong-length ML-DSA-44 input at construction; `verify_hybrid_44_bytes` requires both inner signatures to verify. No stripping path exists.
- **L7** — `MAX_CERT_DER_LEN` (16 KiB) + per-extension length pins (32 / 1312 / 32 / 1184 / 2484 B).
- **L11** — `VerifyRejection` is a fully-discriminated enum: every silent-drop path is a typed variant (`CertTooLarge`, `MissingExtension`, `WrongExtensionLength`, `InvalidTlsSpki`, `SubjectCnNotIpv6`, `AddressMismatch`, `MissingSubjectCn`, `DelegationSigDecode`, `DelegationSigVerify`, etc.).
- **L15** — verifier re-derives IPv6 from cert extensions + its own `NetworkGid` and asserts it matches the cert's SubjectCN. This is the load-bearing structural check that binds the cert's claimed identity to its embedded four-pubkey set.
- **L25** — delegation signature uses `prudent_core::cert::tls_cert_delegation_signing_input` (`b"prudent-mesh-tls-cert-delegation-v1\0"` + `u32 BE` length prefix). The new tag is added to the project-wide pin (`project_wide_tag_and_length_prefix_pin` in `prudent_core::codec::domain_separated`). The dedicated TLS Ed25519 keypair isolates per-handshake `CertificateVerify` signing from the long-term Ed25519, preventing reuse across a non-Prudent protocol's signing-input format.
- **L26** — all non-deterministic inputs (`tls_ed25519_seed`, `serial_number`, `not_before_unix_secs`, `not_after_unix_secs`) are caller-supplied via `HybridCertParams`. The builder is pure. Tests are `#[cfg(not(madsim))]`-gated because `aws_lc_rs` consults `getrandom` during the handshake.
- **L27** — negative-invariant tests alongside the positive round-trip: wrong-GID → AddressMismatch; tampered delegation sig → DelegationSigVerify; oversize cert → CertTooLarge; malformed DER → DerParse.

## Consequences

**Positive.**

- L25 is satisfied without exception. The long-term Ed25519 key never signs anything outside Prudent-controlled signing inputs.
- The hybrid delegation extension is the load-bearing security artefact; its construction + verification follow the same domain-separation discipline as every other Prudent signing input (single `domain_separated_digest` helper, single project-wide pin).
- The verifier reconstructs the L15 binding from scratch every handshake. There is no caching of "is this cert valid" — a future cert mis-issued by an attacker who somehow obtained the dedicated TLS key but not the long-term ML-DSA-44 secret fails verify at the hybrid step.
- The dedicated TLS Ed25519 keypair can be **rotated** independently of the long-term identity. A future rotation policy can re-issue certs every N days using fresh TLS seeds; the L15 binding is re-asserted in every cert. The long-term keypair is not touched.
- `rustls`'s own TLS 1.3 signing path (Ed25519 over the TLS-defined transcript) is used unchanged — we do not invent a new TLS signing scheme. The hybrid is at the long-term identity layer, not the per-handshake layer.

**Negative.**

- Two Ed25519 keypairs per node (long-term + per-cert dedicated). The dedicated key is regenerated at each cert rotation; the seed needs to be persisted alongside the long-term identity or re-derived from it via a separate KDF (not yet specified — `tls_ed25519_seed` is just an input). For v1, the cert + seed pair is treated as ephemeral material that the node regenerates on demand.
- The cert verifier is ~250 lines of careful X.509 + extension parsing. Conformance to `x509-cert 0.2`'s API surface is the implementation-side risk; the OID byte sequences + the hybrid delegation signing input are pinned by tests, so a future API drift is caught immediately.
- The 5 custom extensions inflate the cert from rcgen's default ~600 B to ~5.5 KiB. Acceptable for QUIC datagrams (one cert exchange at handshake time, not per-packet); the cert flies in TLS handshake messages which negotiate the QUIC max-datagram-size to accommodate.
- `x509-cert 0.2.x` pins `der 0.7`, while our wider tree has `der 0.8` transitively (via `ml-kem`/`ml-dsa`). The workspace handles multiple major versions gracefully; the `prudent-mesh::tls` module commits to `der 0.7` for x509-cert interop, isolated to the verifier path. Documented in the prudent-mesh Cargo.toml.

**Neutral / discipline.**

- The OID arc `1.3.6.1.4.1.99999.x` is **provisional** — `99999` is a placeholder Private Enterprise Number. When Prudent obtains a real PEN (during the v1 conformance-freeze process), every OID moves to the real arc in lockstep. Every conformance vector that captures cert DER respins at that time. The OID arc choice is documented as provisional in `prudent_mesh::tls::oid`.
- The `tls_cert_delegation_signing_input` shape (3 fixed-width fields + u32-BE length prefix + SHA-256) is deliberately uniform with every other Prudent signing input. A future protocol revision that needs to add a field version-bumps the tag to `-v2` and includes the new field in the payload concatenation.
- The verifier's `verify_server_cert_inner` returns `Result<(), VerifyRejection>`; the public `verify_server_cert` wraps into `rustls::Error::General` with a descriptive message. Operator logs surface the discriminated cause via the `Display` impl.

## Alternatives considered

### Use the long-term Ed25519 as the cert's SPKI (i.e., reuse for `CertificateVerify`)

Reject. This is the L25 violation the entire ADR is structured to avoid. The argument "TLS owns its own signing-input prefix so cross-protocol disjointness is satisfied by TLS's own design" is exactly the "structural-separation argument" the meta-rule forbids. The right move is to do the work: the dedicated TLS keypair + hybrid delegation.

### Raw public keys (RFC 7250) instead of X.509

Reject. `rustls 0.23` supports RFC 7250 raw public keys but the surface is less mature than the X.509 path. The spec wording (`MESH_ROUTING §4.1`) explicitly references "self-signed end-entity certificate"; staying inside X.509 means future operator-friendly tooling (cert inspection via `openssl x509 -in cert.pem -text`) continues to work.

### Use `x509-cert`'s builder (RustCrypto) instead of `rcgen`

Reject for 2C.3, possibly revisit later. `x509-cert 0.2` has a builder feature but its API surface is younger than `rcgen 0.13`'s. `rcgen` ergonomics shipped the builder in ~250 lines, including the custom-extension wiring. If a future review tightens the audit boundary (e.g., reduces transitive C deps), `x509-cert`'s builder is the targeted replacement.

### Hand-rolled DER encoding

Reject. The X.509 envelope has enough fiddly bits (SerialNumber INTEGER encoding rules, GeneralizedTime vs UTCTime boundary at 2050, the subjectKeyIdentifier vs authorityKeyIdentifier conventions) that hand-rolling a builder is a maintenance burden. The conformance-gate is *interop with rustls*; rcgen has been used in production by countless deployments, so its DER output is well-validated. Our cert correctness gate is "rustls accepts it and our verifier accepts it" — both are exercised by the test fixture.

### Mark custom extensions critical

Reject (initially attempted, abandoned during test runs). rustls' own cert-presented-by-server parser rejects unrecognised critical extensions BEFORE delegating to the configured `ServerCertVerifier`. Marking critical breaks our own handshake. Non-critical with the rationale documented at `tls::oid` is the right call.

### Separate dedicated TLS keypair AND separate per-cert ML-DSA-44 keypair (full hybrid TLS)

Reject for 2C.3. A full hybrid TLS handshake (where `CertificateVerify` is ALSO hybrid) requires the `draft-reddy-tls-composite-mldsa` extension, which is not in rustls and is still WG-draft. We get the hybrid security at the long-term identity layer (via the delegation extension), accept the classical-Ed25519-only per-handshake `CertificateVerify`, and document this as the v1 posture. A future Phase 2G+ revisit can swap to composite-hybrid TLS signatures when the spec + rustls support land.

### Defer the verifier to 2C.4 and ship only the builder in 2C.3

Reject. Without a verifier the builder is unverifiable (literally — we can build a cert but have no way to assert its structure is right). Shipping both in 2C.3 means the conformance test exercises the full round-trip; 2C.4's `quinn` glue then consumes both surfaces as a stable API.

## Implementation notes

### Module layout

```text
crates/prudent-core/src/
├── cert.rs                  signing-input helper + project-wide L25 pin entry

crates/prudent-mesh/src/tls/
├── mod.rs                   high-level config builders + handshake conformance tests
├── cert.rs                  build_self_signed_hybrid_cert + HybridCertParams + HybridCertBundle
├── verifier.rs              HybridCertVerifier + TrustMode + VerifyRejection
└── oid.rs                   X.509 extension OID registry (provisional 99999 arc)
```

### `prudent_core::cert::tls_cert_delegation_signing_input`

Fixed-width 56-byte payload (32 + 16 + 8); SHA-256 over `tag ‖ u32_BE(56) ‖ payload`. The external-witness test pins the digest of the all-zero payload, allowing future Go-impl byte-equality verification.

### `tls::cert::HybridCertBundle::ipv6_address_as_server_name`

Helper that wraps the cert's IPv6 in a `rustls::pki_types::ServerName::IpAddress`, so the client side of the handshake test can pass the right SNI value without re-parsing the cert.

### `der 0.7` pin

`x509-cert 0.2.5` depends on `der 0.7`. The workspace already pulls `der 0.8` via the RustCrypto crypto crates, but the two majors coexist (Rust handles this). `prudent-mesh`'s direct `der` dep is pinned to `0.7` so the OID typed constants in `tls::oid` interop with `x509-cert`'s parser.

### What 2C.3 deliberately leaves to later sub-batches

- **`quinn` glue + `PeerTransport` impl** — Phase 2C.4.
- **Connection migration verification** — Phase 2C.6.
- **3-node mesh `ping6` end-to-end** — Phase 2C.7.
- **TLS handshake metrics** (`mesh_tls_handshake_total{result="ok|cert_invalid|kx_mismatch|…"}`) — Phase 2C.4 when the QUIC + observability layer lands.
- **Admission-VC-gated `TrustMode`** — Phase 2F (post-Phase-2 routing freeze).
- **Real PEN allocation** — Phase 1E/v1 conformance freeze; provisional `99999` arc moves at that time.

## References

- `MESH_ROUTING.md §4.1` — hybrid cert mandate
- `PROTOCOLS.md §3.1` — hybrid Ed25519+ML-DSA-44 codepoint
- ADR-0049 — TLS 1.3 hybrid KEX config
- ADR-0039 — `prudent_core::address` (the IPv6 derivation used here)
- ADR-0040 — project-wide L25 tag-and-length-prefix pin (this commit adds an entry)
- `feedback_no_security_rule_relitigation.md` — the meta-rule that drove the dedicated-TLS-keypair decision
- `feedback_domain_separation.md` — L25 absolute rule
- draft-ietf-pquip-hybrid-signature-spectrums — hybrid encoding guidance
- RFC 8446 — TLS 1.3 (per-handshake `CertificateVerify` signing-input format that the dedicated TLS Ed25519 covers)
- RFC 5280 — X.509 v3 (cert envelope, custom extensions)
- FIPS 203 — ML-KEM
- FIPS 204 — ML-DSA
