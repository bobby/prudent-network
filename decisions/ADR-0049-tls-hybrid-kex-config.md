# ADR-0049 — Hybrid TLS 1.3 KEX configuration (`X25519MLKEM768`-only) (Phase 2C.2)

**Status:** Accepted
**Date:** 2026-05-22
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0047 (Yggdrasil-class IP-overlay architecture), ADR-0048 (inter-peer datagram framing), `MESH_ROUTING.md §4.1` (QUIC + TLS 1.3 hybrid handshake), `PROTOCOLS.md §3` (KEX algorithm registry); lessons **L4** (stripping defence at the type system level), **L11** (discriminated outcomes), **L26** (no internal non-determinism in madsim-tested code)

## Context

`MESH_ROUTING.md §4.1` mandates TLS 1.3 with hybrid key exchange per **draft-ietf-tls-ecdhe-mlkem-04** (`X25519MLKEM768`, IANA TLS group code `0x11EC`). `PROTOCOLS.md §3` records the codepoint: classical X25519 alone is not acceptable for inter-peer key agreement, and the COSE/TLS algorithm identifiers are pinned by IANA + the relevant TLS draft.

Phase 2C.2 is the pre-flight rustls configuration that the Phase 2C.4 `quinn` glue will consume verbatim. The configuration question is small but load-bearing:

- Which `CryptoProvider` is used? `aws_lc_rs` is the only rustls provider that ships `X25519MLKEM768`; `ring` does not. The workspace already pulls `aws-lc-rs` transitively (via `reqwest` + `sigstore-rekor`).
- Which KX groups are advertised? The spec says hybrid only, but the default `aws_lc_rs::default_provider()` advertises seven groups (classical + PQ-only + hybrid). Advertising all seven leaves a negotiation surface for stripping the hybrid back to classical.
- Which protocol versions? TLS 1.3 only; TLS 1.2 is not a supported fallback.
- Which cert verifier? This is **deferred to Phase 2C.3** which lands the production hybrid Ed25519+ML-DSA-44 self-signed cert builder + verifier. Phase 2C.2 takes a verifier as a parameter; the conformance test fixture supplies a placeholder.

## Decision

The `prudent_mesh::tls` module exposes three public functions:

1. **`provider_hybrid_only() -> Arc<CryptoProvider>`** — returns `rustls::crypto::aws_lc_rs::default_provider()` with `kx_groups` replaced by `vec![aws_lc_rs::kx_group::X25519MLKEM768]`. **The single-group restriction is the TLS-layer analogue of L4's COSE_Sign-vs-Sign1 stripping defence**: there is no negotiable path from "this peer offers hybrid" down to "this peer accepts classical-only." Server-side this means a client that fails to advertise `X25519MLKEM768` is rejected with `HandshakeFailure` at the `select_kx_group` step. Client-side this means the client refuses to send a `KeyShareEntry` for any non-hybrid group.

2. **`client_config_with_verifier(verifier, cert_chain, key) -> Result<ClientConfig, TlsConfigError>`** — builds a `rustls::ClientConfig` with `provider_hybrid_only()` as the crypto provider, `&[&rustls::version::TLS13]` as the only supported protocol version, `dangerous().with_custom_certificate_verifier(verifier)` to accept the caller-supplied `ServerCertVerifier`, and `with_client_auth_cert(cert_chain, key)` to present the local node's own L15-bound hybrid cert.

3. **`server_config_with_cert(verifier, cert_chain, key) -> Result<ServerConfig, TlsConfigError>`** — same provider + TLS 1.3-only restriction, plus `with_client_cert_verifier(verifier)` to require + verify the inbound peer's cert (mTLS), plus a single end-entity cert chain + private key. Phase 2C.3 lands the hybrid Ed25519+ML-DSA-44 cert builder; until then the 2C.2 conformance test fixture supplies a throwaway rcgen cert.

**mTLS amendment (3-D.3a.2.5, 2026-05-27).** The original 2C.2 surface used `with_no_client_auth()` on both builders, on the rationale that admission credentials presented post-handshake (per `MESH_ROUTING §7` + ADR-0059) are the authentication boundary. That rationale is preserved — admission verification still happens post-handshake — but the production accept loop in `daemon::runtime` (ADR-0069) needs to recover the *connecting peer's L15 identity* at handshake time to key its `QuicPeerLinks` registry. Without `with_client_cert_verifier(...)`, `quinn::Connection::peer_identity()` returns `None` on the server side of an inbound connection and the accept loop has no thumbprint to register against. mTLS as introduced here is **structural identity binding**, not an additional authentication step: the same `HybridCertVerifier` runs against both sides (it now implements `ClientCertVerifier` in addition to its existing `ServerCertVerifier`), L15 validation is identical, and the post-handshake admission protocol (VC negotiation under the `admission-trust` feature) is unchanged. Operators see this as: every prudent-mesh peer presents its L15-bound hybrid cert in both directions; admission claims still ride the post-handshake protocol on top.

Plus the typed constant **`X25519MLKEM768_NAMED_GROUP_CODE: u16 = 0x11EC`** so conformance tests can byte-compare the negotiated group against the spec without round-tripping through `rustls::NamedGroup`.

### Test fixture posture

The handshake conformance test exercises **both positive and negative invariants** (L27):

- **Positive:** a prudent-mesh client + server complete the handshake; both sides report `negotiated_key_exchange_group().name() == NamedGroup::X25519MLKEM768`; the numeric encoding equals `0x11EC`.
- **Negative (stripping defence):** a hand-built non-prudent-mesh client offering ONLY classical `X25519` against a prudent-mesh server fails with a handshake error; neither side reaches a negotiated KX group. This is the test that would catch a regression where someone "helpfully" added a fallback group to `provider_hybrid_only`.
- **Provider invariant:** `provider_hybrid_only().kx_groups.len() == 1` — guards against a future `provider.kx_groups.extend(...)` that silently widens the negotiation surface.
- **IANA pin:** `u16::from(NamedGroup::X25519MLKEM768) == 0x11EC` — guards against a rustls upgrade that re-numbers its `NamedGroup` enum.

All tests are gated `#[cfg(all(test, not(madsim)))]` because `aws_lc_rs` internally consults `getrandom` during key generation + handshake; running them under madsim would trip the L18 determinism-check (ADR-0009). The library code itself contains no `getrandom`/clock reads — only the rustls handshake's internal RNG, which is encapsulated by rustls.

## Consequences

**Positive.**

- The L4-style stripping defence is structural: the server's KX group list contains exactly one entry, so no classical group can be negotiated. A future code-review-by-config-diff caller asking "could this peer fall back to X25519 alone?" gets the answer "no" from one line of `provider_hybrid_only`.
- `X25519MLKEM768` matches the production Cloudflare deployment (≈43% of human traffic uses it per `PROTOCOLS.md §3` line 68); we inherit the maturity of that ecosystem's testing.
- The conformance test fixture exercises both positive and negative invariants per L27, so a future regression to "accept any KX group" is caught at PR-time rather than at production interop.
- The cert layer is deliberately untouched in 2C.2: `client_config_with_verifier` takes a `ServerCertVerifier` parameter, so 2C.3 plugs in the hybrid Ed25519+ML-DSA-44 verifier without changing the 2C.2 module's API.
- The `provider_hybrid_only()` builder is reusable in the future `quinn` glue (2C.4) — the same `CryptoProvider` feeds both rustls (raw) and quinn's `QuicClientConfig::try_from(ClientConfig)`.

**Negative.**

- `aws_lc_rs` brings a sizable C dependency surface (aws-lc-sys ≈ 4 MiB of compiled artefacts). The `ring` provider is smaller but doesn't ship `X25519MLKEM768`; the spec mandate forces our hand. Already accepted upstream by `reqwest` + `sigstore-rekor`'s `rustls` feature.
- `rcgen` is added as a `prudent-mesh` dev-dep purely for the placeholder server cert. Phase 2C.3 will replace this with the production hybrid cert builder + verifier; at that point rcgen could drop. Leaving it as a dev-dep is the cheapest 2C.2 path.
- The conformance test gating on `cfg(not(madsim))` means the madsim CI lane does NOT exercise these tests. Mitigated because the tests don't carry timing-dependent logic (they're synchronous handshake state-machine tests); the madsim lane catches our **own** non-determinism, not rustls's. The cost is documented in the module docs + test-module comment, so future readers don't wonder why these tests aren't multi-seeded.

**Neutral / discipline.**

- No new domain tags. TLS handshake bytes are not Prudent signing inputs (they're a separate protocol's MAC-protected payload). L25 domain-separation discipline is not touched.
- No relitigation of any security discipline. The "TLS 1.3 only" + "hybrid group only" choices are all in the spec — 2C.2 is the rustls-API translation, not a re-derivation of the security model. The original "no mTLS" simplification was amended in 3-D.3a.2.5 once `daemon::runtime`'s accept loop needed an L15-keyed peer registry; the amendment is a structural addition (same verifier, same L15 validation, both directions), not a change to the post-handshake admission-auth boundary which still lives in ADR-0059's VC negotiation.
- L7 caps are not relevant at the rustls layer — rustls enforces its own frame-size limits (TLS record max 16 KiB; handshake message max 64 KiB; etc.) per RFC 8446. Our caps live one layer up (datagram framing in ADR-0048, message bodies inside the framed payloads in ADR-0041).

## Alternatives considered

### Allow `X25519` as a fallback ("upgrade-when-available")

Reject. Falling back to classical-only when the peer doesn't advertise hybrid is precisely the stripping vector the spec forbids. The point of mandating hybrid is post-quantum-readiness; an attacker that can downgrade the negotiation to classical defeats that goal. The `MESH_ROUTING §4.1` mandate is "hybrid", not "prefer hybrid."

### Allow `MLKEM768` (PQ-only, no classical hedge)

Reject. The hybrid construction is specifically designed to be **at least as strong as the weaker of its two components**: if ML-KEM-768 turns out to have a classical break (extraordinarily unlikely but not impossible — we're still pre-2030, and `PROTOCOLS.md §2` notes the conservative posture), the X25519 leg holds. PQ-only forfeits this hedge. Allowing both `MLKEM768` AND `X25519MLKEM768` in the group list would also re-introduce the stripping surface.

### Allow `SECP256R1MLKEM768` alongside `X25519MLKEM768`

Reject. NIST P-256 is acceptable cryptographically but is not the spec choice — `PROTOCOLS.md §3` pins `X25519MLKEM768` as the IANA codepoint Prudent uses. Allowing both would create a negotiation surface where two prudent-mesh peers could end up choosing different groups based on `aws_lc_rs`'s ordering preferences, complicating the conformance vector capture (do we test both? do we pin one?). Single group, single conformance vector.

### Use `ring` as the crypto provider

Reject. `ring` does not ship `X25519MLKEM768`; the workspace would have to vendor a custom KX module to add it. `aws_lc_rs` ships it natively and is already in the workspace transitive graph.

### Defer 2C.2 until 2C.4's `quinn` glue lands

Reject. The rustls config layer is independently testable; deferring it would push all "does the handshake actually negotiate the right group?" verification onto a single 2C.4 commit that also has to deal with `quinn::Endpoint` setup, address discovery, and connection migration. Splitting the rustls config into its own ADR + module + test fixture means 2C.4 can consume a stable API.

### Use `rustls::ClientConfig::dangerous()` only in tests, never in production code

Reject for now. `client_config_with_verifier` takes a `ServerCertVerifier` parameter, which requires `dangerous().with_custom_certificate_verifier`. Phase 2C.3 will land the production `WantsVerifier::with_root_certificates(...)` path (or its hybrid analogue) and may obsolete this entry point — but until 2C.3, the parameterised verifier surface is the right shape. The function name is loud enough that a code review will notice if someone uses it in production without 2C.3 having landed.

## Implementation notes

### Workspace `rustls` feature change

The workspace `rustls` dep gains the `aws_lc_rs` feature explicitly. Previously it was relying on transitive activation from `reqwest` + `sigstore-rekor` — true in the default lane, but the `--no-default-features` workspace lane (lesson L22) wouldn't necessarily pull it. Explicit is correct; the comment block in `Cargo.toml` records the reason.

### `rcgen` as workspace dev-dep

Added at `0.13` with `features = ["pem", "aws_lc_rs"]` to keep the crypto provider consistent with rustls. Workspace-level so the prudent-mesh `[dev-dependencies]` table can `workspace = true` it. Phase 2C.3 will replace the rcgen-generated test cert with a hybrid Ed25519+ML-DSA-44 self-signed cert built from prudent-core primitives; at that point the workspace dep may be removable.

### Handshake pump loop

The conformance test uses a synchronous byte-pump driver (`pump_handshake`) rather than tokio-rustls or any async wrapper. Two reasons: (a) it sidesteps the madsim-vs-tokio multiplexing question entirely (the test is sync, gated `cfg(not(madsim))`); (b) it makes the test's round-trip count assertable — `pump_handshake` returns the number of write/read rounds, so a future regression test can pin "TLS 1.3 1-RTT" to 1 round-trip-pair exactly.

### `negotiated_key_exchange_group()` post-handshake check

`rustls::CommonState::negotiated_key_exchange_group()` returns `Option<&'static dyn SupportedKxGroup>`. The post-handshake assertion unwraps the `Option` (a successful handshake guarantees `Some`), then compares `.name()` against `NamedGroup::X25519MLKEM768`. Belt-and-braces, we also `assert_eq!(u16::from(group.name()), X25519MLKEM768_NAMED_GROUP_CODE)` so an unintended rustls `NamedGroup` enum reordering is caught.

### What 2C.2 deliberately leaves to 2C.3 / 2C.4

- The production `ServerCertVerifier` impl that walks the hybrid Ed25519+ML-DSA-44 signature on the self-signed end-entity cert and binds the SubjectCN IPv6 address back to the four-pubkey thumbprint (L15) — **2C.3.**
- `quinn::Endpoint` setup, `QuicClientConfig::try_from(ClientConfig)`, `QuicServerConfig::try_from(ServerConfig)` glue, connection migration verification — **2C.4 / 2C.6.**
- The `MeshMetrics` counters `mesh_tls_handshake_total{result="ok|fail|kx_mismatch|cert_invalid|...}` — **2C.4.**

## References

- `MESH_ROUTING.md §4.1` — TLS 1.3 hybrid handshake mandate
- `PROTOCOLS.md §3` — KEX algorithm registry (`X25519MLKEM768` row, TLS code `0x11EC`)
- draft-ietf-tls-ecdhe-mlkem-04 — the hybrid KX construction
- RFC 8446 — TLS 1.3
- FIPS 203 — ML-KEM
- ADR-0001 — license + dependency baseline (workspace rustls/aws_lc_rs feature posture)
- ADR-0007 — madsim runtime wiring (why the conformance tests are `cfg(not(madsim))`-gated)
- L4 — `COSE_Sign` stripping defence (the TLS-layer analogue here is the single-group `kx_groups` restriction)
- L11 — discriminated outcomes (`TlsConfigError::Rustls`)
- L26 — no internal non-determinism in madsim-tested code
- L27 — negative invariants alongside positive ones (the classical-only-rejected test)
