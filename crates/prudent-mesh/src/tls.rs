//! TLS 1.3 hybrid-handshake configuration per `MESH_ROUTING.md §4.1`
//! (Phase 2C.2, ADR-0049).
//!
//! Inter-peer QUIC sessions terminate over TLS 1.3 with **only** the
//! hybrid `X25519MLKEM768` key-exchange group (IANA TLS group code
//! `0x11EC`, draft-ietf-tls-ecdhe-mlkem-04). Classical-only fallback
//! is **non-conformant**: a peer that offers only `X25519` (or any
//! other non-hybrid group) is rejected at handshake time.
//!
//! # What ships in 2C.2
//!
//! - [`provider_hybrid_only`] — the `rustls::crypto::CryptoProvider`
//!   restricted to `X25519MLKEM768` only, with all other KX groups
//!   removed.
//! - [`client_config_with_verifier`] — TLS 1.3-only client config
//!   parameterised on a [`rustls::client::danger::ServerCertVerifier`].
//!   Phase 2C.3 lands the production hybrid Ed25519+ML-DSA-44
//!   verifier; until then a placeholder verifier suffices for the
//!   handshake-conformance harness.
//! - [`server_config_with_cert`] — TLS 1.3-only server config taking
//!   a single end-entity cert chain + private key. Phase 2C.3 lands
//!   the matching hybrid self-signed cert builder; until then a
//!   throwaway rcgen-generated cert suffices for the harness.
//! - [`X25519MLKEM768_NAMED_GROUP_CODE`] — the IANA TLS group code
//!   (`0x11EC`) re-exported as a typed constant so the conformance
//!   test fixture can byte-compare against the spec.
//!
//! # What does NOT ship in 2C.2
//!
//! - Cert builder + verifier — Phase 2C.3.
//! - `quinn` glue (`QuicClientConfig` / `QuicServerConfig` wrappers)
//!   — Phase 2C.4.
//! - `PeerTransport` impl — Phase 2C.4.
//!
//! # Discipline
//!
//! - **L11** — every silent-drop path is a discriminated [`TlsConfigError`]
//!   variant; the builder never returns `Ok` on a misconfigured input.
//! - **L26** — the `tls` module exposes no internal non-deterministic
//!   inputs to the madsim lane. The module's tests are gated
//!   `#[cfg(not(madsim))]` because `aws_lc_rs` internally calls
//!   `getrandom` during key generation + handshake; running them
//!   under madsim would trip the L18 determinism-check. Production
//!   handshakes happen outside the simulation lane (on real QUIC
//!   sockets in Phase 2C.4+).

use std::sync::Arc;

use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::{ClientConfig, ServerConfig};

use thiserror::Error;

/// IANA TLS named-group code for `X25519MLKEM768` per
/// draft-ietf-tls-ecdhe-mlkem-04 §2 (and the matching
/// `rustls::NamedGroup::X25519MLKEM768` variant).
///
/// Exposed as a `u16` so the conformance test fixture can byte-compare
/// the negotiated group against the spec without round-tripping through
/// rustls' `NamedGroup` enum.
pub const X25519MLKEM768_NAMED_GROUP_CODE: u16 = 0x11EC;

/// Errors returned by the prudent-mesh TLS config builders.
///
/// Each variant maps to a single failure path; never collapse two
/// distinct failure modes into one variant (L11).
#[derive(Debug, Error)]
pub enum TlsConfigError {
    /// The underlying `rustls` builder rejected the inputs (e.g.,
    /// an invalid cert chain, key/cert algorithm mismatch, or an
    /// unsupported protocol-version selection).
    #[error("rustls config build failed: {0}")]
    Rustls(#[from] rustls::Error),
}

/// Build a `CryptoProvider` restricted to the hybrid `X25519MLKEM768`
/// KEX group only.
///
/// The default `aws_lc_rs` provider exposes `X25519`, `SECP256R1`,
/// `SECP384R1`, `SECP521R1`, `MLKEM768`, `SECP256R1MLKEM768`, and
/// `X25519MLKEM768`. Prudent Mesh restricts the list to the single
/// `X25519MLKEM768` entry so that:
///
/// - The server rejects a client that fails to offer the hybrid group.
/// - The client refuses to use a server-chosen non-hybrid group.
/// - There is no negotiation surface for stripping the hybrid down to
///   classical (the moral equivalent of L4's COSE_Sign-vs-Sign1
///   stripping defence, applied at the TLS layer).
pub fn provider_hybrid_only() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    Arc::new(provider)
}

/// Build a TLS 1.3-only `ClientConfig` using the hybrid-KEX-only
/// provider plus a caller-supplied `ServerCertVerifier`.
///
/// Phase 2C.3 ships the production hybrid Ed25519+ML-DSA-44 cert
/// verifier; until then, callers (notably the 2C.2 conformance test
/// fixture) plug in a placeholder verifier.
///
/// The config disables client-auth at this layer — application-layer
/// admission-credential presentation (via TLS Encrypted Extensions or
/// an early QUIC stream, per `MESH_ROUTING §7`) is the authentication
/// boundary, not mTLS.
pub fn client_config_with_verifier(
    verifier: Arc<dyn rustls::client::danger::ServerCertVerifier>,
) -> Result<ClientConfig, TlsConfigError> {
    let cfg = ClientConfig::builder_with_provider(provider_hybrid_only())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(cfg)
}

/// Build a TLS 1.3-only `ServerConfig` using the hybrid-KEX-only
/// provider plus a single end-entity cert chain + private key.
///
/// Phase 2C.3 ships the matching hybrid self-signed cert builder
/// (`prudent-core` end-entity cert whose Subject Common Name is the
/// node's IPv6 address, signed by the node's long-term hybrid
/// Ed25519+ML-DSA-44 key per `MESH_ROUTING §4.1`); until then, the
/// 2C.2 conformance test fixture supplies a throwaway rcgen cert.
pub fn server_config_with_cert(
    cert_chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
) -> Result<ServerConfig, TlsConfigError> {
    let cfg = ServerConfig::builder_with_provider(provider_hybrid_only())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)?;
    Ok(cfg)
}

#[cfg(all(test, not(madsim)))]
mod tests {
    //! Tests are gated `#[cfg(not(madsim))]` because `aws_lc_rs`
    //! internally consults `getrandom` during key generation +
    //! handshake — running these under madsim trips the L18
    //! determinism-check (ADR-0009). Production handshakes happen
    //! outside the simulation lane on real QUIC sockets.

    use super::*;

    use std::io;
    use std::sync::Arc;

    use rcgen::{generate_simple_self_signed, CertifiedKey};
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::{aws_lc_rs, CryptoProvider};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
    use rustls::{ClientConnection, NamedGroup, ServerConnection, SignatureScheme};

    /// Trust-everything cert verifier — Phase 2C.2 placeholder.
    ///
    /// Phase 2C.3 replaces this with the production hybrid
    /// Ed25519+ML-DSA-44 verifier that checks the IPv6 SubjectCN
    /// against the four-pubkey thumbprint per L15.
    #[derive(Debug)]
    struct PlaceholderServerVerifier;

    impl ServerCertVerifier for PlaceholderServerVerifier {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            // The prudent-mesh server config restricts to TLS 1.3
            // only, so a TLS 1.2 signature should never reach the
            // verifier. If it does, fail loudly.
            Err(rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::Tls12NotOfferedOrEnabled,
            ))
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &rustls::DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            // rcgen-generated self-signed certs default to ECDSA P-256;
            // accept the common rcgen + aws_lc_rs schemes so the
            // placeholder works regardless of cert algorithm choice in
            // the test fixture. Production 2C.3 verifier replaces this.
            vec![
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::ED25519,
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PSS_SHA384,
            ]
        }
    }

    /// Build a throwaway server cert + key via rcgen — placeholder
    /// until 2C.3 ships the hybrid cert builder.
    fn placeholder_server_cert() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        let CertifiedKey { cert, key_pair } =
            generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = CertificateDer::from(cert);
        let key_der = PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
            key_pair.serialize_der(),
        ));
        (vec![cert_der], key_der)
    }

    /// Drive the synchronous rustls handshake by pumping bytes between
    /// `client` and `server` until both sides report
    /// `is_handshaking() == false`.
    ///
    /// Returns the number of round-trips taken so a future regression
    /// test can pin handshake-pass-count to the draft-04 expected
    /// flight count (currently 1-RTT for TLS 1.3).
    fn pump_handshake(
        client: &mut ClientConnection,
        server: &mut ServerConnection,
    ) -> io::Result<usize> {
        let mut rounds = 0usize;
        while client.is_handshaking() || server.is_handshaking() {
            rounds += 1;
            // Safety belt: bound the loop so a logic bug doesn't hang
            // the test runner. Real TLS 1.3 handshakes complete in
            // ≤ 4 round-trips.
            assert!(rounds < 16, "handshake did not converge in 16 rounds");

            // Client → Server.
            let mut c2s = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut c2s)?;
            }
            if !c2s.is_empty() {
                let mut reader: &[u8] = &c2s;
                while !reader.is_empty() {
                    server.read_tls(&mut reader)?;
                }
                server
                    .process_new_packets()
                    .map_err(io::Error::other)?;
            }

            // Server → Client.
            let mut s2c = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut s2c)?;
            }
            if !s2c.is_empty() {
                let mut reader: &[u8] = &s2c;
                while !reader.is_empty() {
                    client.read_tls(&mut reader)?;
                }
                client
                    .process_new_packets()
                    .map_err(io::Error::other)?;
            }
        }
        Ok(rounds)
    }

    /// Positive conformance vector: a prudent-mesh client + server
    /// negotiate `X25519MLKEM768` (TLS group `0x11EC`) and complete
    /// the TLS 1.3 handshake.
    #[test]
    fn hybrid_handshake_negotiates_x25519mlkem768() {
        let (cert_chain, key) = placeholder_server_cert();
        let server_config = server_config_with_cert(cert_chain, key).unwrap();
        let client_config =
            client_config_with_verifier(Arc::new(PlaceholderServerVerifier)).unwrap();

        let server_name: ServerName<'static> = "localhost".try_into().unwrap();
        let mut client = ClientConnection::new(Arc::new(client_config), server_name).unwrap();
        let mut server = ServerConnection::new(Arc::new(server_config)).unwrap();

        pump_handshake(&mut client, &mut server).unwrap();

        let client_group = client
            .negotiated_key_exchange_group()
            .expect("client must have negotiated a KX group post-handshake");
        let server_group = server
            .negotiated_key_exchange_group()
            .expect("server must have negotiated a KX group post-handshake");

        assert_eq!(client_group.name(), NamedGroup::X25519MLKEM768);
        assert_eq!(server_group.name(), NamedGroup::X25519MLKEM768);
        assert_eq!(
            u16::from(client_group.name()),
            X25519MLKEM768_NAMED_GROUP_CODE,
            "negotiated group must be the spec-pinned IANA code 0x11EC",
        );
    }

    /// Negative conformance vector: a client that offers ONLY classical
    /// `X25519` is refused by a prudent-mesh server.
    ///
    /// This is the TLS-layer analogue of L4's COSE_Sign-vs-Sign1
    /// stripping defence: the hybrid is mandatory, the classical
    /// fallback is non-conformant. The test demonstrates the server's
    /// `kx_groups = [X25519MLKEM768]` setting actively rejects
    /// stripping (rather than silently accepting an unrelated group).
    #[test]
    fn classical_only_client_is_rejected_by_hybrid_only_server() {
        // Server: hybrid-only (production config).
        let (cert_chain, key) = placeholder_server_cert();
        let server_config = server_config_with_cert(cert_chain, key).unwrap();

        // Client: build a non-prudent-mesh client config that offers
        // only classical X25519. This bypasses our `client_config_*`
        // builders intentionally — those would force hybrid.
        let mut provider: CryptoProvider = aws_lc_rs::default_provider();
        provider.kx_groups = vec![aws_lc_rs::kx_group::X25519];
        let client_config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PlaceholderServerVerifier))
            .with_no_client_auth();

        let server_name: ServerName<'static> = "localhost".try_into().unwrap();
        let mut client = ClientConnection::new(Arc::new(client_config), server_name).unwrap();
        let mut server = ServerConnection::new(Arc::new(server_config)).unwrap();

        let result = pump_handshake(&mut client, &mut server);
        assert!(
            result.is_err(),
            "handshake must fail when client offers only classical X25519",
        );

        // Neither side reaches a negotiated KX group.
        assert!(server.negotiated_key_exchange_group().is_none());
    }

    /// Sanity: `provider_hybrid_only` exposes exactly one KX group
    /// (the hybrid). Guards against an accidental
    /// `provider.kx_groups.extend(...)` regression that would
    /// reintroduce a classical-fallback negotiation surface.
    #[test]
    fn provider_hybrid_only_has_single_kx_group() {
        let provider = provider_hybrid_only();
        assert_eq!(provider.kx_groups.len(), 1);
        assert_eq!(provider.kx_groups[0].name(), NamedGroup::X25519MLKEM768,);
    }

    /// The IANA constant matches `rustls::NamedGroup::X25519MLKEM768`'s
    /// numeric encoding. If rustls ever changes its `NamedGroup` enum
    /// variant ↔ wire-code mapping (it shouldn't — these are IANA),
    /// this test catches the drift at compile/test time, not at the
    /// wire interop boundary.
    #[test]
    fn iana_group_code_matches_rustls_named_group() {
        assert_eq!(
            u16::from(NamedGroup::X25519MLKEM768),
            X25519MLKEM768_NAMED_GROUP_CODE,
        );
    }
}
