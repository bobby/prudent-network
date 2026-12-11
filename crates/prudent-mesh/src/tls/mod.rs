//! TLS 1.3 with hybrid key exchange and standard mutual ML-DSA-44 live
//! authentication (ADR-0108/0109). Identity delegation remains two-signature
//! COSE. No classical key fallback, resumption or 0-RTT is enabled.

use std::sync::Arc;

use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::{ClientConfig, ServerConfig};

use thiserror::Error;

pub mod cert;
pub mod oid;
pub mod verifier;

pub use cert::{build_self_signed_hybrid_cert, CertBuildError, HybridCertBundle, HybridCertParams};
pub use verifier::{HybridCertVerifier, VerifyRejection};
// TrustMode moved to crate::trust in Phase 3A (ADR-0059); re-exported here
// for backwards compatibility with call sites that import crate::tls::TrustMode.
pub use crate::trust::TrustMode;

/// IANA TLS named-group code for `X25519MLKEM768` per
/// draft-ietf-tls-ecdhe-mlkem-04 §2 (and the matching
/// `rustls::NamedGroup::X25519MLKEM768` variant).
pub const X25519MLKEM768_NAMED_GROUP_CODE: u16 = 0x11EC;

/// Errors returned by the prudent-mesh TLS config builders.
#[derive(Debug, Error)]
pub enum TlsConfigError {
    /// The underlying `rustls` builder rejected the inputs.
    #[error("rustls config build failed: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("TLS requires one end-entity certificate, got {0}")]
    CertificateCount(usize),
    #[error("TLS owned certificate profile rejected: {0}")]
    Certificate(#[from] VerifyRejection),
    #[error("TLS owned key must support ML-DSA-44 CertificateVerify")]
    UnsupportedSigningKey,
}

/// Build a `CryptoProvider` restricted to the hybrid `X25519MLKEM768`
/// KEX group only.
///
/// The single-group restriction is the TLS-layer analogue of L4's
/// COSE_Sign-vs-Sign1 stripping defence: there is no negotiation
/// surface that lets a peer fall back to classical X25519 alone.
pub fn provider_hybrid_only() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    Arc::new(provider)
}

/// Build a TLS 1.3-only `ClientConfig` using the hybrid-KEX-only
/// provider plus a caller-supplied `ServerCertVerifier` AND the
/// client's own L15-bound hybrid cert chain + key.
///
/// **mTLS as of 3-D.3a.2.5.** The client presents its hybrid cert so
/// the server can recover the connecting peer's L15
/// [`prudent_core::identity::PubkeyThumbprint`] via
/// `quinn::Connection::peer_identity()` (consumed by
/// `crate::daemon::runtime::accept_loop`). Earlier drafts of this
/// module disabled client auth on the rationale that admission-
/// credential exchange happens post-handshake; that left the
/// server-side accept path with no peer identity to key on.
/// Application-layer VC negotiation still runs (Phase 3A, ADR-0059)
/// — mTLS establishes the L15 *connection* identity; VC negotiation
/// adds the *admission* claim on top.
pub fn client_config_with_verifier(
    verifier: Arc<dyn rustls::client::danger::ServerCertVerifier>,
    cert_chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
) -> Result<ClientConfig, TlsConfigError> {
    let certified = owned_certificate(cert_chain, key)?;
    let mut cfg = ClientConfig::builder_with_provider(provider_hybrid_only())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified)));
    cfg.resumption = rustls::client::Resumption::disabled();
    cfg.enable_early_data = false;
    Ok(cfg)
}

/// Build a TLS 1.3-only `ServerConfig` using the hybrid-KEX-only
/// provider plus a caller-supplied `ClientCertVerifier` AND a single
/// end-entity cert chain + private key.
///
/// **mTLS as of 3-D.3a.2.5.** Server requires + verifies client
/// certs against the same prudent-mesh hybrid cert verifier the
/// client side uses, recovering the connecting peer's L15 identity
/// for `quinn::Connection::peer_identity()` consumption by the
/// accept loop. Both `offer_client_auth()` and
/// `client_auth_mandatory()` on the verifier are `true`.
pub fn server_config_with_cert(
    verifier: Arc<dyn rustls::server::danger::ClientCertVerifier>,
    cert_chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
) -> Result<ServerConfig, TlsConfigError> {
    let certified = owned_certificate(cert_chain, key)?;
    let mut cfg = ServerConfig::builder_with_provider(provider_hybrid_only())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified)));
    cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    cfg.ticketer = Arc::new(NoTickets);
    cfg.send_tls13_tickets = 0;
    cfg.max_early_data_size = 0;
    Ok(cfg)
}

/// Load the native backend from borrowed protected DER. The provider's generic
/// ownership-taking loader would leave a serialized key copy unguarded on drop.
fn owned_certificate(
    chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
) -> Result<rustls::sign::CertifiedKey, TlsConfigError> {
    let key = zeroize::Zeroizing::new(key);
    if chain.len() != 1 {
        return Err(TlsConfigError::CertificateCount(chain.len()));
    }
    verifier::validate_tls_spki(&chain[0])?;
    let signer = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)?;
    if signer
        .choose_scheme(&[rustls::SignatureScheme::ML_DSA_44])
        .is_none()
    {
        return Err(TlsConfigError::UnsupportedSigningKey);
    }
    let certified = rustls::sign::CertifiedKey::new(chain, signer);
    certified.keys_match()?;
    Ok(certified)
}
#[derive(Debug)]
struct NoTickets;
impl rustls::server::ProducesTickets for NoTickets {
    fn enabled(&self) -> bool {
        false
    }
    fn lifetime(&self) -> u32 {
        0
    }
    fn encrypt(&self, _plain: &[u8]) -> Option<Vec<u8>> {
        None
    }
    fn decrypt(&self, _cipher: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

#[cfg(all(test, not(madsim)))]
mod tests {
    //! Tests are gated `#[cfg(not(madsim))]` because `aws_lc_rs`
    //! internally consults `getrandom` during key generation +
    //! handshake — running them under madsim trips the L18
    //! determinism-check (ADR-0009). Production handshakes happen
    //! outside the simulation lane on real QUIC sockets.

    use super::*;

    use std::io;

    use prudent_core::address::NetworkGid;
    use prudent_core::identity::derive_keyset_from_seed;
    use rustls::pki_types::ServerName;
    use rustls::{ClientConnection, NamedGroup, ServerConnection};

    /// Build a fresh prudent-mesh cert bundle from deterministic seeds.
    fn build_bundle(
        long_term_seed: [u8; 32],
        tls_seed: [u8; 32],
        gid: NetworkGid,
    ) -> (HybridCertBundle, NetworkGid) {
        let (keyset, secrets) = derive_keyset_from_seed(long_term_seed);
        let now: u64 = 1_900_000_000;
        let params = HybridCertParams {
            not_before_unix_secs: 1_600_000_000,
            not_after_unix_secs: now + 365 * 24 * 60 * 60,
            serial_number: [0x77; 20],
            tls_mldsa_seed: tls_seed,
        };
        let bundle = build_self_signed_hybrid_cert(&keyset, &secrets, gid, params).unwrap();
        (bundle, gid)
    }

    /// Drive the synchronous rustls handshake by pumping bytes between
    /// `client` and `server` until both sides report
    /// `is_handshaking() == false`.
    fn pump_handshake(
        client: &mut ClientConnection,
        server: &mut ServerConnection,
    ) -> io::Result<usize> {
        let mut rounds = 0usize;
        while client.is_handshaking() || server.is_handshaking() {
            rounds += 1;
            assert!(rounds < 16, "handshake did not converge in 16 rounds");

            let mut c2s = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut c2s)?;
            }
            if !c2s.is_empty() {
                let mut reader: &[u8] = &c2s;
                while !reader.is_empty() {
                    server.read_tls(&mut reader)?;
                }
                server.process_new_packets().map_err(io::Error::other)?;
            }

            let mut s2c = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut s2c)?;
            }
            if !s2c.is_empty() {
                let mut reader: &[u8] = &s2c;
                while !reader.is_empty() {
                    client.read_tls(&mut reader)?;
                }
                client.process_new_packets().map_err(io::Error::other)?;
            }
        }
        Ok(rounds)
    }

    /// Positive conformance vector: prudent-mesh client + server
    /// negotiate `X25519MLKEM768`, the server presents a hybrid cert,
    /// the client's `HybridCertVerifier` accepts it.
    #[test]
    fn hybrid_handshake_with_real_cert_succeeds() {
        let gid = NetworkGid::new([0xAB, 0xCD, 0xEF, 0x01, 0x02]);
        let (server_bundle, _) = build_bundle([0x42; 32], [0x33; 32], gid);
        // mTLS (3-D.3a.2.5): client also presents an L15-bound cert.
        let (client_bundle, _) = build_bundle([0x43; 32], [0x34; 32], gid);

        let verifier = Arc::new(HybridCertVerifier::with_owned_mode(
            gid,
            TrustMode::TofuOpen,
        ));

        let server_config = server_config_with_cert(
            Arc::clone(&verifier) as Arc<dyn rustls::server::danger::ClientCertVerifier>,
            vec![server_bundle.cert.clone()],
            server_bundle.tls_private_key.clone_key(),
        )
        .unwrap();

        let client_config = client_config_with_verifier(
            verifier as Arc<dyn rustls::client::danger::ServerCertVerifier>,
            vec![client_bundle.cert.clone()],
            client_bundle.tls_private_key.clone_key(),
        )
        .unwrap();
        // Re-bind bundle so the existing post-handshake assertions
        // still reference the server's bundle (server name etc.).
        let bundle = server_bundle;

        let server_name: ServerName<'static> = bundle.ipv6_address_as_server_name();
        let mut client = ClientConnection::new(Arc::new(client_config), server_name).unwrap();
        let mut server = ServerConnection::new(Arc::new(server_config)).unwrap();

        pump_handshake(&mut client, &mut server).unwrap();

        let group = client
            .negotiated_key_exchange_group()
            .expect("client must have negotiated a KX group post-handshake");
        assert_eq!(group.name(), NamedGroup::X25519MLKEM768);
        assert_eq!(u16::from(group.name()), X25519MLKEM768_NAMED_GROUP_CODE,);
    }

    /// Classical-only client offering ONLY `X25519` is rejected by
    /// the hybrid-only server (L4 stripping defence). The negative
    /// vector continues to hold after the verifier swap.
    #[test]
    fn classical_only_client_is_rejected_by_hybrid_only_server() {
        let gid = NetworkGid::new([0xAB, 0xCD, 0xEF, 0x01, 0x02]);
        let (bundle, _) = build_bundle([0x42; 32], [0x33; 32], gid);

        let verifier = Arc::new(HybridCertVerifier::with_owned_mode(
            gid,
            TrustMode::TofuOpen,
        ));

        let server_config = server_config_with_cert(
            Arc::clone(&verifier) as Arc<dyn rustls::server::danger::ClientCertVerifier>,
            vec![bundle.cert.clone()],
            bundle.tls_private_key.clone_key(),
        )
        .unwrap();

        // Client: build a non-prudent-mesh client config that offers
        // only classical X25519. The handshake never reaches the
        // server-side ClientCertVerifier — the KEX-group mismatch
        // aborts the handshake before any cert exchange — so no
        // client cert is needed here.
        let mut provider: CryptoProvider = aws_lc_rs::default_provider();
        provider.kx_groups = vec![aws_lc_rs::kx_group::X25519];
        let client_config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(
                verifier as Arc<dyn rustls::client::danger::ServerCertVerifier>,
            )
            .with_no_client_auth();

        let server_name: ServerName<'static> = bundle.ipv6_address_as_server_name();
        let mut client = ClientConnection::new(Arc::new(client_config), server_name).unwrap();
        let mut server = ServerConnection::new(Arc::new(server_config)).unwrap();

        let result = pump_handshake(&mut client, &mut server);
        assert!(
            result.is_err(),
            "handshake must fail when client offers only classical X25519",
        );
        assert!(server.negotiated_key_exchange_group().is_none());
    }

    /// L4 / L27: provider invariant — exactly one KX group.
    #[test]
    fn provider_hybrid_only_has_single_kx_group() {
        let provider = provider_hybrid_only();
        assert_eq!(provider.kx_groups.len(), 1);
        assert_eq!(provider.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
    }

    /// IANA group code pin.
    #[test]
    fn iana_group_code_matches_rustls_named_group() {
        assert_eq!(
            u16::from(NamedGroup::X25519MLKEM768),
            X25519MLKEM768_NAMED_GROUP_CODE,
        );
    }

    #[test]
    fn repeated_connections_require_full_mutual_proofs_without_tickets_or_early_data() {
        let gid = NetworkGid([0xAB, 0xCD, 0xEF, 1, 2]);
        let (server_bundle, _) = build_bundle([0x42; 32], [0x33; 32], gid);
        let (client_bundle, _) = build_bundle([0x43; 32], [0x34; 32], gid);
        let verifier = Arc::new(HybridCertVerifier::with_owned_mode(
            gid,
            TrustMode::TofuOpen,
        ));
        let server = server_config_with_cert(
            verifier.clone(),
            vec![server_bundle.cert.clone()],
            server_bundle.tls_private_key.clone_key(),
        )
        .unwrap();
        assert_eq!(server.send_tls13_tickets, 0);
        assert_eq!(server.max_early_data_size, 0);
        assert!(!server.ticketer.enabled());
        assert!(!server.session_storage.can_cache());
        assert!(server.ticketer.encrypt(b"synthetic session").is_none());
        assert!(server.ticketer.decrypt(b"synthetic session").is_none());
        let client = client_config_with_verifier(
            verifier,
            vec![client_bundle.cert.clone()],
            client_bundle.tls_private_key.clone_key(),
        )
        .unwrap();
        assert!(!client.enable_early_data);
        let (client_config, server_config) = (Arc::new(client), Arc::new(server));
        for _ in 0..2 {
            let mut client = ClientConnection::new(
                client_config.clone(),
                server_bundle.ipv6_address_as_server_name(),
            )
            .unwrap();
            let mut server = ServerConnection::new(server_config.clone()).unwrap();
            assert!(client.early_data().is_none());
            pump_handshake(&mut client, &mut server).unwrap();
            assert_eq!(client.handshake_kind(), Some(rustls::HandshakeKind::Full));
            assert_eq!(server.handshake_kind(), Some(rustls::HandshakeKind::Full));
            assert!(client.peer_certificates().is_some());
            assert!(server.peer_certificates().is_some());
        }
    }

    #[test]
    fn owned_certificate_requires_exactly_one_matching_mldsa_key() {
        let gid = NetworkGid([0xAB, 0xCD, 0xEF, 1, 2]);
        let (bundle, _) = build_bundle([0x42; 32], [0x33; 32], gid);
        let (other, _) = build_bundle([0x42; 32], [0x34; 32], gid);
        for count in [0, 2] {
            assert!(
                matches!(owned_certificate(vec![bundle.cert.clone(); count], bundle.tls_private_key.clone_key()), Err(TlsConfigError::CertificateCount(n)) if n == count)
            );
        }
        assert!(
            owned_certificate(vec![bundle.cert.clone()], other.tls_private_key.clone_key())
                .is_err()
        );
        use ed25519_dalek::pkcs8::EncodePrivateKey as _;
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x65; 32])
            .to_pkcs8_der()
            .unwrap();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(key.as_bytes().to_vec());
        assert!(matches!(
            owned_certificate(vec![bundle.cert], key.into()),
            Err(TlsConfigError::UnsupportedSigningKey)
        ));
    }
}
