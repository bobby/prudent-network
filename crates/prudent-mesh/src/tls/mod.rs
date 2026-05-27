//! TLS 1.3 hybrid handshake + hybrid self-signed end-entity cert
//! per `MESH_ROUTING.md §4.1` (Phase 2C.2 + 2C.3, ADR-0049 + ADR-0050).
//!
//! Inter-peer QUIC sessions terminate over TLS 1.3 with **only** the
//! hybrid `X25519MLKEM768` key-exchange group (IANA TLS group code
//! `0x11EC`, draft-ietf-tls-ecdhe-mlkem-04). Classical-only fallback
//! is **non-conformant**: a peer that offers only `X25519` (or any
//! other non-hybrid group) is rejected at handshake time.
//!
//! Authentication is the node's long-term hybrid Ed25519 + ML-DSA-44
//! signature, presented as a self-signed end-entity X.509 cert whose
//! Subject Common Name is the node's IPv6 address (per §2.1). The
//! cert's `SubjectPublicKeyInfo` is a **dedicated TLS Ed25519
//! keypair** (separate from the long-term identity, per ADR-0050's
//! L25 reasoning); five custom extensions carry the long-term four-
//! pubkey set + a hybrid delegation signature that cryptographically
//! binds the TLS key into the long-term identity (extensions are
//! non-critical — see [`oid`] for the rationale).
//!
//! # Module layout
//!
//! | Submodule | Role |
//! |-----------|------|
//! | [`cert`] | Hybrid self-signed cert builder |
//! | [`verifier`] | `rustls::client::danger::ServerCertVerifier` impl |
//! | [`oid`] | X.509 custom-extension OID registry |
//!
//! # Discipline
//!
//! - **L4** — single-group `kx_groups = [X25519MLKEM768]` is the TLS-
//!   layer stripping defence; hybrid is mandatory.
//! - **L11** — every silent-drop path is a discriminated error variant.
//! - **L15** — verifier reconstructs the four-pubkey thumbprint from
//!   cert extensions, re-derives the expected IPv6 address from
//!   `(thumbprint, network_gid)`, asserts SubjectCN match.
//! - **L25** — hybrid delegation signature uses
//!   [`prudent_core::cert::tls_cert_delegation_signing_input`] (domain-
//!   tagged + length-prefixed). The dedicated TLS Ed25519 keypair
//!   isolates per-handshake `CertificateVerify` signatures (governed
//!   by RFC 8446's signing-input format, not Prudent's) from the
//!   long-term identity.
//! - **L26** — non-deterministic inputs (TLS seed, serial number,
//!   timestamps) are caller-supplied via [`cert::HybridCertParams`].
//!   The module's tests are `#[cfg(not(madsim))]`-gated because
//!   `aws_lc_rs` internally consults `getrandom` during the TLS
//!   handshake.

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
    let cfg = ClientConfig::builder_with_provider(provider_hybrid_only())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(cert_chain, key)?;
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
    let cfg = ServerConfig::builder_with_provider(provider_hybrid_only())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(cert_chain, key)?;
    Ok(cfg)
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
            not_before_unix_secs: now,
            not_after_unix_secs: now + 365 * 24 * 60 * 60,
            serial_number: [0x77; 20],
            tls_ed25519_seed: tls_seed,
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
}
