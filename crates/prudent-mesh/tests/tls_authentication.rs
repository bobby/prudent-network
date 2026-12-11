//! Actual QUIC peers exercise mandatory ML-DSA proof in both directions.
#![cfg(not(madsim))]
use prudent_core::{address::NetworkGid, identity::derive_keyset_from_seed};
use prudent_mesh::{
    metrics::MeshMetrics,
    quic::{accept, connect, PeerEndpoint},
    tls::{
        build_self_signed_hybrid_cert, client_config_with_verifier, server_config_with_cert,
        HybridCertBundle, HybridCertParams, HybridCertVerifier, TrustMode,
    },
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::{sync::Arc, time::Duration};

const GID: NetworkGid = NetworkGid([0xA1, 2, 3, 4, 5]);
fn bundle(identity: u8, tls: u8) -> HybridCertBundle {
    let (keys, secret) = derive_keyset_from_seed([identity; 32]);
    build_self_signed_hybrid_cert(
        &keys,
        &secret,
        GID,
        HybridCertParams {
            not_before_unix_secs: 1_600_000_000,
            not_after_unix_secs: 4_102_444_800,
            serial_number: [0x77; 20],
            tls_mldsa_seed: [tls; 32],
        },
    )
    .unwrap()
}
fn endpoint(identity: u8, tls: u8) -> PeerEndpoint {
    PeerEndpoint::bind(
        "127.0.0.1:0".parse().unwrap(),
        bundle(identity, tls),
        GID,
        TrustMode::TofuOpen,
        MeshMetrics::arc(),
    )
    .unwrap()
}
fn legacy_certificate() -> CertificateDer<'static> {
    CertificateDer::from(
        include_bytes!("../../../spec/vectors/tls/negative/delegated-ed25519.der").to_vec(),
    )
}
fn legacy_key() -> PrivateKeyDer<'static> {
    use ed25519_dalek::pkcs8::EncodePrivateKey as _;
    let key = ed25519_dalek::SigningKey::from_bytes(&[0x65; 32]);
    let encoded = key.to_pkcs8_der().unwrap();
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(encoded.as_bytes().to_vec()))
}
#[tokio::test]
async fn real_mutual_mldsa_quic_and_independent_key_rotation_preserve_l15_identity() {
    let client = endpoint(0x42, 0x51);
    let expected_client = derive_keyset_from_seed([0x42; 32]).0.thumbprint();
    let expected_server = derive_keyset_from_seed([0x43; 32]).0.thumbprint();
    let first = bundle(0x43, 0x61);
    let second = bundle(0x43, 0x62);
    assert_eq!(first.ipv6_address, second.ipv6_address);
    assert_ne!(first.tls_mldsa_pub, second.tls_mldsa_pub);
    for cert in [first, second] {
        let server = PeerEndpoint::bind(
            "127.0.0.1:0".parse().unwrap(),
            cert,
            GID,
            TrustMode::TofuOpen,
            MeshMetrics::arc(),
        )
        .unwrap();
        let address = server.quinn().local_addr().unwrap();
        let task = tokio::spawn(async move { accept(&server).await.unwrap().unwrap() });
        let connected = tokio::time::timeout(
            Duration::from_secs(5),
            connect(&client, address, "peer.prudent-mesh.local"),
        )
        .await
        .unwrap()
        .unwrap();
        let incoming = task.await.unwrap();
        assert_eq!(connected.peer_thumbprint().unwrap(), expected_server);
        assert_eq!(incoming.peer_thumbprint().unwrap(), expected_client);
        assert_eq!(client.metrics().quic_handshakes_failed_total(), 0);
    }
}
#[test]
fn stock_configurations_reject_a_valid_legacy_certificate_and_only_its_classical_secret() {
    let verifier = Arc::new(HybridCertVerifier::with_owned_mode(
        GID,
        TrustMode::TofuOpen,
    ));
    assert!(client_config_with_verifier(
        verifier.clone(),
        vec![legacy_certificate()],
        legacy_key()
    )
    .is_err());
    assert!(server_config_with_cert(verifier, vec![legacy_certificate()], legacy_key()).is_err());
}
#[tokio::test]
async fn remote_classical_server_cannot_be_accepted_by_the_production_client() {
    // External standard rustls construction deliberately bypasses our local
    // profile constructor. Rejection must come from negotiation/remote policy.
    let verifier = Arc::new(HybridCertVerifier::with_owned_mode(
        GID,
        TrustMode::TofuOpen,
    ));
    let tls =
        rustls::ServerConfig::builder_with_provider(prudent_mesh::tls::provider_hybrid_only())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![legacy_certificate()], legacy_key())
            .unwrap();
    let quic = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let server = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(quic)),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let address = server.local_addr().unwrap();
    let task = tokio::spawn(async move { server.accept().await.unwrap().await });
    let client = endpoint(0x42, 0x51);
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        connect(&client, address, "peer.prudent-mesh.local"),
    )
    .await
    .unwrap();
    assert!(result.is_err());
    assert!(task.await.unwrap().is_err());
    assert_eq!(client.metrics().quic_handshakes_succeeded_total(), 0);
    assert_eq!(client.metrics().quic_handshakes_failed_total(), 1);
}
#[tokio::test]
async fn remote_classical_client_cannot_be_accepted_by_the_production_server() {
    let server = endpoint(0x43, 0x61);
    let address = server.quinn().local_addr().unwrap();
    let metrics = server.metrics().clone();
    let task = tokio::spawn(async move { accept(&server).await });
    let verifier = Arc::new(HybridCertVerifier::with_owned_mode(
        GID,
        TrustMode::TofuOpen,
    ));
    let tls =
        rustls::ClientConfig::builder_with_provider(prudent_mesh::tls::provider_hybrid_only())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(vec![legacy_certificate()], legacy_key())
            .unwrap();
    let config = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(config)));
    let connection = client.connect(address, "peer.prudent-mesh.local").unwrap();
    let _client_result = tokio::time::timeout(Duration::from_secs(5), connection)
        .await
        .unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .is_err());
    assert_eq!(metrics.quic_handshakes_succeeded_total(), 0);
    assert_eq!(metrics.quic_handshakes_failed_total(), 1);
}
