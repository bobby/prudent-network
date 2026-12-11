//! Shared native socket/admission fixtures; no real identities or source services.
use super::*;
use crate::{
    tls::{build_self_signed_hybrid_cert, HybridCertParams},
    trust::TrustMode,
};
use prudent_core::{address::NetworkGid, identity::derive_keyset_from_seed};
use tokio::time::timeout;

pub(super) const GID: NetworkGid = NetworkGid([0xAB, 0xCD, 0xEF, 1, 2]);

pub(super) fn endpoint(seed: u8) -> PeerEndpoint {
    let (keys, secret) = derive_keyset_from_seed([seed; 32]);
    let cert = build_self_signed_hybrid_cert(
        &keys,
        &secret,
        GID,
        HybridCertParams {
            not_before_unix_secs: 1_600_000_000,
            not_after_unix_secs: 4_102_444_800,
            serial_number: [0x77; 20],
            tls_mldsa_seed: [seed.wrapping_add(1); 32],
        },
    )
    .unwrap();
    PeerEndpoint::bind(
        "127.0.0.1:0".parse().unwrap(),
        cert,
        GID,
        TrustMode::TofuOpen,
        MeshMetrics::arc(),
    )
    .unwrap()
}
pub(super) async fn pair(
    server: &PeerEndpoint,
    client: &PeerEndpoint,
) -> (PeerConnection, PeerConnection) {
    let address = server.local_addr().unwrap();
    let (outbound, inbound) = timeout(Duration::from_secs(5), async {
        tokio::join!(
            connect(client, address, BOOTSTRAP_SERVER_NAME),
            accept(server)
        )
    })
    .await
    .unwrap();
    (outbound.unwrap(), inbound.unwrap().unwrap())
}
pub(super) async fn wait(check: impl Fn() -> bool) {
    let completed = timeout(Duration::from_secs(3), async {
        while !check() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
    assert!(
        completed.is_ok(),
        "expected ownership state within three seconds"
    );
}
#[cfg(feature = "admission-trust")]
pub(super) use crate::trust::admission_snapshot::content_log;
#[cfg(feature = "admission-trust")]
#[path = "../../tests/common/admission_fixtures.rs"]
pub(super) mod admission_fixtures;
