//! Actual DER witnesses through both production certificate-verifier APIs.
use prudent_core::address::NetworkGid;
use prudent_mesh::{tls::HybridCertVerifier, trust::TrustMode};
use rustls::{
    client::danger::ServerCertVerifier,
    pki_types::{CertificateDer, ServerName, UnixTime},
    server::danger::ClientCertVerifier,
};
use std::{fs, path::Path, time::Duration};
#[test]
fn locked_mldsa_certificates_verify_and_legacy_time_and_network_witnesses_fail() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/tls");
    let verifier =
        HybridCertVerifier::with_owned_mode(NetworkGid([0xA1, 2, 3, 4, 5]), TrustMode::TofuOpen);
    let name = ServerName::try_from("prudent.invalid").unwrap();
    let now = UnixTime::since_unix_epoch(Duration::from_secs(1_700_000_000));
    for (directory, accepted, count) in [("positive", true, 3), ("negative", false, 4)] {
        let mut seen = 0;
        for entry in fs::read_dir(root.join(directory)).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|s| s.to_str()) != Some("der") {
                continue;
            }
            seen += 1;
            let cert = CertificateDer::from(fs::read(&path).unwrap());
            assert_eq!(
                verifier
                    .verify_server_cert(&cert, &[], &name, &[], now)
                    .is_ok(),
                accepted,
                "server {path:?}"
            );
            assert_eq!(
                verifier.verify_client_cert(&cert, &[], now).is_ok(),
                accepted,
                "client {path:?}"
            );
        }
        assert_eq!(seen, count, "{directory}");
    }
}
