//! Loopback TLS server for the independent Go conformance test. Public keys only
//! in the fixtures, and publicly known test seeds. Never use them in deployment.

use ml_dsa::{pkcs8::EncodePrivateKey, MlDsa44, SigningKey};
use prudent_core::address::NetworkGid;
use prudent_mesh::tls::{server_config_with_cert, HybridCertVerifier, TrustMode};
use rustls::{
    pki_types::{PrivatePkcs8KeyDer, UnixTime},
    time_provider::TimeProvider,
    NamedGroup, ServerConnection, StreamOwned,
};
use std::{
    error::Error,
    io::{self, Write},
    net::TcpListener,
    sync::Arc,
    time::Duration,
};

const SERVER_CERT: &[u8] = include_bytes!("../../../spec/vectors/tls/positive/other-identity.der");
const CURRENT_CERT: &[u8] = include_bytes!("../../../spec/vectors/tls/positive/current.der");
const ROTATED_CERT: &[u8] = include_bytes!("../../../spec/vectors/tls/positive/rotated.der");
const EXPORTER_LABEL: &[u8] = b"EXPORTER-Prudent-interop-test";

#[derive(Debug)]
struct FixtureTime;

impl TimeProvider for FixtureTime {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(
            1_700_000_000,
        )))
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let key = SigningKey::<MlDsa44>::from_seed(&[0x68; 32].into()).to_pkcs8_der()?;
    let verifier = Arc::new(HybridCertVerifier::with_owned_mode(
        NetworkGid([0xa1, 2, 3, 4, 5]),
        TrustMode::TofuOpen,
    ));
    let mut config = server_config_with_cert(
        verifier,
        vec![SERVER_CERT.into()],
        PrivatePkcs8KeyDer::from(key.as_bytes().to_vec()).into(),
    )?;
    config.time_provider = Arc::new(FixtureTime);
    let mut connection = ServerConnection::new(Arc::new(config))?;

    let listener = TcpListener::bind("127.0.0.1:0")?;
    writeln!(io::stdout(), "{}", listener.local_addr()?)?;
    let (mut stream, _) = listener.accept()?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;

    while connection.is_handshaking() {
        connection
            .complete_io(&mut stream)
            .map_err(|err| format!("TLS handshake: {err}"))?;
    }
    if connection
        .negotiated_key_exchange_group()
        .map(|group| group.name())
        != Some(NamedGroup::X25519MLKEM768)
    {
        return Err("unexpected TLS key exchange".into());
    }
    let Some([certificate]) = connection.peer_certificates() else {
        return Err("expected a single client certificate".into());
    };
    if ![CURRENT_CERT, ROTATED_CERT].contains(&certificate.as_ref()) {
        return Err("unexpected authenticated client".into());
    }

    let exported = connection.export_keying_material([0u8; 32], EXPORTER_LABEL, None)?;
    let mut tls = StreamOwned::new(connection, stream);
    tls.write_all(&exported)?;
    tls.flush()?;
    Ok(())
}
