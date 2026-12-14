//! Shared HTTPS sweep decisions over the same signed Go-produced publications.
use std::{collections::HashMap, path::Path, sync::Mutex as StdMutex};

use prudent_core::{
    clock::{DecisionTimeError, IntervalClock},
    status_list::StatusListBucketError,
};
use serde::Deserialize;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

use super::*;

const CORPUS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../spec/vectors/status-list/https-refresh",
);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Corpus {
    now_ms: u64,
    sweeps: Vec<Sweep>,
    #[cfg(feature = "agent-nebula")]
    nebula: NebulaFixture,
    #[cfg(not(feature = "agent-nebula"))]
    #[serde(rename = "nebula")]
    _nebula: serde::de::IgnoredAny,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sweep {
    name: String,
    earliest_offset_ms: u64,
    latest_offset_ms: u64,
    responses: [String; 2],
    observed: usize,
    a_current: String,
    b_generation: u64,
    b_expiry_offset_ms: u64,
    a_retained_revocation: bool,
}

#[cfg(feature = "agent-nebula")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NebulaFixture {
    deployment_byte: u8,
    withdrawal_name: String,
    targets: Vec<NebulaTarget>,
}

#[cfg(feature = "agent-nebula")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NebulaTarget {
    subject_byte: u8,
    references: Vec<NebulaReference>,
}

#[cfg(feature = "agent-nebula")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NebulaReference {
    issuer: String,
    url: String,
    bucket: u32,
    index: u32,
}

#[derive(Debug)]
struct FixtureClock(StdMutex<TimeInterval>);

impl IntervalClock for FixtureClock {
    fn checked_interval(&self) -> Result<TimeInterval, DecisionTimeError> {
        Ok(*self.0.lock().unwrap())
    }
}

struct Requests {
    responses: [String; 2],
    contacted: Vec<usize>,
}

fn read(name: &str) -> Vec<u8> {
    std::fs::read(Path::new(CORPUS).join(name)).unwrap()
}

#[tokio::test]
async fn rust_matches_the_shared_https_status_sweeps() {
    let corpus: Corpus = serde_json::from_slice(&read("sweeps.json")).unwrap();
    assert!(!corpus.sweeps.is_empty());
    let hosts = ["a.example", "b.example"];
    let issuers = hosts.map(|host| DidUri::new(format!("did:web:{host}")).unwrap());
    let urls = hosts.map(|host| format!("https://{host}/status/0.cbor"));
    let refs = urls
        .clone()
        .map(|url| StatusListRef::new(url, 0, 0).unwrap());
    let mut wires = HashMap::new();
    for name in [
        "base-a.cose",
        "base-b.cose",
        "revoked-a.cose",
        "next-a.cose",
        "next-b.cose",
    ] {
        let bytes = read(name);
        let signed = Ed25519Envelope::decode(&bytes).unwrap();
        let bucket = StatusListBucket::decode_payload(&signed.payload).unwrap();
        assert_eq!(bucket.encode_payload(), signed.payload, "{name}");
        assert_eq!(signed.encode().unwrap(), bytes, "{name}");
        wires.insert(name, bytes);
    }
    let seeds = [
        SnapshotBucket {
            url: urls[0].clone(),
            envelope_bytes: wires["base-a.cose"].clone(),
        },
        SnapshotBucket {
            url: urls[1].clone(),
            envelope_bytes: wires["base-b.cose"].clone(),
        },
    ];
    let pins = issuers
        .iter()
        .enumerate()
        .map(|(i, issuer)| {
            let (_, keys) = prudent_core::identity::derive_keyset_from_seed([0x91 + i as u8; 32]);
            (issuer.clone(), keys.ed25519.verifying_key())
        })
        .collect();
    let clock = Arc::new(FixtureClock(StdMutex::new(TimeInterval::at(corpus.now_ms))));
    let history = StatusHistory::in_memory(pins);
    let mut provider = HttpsStatusProvider::with_time_source(
        &seeds,
        history,
        DecisionTimeSource::Interval(clock.clone()),
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let cert = rcgen::generate_simple_self_signed(hosts.map(str::to_owned).to_vec()).unwrap();
    let root = Certificate::from_der(cert.cert.der()).unwrap();
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
    )
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    provider.client = client_builder()
        .https_only(true)
        .tls_certs_only([root])
        .resolve(hosts[0], address)
        .resolve(hosts[1], address)
        .build()
        .unwrap();
    let requests = Arc::new(StdMutex::new(Requests {
        responses: Default::default(),
        contacted: Vec::new(),
    }));
    let state = requests.clone();
    let total = corpus.sweeps.len() * hosts.len();
    let server = tokio::spawn(async move {
        for _ in 0..total {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(tcp).await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                assert!(request.len() < 2048);
                request.push(stream.read_u8().await.unwrap());
            }
            let request = std::str::from_utf8(&request).unwrap();
            assert!(request.starts_with("GET /status/0.cbor HTTP/1.1\r\n"));
            let index = request
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find_map(|(key, value)| {
                    key.eq_ignore_ascii_case("host")
                        .then(|| hosts.iter().position(|host| *host == value.trim()))
                        .flatten()
                })
                .expect("configured fixture host");
            let response = {
                let mut requests = state.lock().unwrap();
                requests.contacted.push(index);
                requests.responses[index].clone()
            };
            let head;
            let body;
            match response.as_str() {
                "unavailable" => {
                    head = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned();
                    body = [].as_slice();
                }
                "redirect" => {
                    head = "HTTP/1.1 302 Found\r\nLocation: /not-followed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned();
                    body = [].as_slice();
                }
                "oversized" => {
                    let size = MAX_BUCKET_ENVELOPE_BYTES + 1;
                    head = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{size:x}\r\n");
                    stream.write_all(head.as_bytes()).await.unwrap();
                    let _ = stream.write_all(&vec![0; size]).await;
                    let _ = stream.write_all(b"\r\n0\r\n\r\n").await;
                    continue;
                }
                file => {
                    body = wires[file].as_slice();
                    head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                }
            }
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.write_all(body).await.unwrap();
            stream.shutdown().await.unwrap();
        }
    });

    for sweep in corpus.sweeps {
        let interval = TimeInterval::new(
            corpus.now_ms + sweep.earliest_offset_ms,
            corpus.now_ms + sweep.latest_offset_ms,
        )
        .unwrap();
        *clock.0.lock().unwrap() = interval;
        *requests.lock().unwrap() = Requests {
            responses: sweep.responses.clone(),
            contacted: Vec::new(),
        };
        assert_eq!(
            provider.refresh().await,
            StatusRefreshSummary {
                observed: sweep.observed,
                unavailable: 2 - sweep.observed,
            },
            "{}",
            sweep.name,
        );
        let now = interval.earliest_ms();
        let a = provider.fetch(&issuers[0], &refs[0], now);
        match (a, sweep.a_current.as_str()) {
            (Ok(bucket), expected @ ("clear" | "revoked")) => {
                assert_eq!(
                    bucket.is_revoked(0).unwrap(),
                    expected == "revoked",
                    "{}",
                    sweep.name
                );
            }
            (Err(StatusError::InvalidBucket(StatusListBucketError::Expired { .. })), "expired") => {
            }
            (actual, expected) => panic!("{}: expected {expected}, got {actual:?}", sweep.name),
        }
        let b = provider.fetch(&issuers[1], &refs[1], now).unwrap();
        assert_eq!(b.generation, sweep.b_generation, "{}", sweep.name);
        assert_eq!(
            b.valid_until,
            corpus.now_ms + sweep.b_expiry_offset_ms,
            "{}",
            sweep.name
        );
        let retained = provider
            .retained_withdrawals(&issuers[0], &refs[0], now)
            .unwrap()
            .unwrap();
        assert_eq!(
            retained.has_revocation(0).unwrap(),
            sweep.a_retained_revocation,
            "{}",
            sweep.name
        );
        #[cfg(feature = "agent-nebula")]
        assert_nebula_withdrawal(&provider, clock.clone(), &corpus.nebula, &sweep, interval);
        let mut state = requests.lock().unwrap();
        state.contacted.sort_unstable();
        assert_eq!(state.contacted, [0, 1], "{}", sweep.name);
    }
    server.await.unwrap();
}

#[cfg(feature = "agent-nebula")]
fn assert_nebula_withdrawal(
    provider: &HttpsStatusProvider,
    clock: Arc<FixtureClock>,
    fixture: &NebulaFixture,
    sweep: &Sweep,
    interval: TimeInterval,
) {
    use crate::{
        agents::{
            confirm_recorded_withdrawals,
            nebula::{NebulaAgent, NebulaAgentConfig, NebulaRemovalMarker},
        },
        verifier::{KnownStatusRef, KnownStatusReferences},
    };
    use prudent_core::{clock::DecisionTime, identity::PubkeyThumbprint};

    let targets: Vec<_> = fixture
        .targets
        .iter()
        .map(|target| {
            let references = target
                .references
                .iter()
                .map(|query| KnownStatusRef {
                    issuer: DidUri::new(query.issuer.clone()).unwrap(),
                    reference: StatusListRef::new(query.url.clone(), query.bucket, query.index)
                        .unwrap(),
                })
                .collect();
            (
                PubkeyThumbprint([target.subject_byte; 32]),
                KnownStatusReferences::new(references).unwrap(),
            )
        })
        .collect();
    let withdrawals =
        confirm_recorded_withdrawals(provider, &targets, DecisionTime::from_interval_clock(clock))
            .unwrap();

    let private = tempfile::tempdir().unwrap();
    let agent = NebulaAgent::for_deployment(
        NebulaAgentConfig::new(private.path()),
        [fixture.deployment_byte; 32],
    );
    let markers = agent.apply_confirmed_withdrawals(&withdrawals).unwrap();
    if sweep.a_retained_revocation {
        let expected = NebulaRemovalMarker {
            name: fixture.withdrawal_name.clone(),
            deployment: Some(format!("{:02x}", fixture.deployment_byte).repeat(32)),
            revoked_at_ms: interval.latest_ms(),
        };
        let wire = std::fs::read_to_string(private.path().join(expected.filename())).unwrap();
        let written: NebulaRemovalMarker = serde_saphyr::from_str(&wire).unwrap();
        assert_eq!(written, expected, "{}", sweep.name);
        assert_eq!(markers, [expected], "{}", sweep.name);
    } else {
        assert!(markers.is_empty(), "{}", sweep.name);
    }
    assert_eq!(
        std::fs::read_dir(private.path()).unwrap().count(),
        usize::from(sweep.a_retained_revocation),
        "{}",
        sweep.name,
    );
}
