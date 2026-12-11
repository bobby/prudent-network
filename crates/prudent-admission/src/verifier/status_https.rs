//! Operator-selected HTTPS status buckets with durable signed observations.
use std::collections::HashMap;
use std::sync::{mpsc, Arc};
use std::time::Duration;

use futures_util::StreamExt;
use prudent_core::clock::Clock;
use prudent_core::codec::cose_sign1::Ed25519Envelope;
use prudent_core::credentials::{DidUri, StatusListRef};
use reqwest::{Client, Url};
use tokio::runtime::Handle;
use tokio::sync::Semaphore;

use super::{
    KnownStatusCeiling, KnownStatusReferences, SnapshotBucket, StatusBucketProvider, StatusError,
    StatusHistory, StatusRollback, MAX_BUCKET_ENVELOPE_BYTES, MAX_SNAPSHOT_BUCKETS,
    MAX_SNAPSHOT_BUCKET_URL_LEN,
};
use prudent_core::status_list::StatusListBucket;

const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_CONCURRENT_FETCHES: usize = 16;

/// Exact configured URLs are eligible for HTTP requests. The transport does not
/// grant authority. Every received object must pass the history's signature,
/// freshness, issuer and reference checks before it can be returned.
pub struct HttpsStatusProvider {
    urls: HashMap<String, Url>,
    client: Client,
    runtime: Handle,
    permits: Arc<Semaphore>,
    history: StatusHistory,
    clock: Arc<dyn Clock>,
}

impl HttpsStatusProvider {
    pub fn new(
        seeds: &[SnapshotBucket],
        history: StatusHistory,
        clock: Arc<dyn Clock>,
        runtime: Handle,
    ) -> Result<Self, StatusError> {
        if seeds.is_empty() || seeds.len() > MAX_SNAPSHOT_BUCKETS {
            return Err(transport("invalid configured status bucket count"));
        }
        let mut urls = HashMap::with_capacity(seeds.len());
        for seed in seeds {
            if seed.url.len() > MAX_SNAPSHOT_BUCKET_URL_LEN {
                return Err(transport("configured status URL exceeds size limit"));
            }
            let url = Url::parse(&seed.url).map_err(|_| transport("invalid configured URL"))?;
            if url.scheme() != "https"
                || !url.has_host()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
                || url.as_str() != seed.url
            {
                return Err(transport(
                    "status URL must be canonical HTTPS without credentials, query or fragment",
                ));
            }
            if urls.insert(seed.url.clone(), url).is_some() {
                return Err(transport("duplicate configured status URL"));
            }
        }
        let client = client_builder()
            .https_only(true)
            .build()
            .map_err(|_| transport("status client construction failed"))?;
        Ok(Self {
            urls,
            client,
            runtime,
            permits: Arc::new(Semaphore::new(MAX_CONCURRENT_FETCHES)),
            history,
            clock,
        })
    }
}

impl StatusBucketProvider for HttpsStatusProvider {
    fn check_known(
        &self,
        references: &KnownStatusReferences,
        now_ms: u64,
    ) -> Result<KnownStatusCeiling, StatusError> {
        self.history.check_known(references, now_ms)
    }

    /// Call from the blocking verifier or poller boundary. HTTP work runs on
    /// the supplied runtime, with an outer wait bound if it cannot make progress.
    fn fetch(
        &self,
        issuer: &DidUri,
        reference: &StatusListRef,
        now_ms: u64,
    ) -> Result<StatusListBucket, StatusError> {
        let url = self
            .urls
            .get(&reference.bucket_url)
            .ok_or_else(|| transport("status URL is not configured"))?
            .clone();
        let permit = self
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| transport("status fetch concurrency limit"))?;
        let client = self.client.clone();
        let (result_tx, result_rx) = mpsc::sync_channel(1);
        let request = self.runtime.spawn(async move {
            let _permit = permit;
            let _ = result_tx.send(fetch_envelope(client, url).await);
        });
        let envelope = match result_rx.recv_timeout(FETCH_TIMEOUT) {
            Ok(result) => result?,
            Err(_) => {
                request.abort();
                return Err(transport("status fetch did not complete"));
            }
        };
        let observed_at = self.clock.now_ms();
        if observed_at < now_ms {
            return Err(StatusError::Rollback(StatusRollback::ObservationTime));
        }
        self.history
            .check_and_observe(envelope, issuer, reference, observed_at)
    }
}

fn client_builder() -> reqwest::ClientBuilder {
    Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(FETCH_TIMEOUT)
}

async fn fetch_envelope(client: Client, url: Url) -> Result<Ed25519Envelope, StatusError> {
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|_| transport("status HTTP request failed"))?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(transport("status HTTP response was not OK"));
    }
    if response
        .content_length()
        .is_some_and(|size| size > MAX_BUCKET_ENVELOPE_BYTES as u64)
    {
        return Err(transport("status response exceeds size limit"));
    }
    let mut stream = response.bytes_stream();
    let mut body = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| transport("status response read failed"))?;
        if chunk.len() > MAX_BUCKET_ENVELOPE_BYTES - body.len() {
            return Err(transport("status response exceeds size limit"));
        }
        body.extend_from_slice(&chunk);
    }
    Ed25519Envelope::decode(&body).map_err(|_| transport("invalid status response envelope"))
}

fn transport(reason: &str) -> StatusError {
    StatusError::Transport(reason.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use prudent_core::{clock::FixedClock, codec::CosePurpose};
    use std::io::Write;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    const NOW: u64 = 1_750_000_000_000;
    const CANONICAL_URL: &str = "https://status.example/bucket";

    fn signed_bucket(url: &str, issuer: &DidUri, key: &SigningKey, generation: u64) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder
            .write_all(&[if generation > 0 { 0x80 } else { 0 }])
            .unwrap();
        let bucket = StatusListBucket {
            bucket: 0,
            bucket_url: url.into(),
            issuer_did: issuer.clone(),
            size: 8,
            frozen: false,
            issued_at: NOW,
            valid_until: NOW + 100,
            generation,
            bitstring: encoder.finish().unwrap(),
        };
        Ed25519Envelope::sign(bucket.encode_payload(), CosePurpose::StatusBucket, key)
            .unwrap()
            .encode()
            .unwrap()
    }

    #[tokio::test]
    async fn only_exact_canonical_https_urls_can_be_configured() {
        let runtime = Handle::current();
        let clock = Arc::new(FixedClock::new(NOW));
        for url in [
            "http://127.0.0.1/bucket",
            "https://user@status.example/bucket",
            "https://status.example/bucket?private=value",
            "https://status.example/bucket#fragment",
            "https://STATUS.example/bucket",
            "https://status.example/a/../bucket",
        ] {
            let seed = SnapshotBucket {
                url: url.into(),
                envelope_bytes: vec![],
            };
            assert!(
                HttpsStatusProvider::new(
                    &[seed],
                    StatusHistory::in_memory(HashMap::new()),
                    clock.clone(),
                    runtime.clone(),
                )
                .is_err(),
                "{url}"
            );
        }
        let provider = HttpsStatusProvider::new(
            &[SnapshotBucket {
                url: CANONICAL_URL.into(),
                envelope_bytes: vec![],
            }],
            StatusHistory::in_memory(HashMap::new()),
            clock,
            runtime,
        )
        .unwrap();
        let issuer = DidUri::new("did:web:site.example").unwrap();
        let unconfigured = StatusListRef::new("https://status.example/other", 0, 0).unwrap();
        assert!(matches!(
            provider.fetch(&issuer, &unconfigured, NOW),
            Err(StatusError::Transport(reason)) if reason == "status URL is not configured"
        ));
    }

    #[tokio::test]
    async fn refresh_bounds_and_authenticates_before_committing_history() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap();
        let url = format!("https://{host}/bucket");
        let test_cert = rcgen::generate_simple_self_signed(vec![host.ip().to_string()]).unwrap();
        let test_root = reqwest::Certificate::from_der(test_cert.cert.der()).unwrap();
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![test_cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(test_cert.signing_key.serialize_der())
                .into(),
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let issuer = DidUri::new("did:web:site.example").unwrap();
        let key = SigningKey::from_bytes(&[7; 32]);
        let wrong_key = SigningKey::from_bytes(&[8; 32]);
        let clock = Arc::new(FixedClock::new(NOW));
        let initial = signed_bucket(&url, &issuer, &key, 0);
        let revoked = signed_bucket(&url, &issuer, &key, 1);
        let wrong = signed_bucket(&url, &issuer, &wrong_key, 1);
        let server_clock = clock.clone();
        let server = tokio::spawn(async move {
            for (step, body) in [
                initial.clone(),
                wrong,
                revoked,
                initial.clone(),
                vec![],
                vec![],
                vec![0; MAX_BUCKET_ENVELOPE_BYTES + 1],
                initial,
            ]
            .into_iter()
            .enumerate()
            {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut stream = acceptor.accept(tcp).await.unwrap();
                let mut request = vec![];
                while !request.ends_with(b"\r\n\r\n") {
                    assert!(request.len() < 2048);
                    request.push(stream.read_u8().await.unwrap());
                }
                assert!(request.starts_with(b"GET /bucket HTTP/1.1"));
                let head = match step {
                    4 => format!("HTTP/1.1 302 Found\r\nLocation: https://{host}/unexpected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
                    5 => format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", MAX_BUCKET_ENVELOPE_BYTES + 1),
                    6 => format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n", body.len()),
                    _ => format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()),
                };
                if step == 7 {
                    server_clock.set(NOW + 100);
                }
                stream.write_all(head.as_bytes()).await.unwrap();
                if step == 6 {
                    // The client may close while the oversized chunk is in flight.
                    let _ = stream.write_all(&body).await;
                    let _ = stream.write_all(b"\r\n0\r\n\r\n").await;
                    continue;
                }
                stream.write_all(&body).await.unwrap();
                stream.shutdown().await.unwrap();
            }
        });
        let mut provider = HttpsStatusProvider::new(
            &[SnapshotBucket {
                url: url.clone(),
                envelope_bytes: vec![],
            }],
            StatusHistory::in_memory(HashMap::from([(issuer.clone(), key.verifying_key())])),
            clock,
            Handle::current(),
        )
        .unwrap();
        provider.client = client_builder()
            .https_only(true)
            .tls_certs_only([test_root])
            .build()
            .unwrap();
        let reference = StatusListRef::new(url, 0, 0).unwrap();
        tokio::task::spawn_blocking(move || {
            assert_eq!(provider.fetch(&issuer, &reference, NOW).unwrap().generation, 0);
            assert!(matches!(provider.fetch(&issuer, &reference, NOW), Err(StatusError::SignatureRejected(_))));
            assert!(provider.fetch(&issuer, &reference, NOW).unwrap().decompress().unwrap().is_revoked(0).unwrap());
            assert!(matches!(provider.fetch(&issuer, &reference, NOW), Err(StatusError::Rollback(StatusRollback::Generation))));
            assert!(matches!(provider.fetch(&issuer, &reference, NOW), Err(StatusError::Transport(reason)) if reason == "status HTTP response was not OK"));
            assert!(matches!(provider.fetch(&issuer, &reference, NOW), Err(StatusError::Transport(reason)) if reason == "status response exceeds size limit"));
            assert!(matches!(provider.fetch(&issuer, &reference, NOW), Err(StatusError::Transport(reason)) if reason == "status response exceeds size limit"));
            assert!(matches!(provider.fetch(&issuer, &reference, NOW), Err(StatusError::InvalidBucket(_))));
        }).await.unwrap();
        server.await.unwrap();
    }
}
