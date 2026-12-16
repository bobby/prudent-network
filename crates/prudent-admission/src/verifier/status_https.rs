//! Refresh the configured signed status catalogue independently of admission.
use std::collections::BTreeMap;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use std::time::Duration;

use futures_util::{stream, StreamExt};
use prudent_core::clock::{Clock, DecisionTimeSource, TimeInterval};
use prudent_core::codec::cose_sign1::Ed25519Envelope;
use prudent_core::credentials::{DidUri, StatusListRef};
use prudent_core::status_list::StatusListBucket;
use reqwest::{Certificate, Client, Url};
use tokio::sync::Mutex;

use super::{
    known_status::KnownStatusRef, KnownStatusCeiling, KnownStatusReferences, SnapshotBucket,
    StatusBucketProvider, StatusError, StatusHistory, StatusRollback, WithdrawalEvidence,
    MAX_BUCKET_ENVELOPE_BYTES, MAX_SNAPSHOT_BUCKETS, MAX_SNAPSHOT_BUCKET_URL_LEN,
};

const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_CONCURRENT_FETCHES: usize = 16;

#[derive(Clone)]
struct CatalogueEntry {
    url: Url,
    expected: KnownStatusRef,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct StatusRefreshSummary {
    pub observed: usize,
    pub unavailable: usize,
}

/// Authenticated bucket publications accepted during one catalogue sweep.
pub struct ObservedStatusBuckets(BTreeMap<String, (DidUri, u32)>);

impl ObservedStatusBuckets {
    /// Each authority dependency must have an accepted observation for its
    /// exact issuer, URL, and bucket. The verifier checks each slot separately.
    pub fn covers(&self, references: &KnownStatusReferences) -> bool {
        references.as_slice().iter().all(|item| {
            self.0
                .get(&item.reference.bucket_url)
                .is_some_and(|(issuer, bucket)| {
                    issuer == &item.issuer && *bucket == item.reference.bucket
                })
        })
    }
}

/// The configured catalogue is the only input to HTTPS refresh. Admission and
/// polling read locally authenticated observations through the provider trait.
pub struct HttpsStatusProvider {
    catalogue: BTreeMap<String, CatalogueEntry>,
    client: Client,
    refresh_lock: Mutex<()>,
    history: StatusHistory,
    clock: DecisionTimeSource,
    observed_time: Arc<AtomicU64>,
    retain_uncatalogued_denials: bool,
}

impl HttpsStatusProvider {
    pub fn new(
        seeds: &[SnapshotBucket],
        history: StatusHistory,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, StatusError> {
        Self::with_time_source(seeds, history, DecisionTimeSource::Point(clock))
    }

    /// Use only the supplied TLS root for catalogue requests.
    pub fn new_with_tls_root(
        seeds: &[SnapshotBucket],
        history: StatusHistory,
        clock: Arc<dyn Clock>,
        root: Certificate,
    ) -> Result<Self, StatusError> {
        Self::for_catalogue(seeds, history, DecisionTimeSource::Point(clock), Some(root))
    }

    /// Refresh the configured catalogue under the same time source as admission.
    pub fn with_time_source(
        seeds: &[SnapshotBucket],
        history: StatusHistory,
        time: DecisionTimeSource,
    ) -> Result<Self, StatusError> {
        Self::for_catalogue(seeds, history, time, None)
    }

    /// Refresh one operator-configured bucket under the issuer's history pin.
    /// The reference selects the bucket, while later callers select its slots.
    #[cfg(feature = "durable-status")]
    pub fn for_pinned_bucket(
        issuer: DidUri,
        mut reference: StatusListRef,
        history: StatusHistory,
        clock: DecisionTimeSource,
        root: Certificate,
    ) -> Result<Self, StatusError> {
        if history.pinned_signing_key(&issuer).is_none() {
            return Err(transport("configured status issuer has no signing pin"));
        }
        let url = catalogue_url(&reference.bucket_url)?;
        let key = reference.bucket_url.clone();
        reference.bucket_index = 0;
        let entry = CatalogueEntry {
            url,
            expected: KnownStatusRef { issuer, reference },
        };
        Self::with_catalogue(
            BTreeMap::from([(key, entry)]),
            history,
            clock,
            false,
            Some(root),
        )
    }

    fn for_catalogue(
        seeds: &[SnapshotBucket],
        history: StatusHistory,
        clock: DecisionTimeSource,
        root: Option<Certificate>,
    ) -> Result<Self, StatusError> {
        check_catalogue_size(seeds)?;
        let mut catalogue = BTreeMap::new();
        for seed in seeds {
            let entry = parse_catalogue_entry(seed, &history)?;
            if catalogue.insert(seed.url.clone(), entry).is_some() {
                return Err(transport("duplicate configured status URL"));
            }
        }
        Self::with_catalogue(catalogue, history, clock, false, root)
    }

    /// Build a provider for negative-only reconciliation of previously verified
    /// references. Invalid entries and every occurrence of a duplicate URL are
    /// excluded from network refresh. Retained denials remain exact-history
    /// lookups even when a reference is no longer refreshable.
    pub fn for_withdrawal_reconciliation(
        seeds: &[SnapshotBucket],
        history: StatusHistory,
        clock: DecisionTimeSource,
    ) -> Result<(Self, usize), StatusError> {
        check_catalogue_size(seeds)?;
        let mut occurrences = BTreeMap::new();
        for seed in seeds {
            *occurrences.entry(seed.url.as_str()).or_insert(0) += 1;
        }
        let mut catalogue = BTreeMap::new();
        for seed in seeds {
            if occurrences[seed.url.as_str()] != 1 {
                continue;
            }
            if let Ok(entry) = parse_catalogue_entry(seed, &history) {
                catalogue.insert(seed.url.clone(), entry);
            }
        }
        let rejected = seeds.len() - catalogue.len();
        Ok((
            Self::with_catalogue(catalogue, history, clock, true, None)?,
            rejected,
        ))
    }

    fn with_catalogue(
        catalogue: BTreeMap<String, CatalogueEntry>,
        history: StatusHistory,
        clock: DecisionTimeSource,
        retain_uncatalogued_denials: bool,
        root: Option<Certificate>,
    ) -> Result<Self, StatusError> {
        let builder = client_builder().https_only(true);
        let builder = match root {
            Some(root) => builder.tls_certs_only([root]),
            None => builder,
        };
        let client = builder
            .build()
            .map_err(|_| transport("status client construction failed"))?;
        Ok(Self {
            catalogue,
            client,
            refresh_lock: Mutex::new(()),
            history,
            clock,
            observed_time: Arc::new(AtomicU64::new(0)),
            retain_uncatalogued_denials,
        })
    }

    /// Sweep the complete configured catalogue with a fixed concurrency bound.
    /// A rejected response leaves that bucket's previous signed state intact.
    pub async fn refresh(&self) -> StatusRefreshSummary {
        self.sweep(|_| {}).await
    }

    /// Admit from a live sweep only when the decision's own dependencies
    /// were observed. Keep observations private to that local decision.
    pub async fn refresh_observed_buckets(&self) -> ObservedStatusBuckets {
        let mut observed = BTreeMap::new();
        self.sweep(|item| {
            observed.insert(
                item.reference.bucket_url,
                (item.issuer, item.reference.bucket),
            );
        })
        .await;
        ObservedStatusBuckets(observed)
    }

    async fn sweep(&self, mut observe: impl FnMut(KnownStatusRef)) -> StatusRefreshSummary {
        let _sweep = self.refresh_lock.lock().await;
        let entries: Vec<_> = self.catalogue.values().cloned().collect();
        let mut attempts = stream::iter(entries)
            .map(|entry| async move {
                let result = self.fetch_entry(&entry).await;
                (entry, result)
            })
            .buffer_unordered(MAX_CONCURRENT_FETCHES);
        let mut summary = StatusRefreshSummary::default();
        while let Some((entry, result)) = attempts.next().await {
            let result = match result {
                Ok((envelope, started_at)) => {
                    self.observe_entry(&entry, envelope, started_at).await
                }
                Err(error) => Err(error),
            };
            if result.is_ok() {
                summary.observed += 1;
                observe(entry.expected);
            } else {
                // Detailed errors can contain bucket URLs and issuer identities.
                // Report failure through the aggregate summary.
                summary.unavailable += 1;
            }
        }
        summary
    }

    async fn fetch_entry(
        &self,
        entry: &CatalogueEntry,
    ) -> Result<(Ed25519Envelope, u64), StatusError> {
        let started_at = local_time(&self.clock, &self.observed_time, 0)?.earliest_ms();
        let envelope = fetch_envelope(self.client.clone(), entry.url.clone()).await?;
        Ok((envelope, started_at))
    }

    async fn observe_entry(
        &self,
        entry: &CatalogueEntry,
        envelope: Ed25519Envelope,
        started_at: u64,
    ) -> Result<StatusListBucket, StatusError> {
        let history = self.history.clone();
        let expected = entry.expected.clone();
        let clock = self.clock.clone();
        let floor = self.observed_time.clone();
        tokio::task::spawn_blocking(move || {
            let observed_at = local_time(&clock, &floor, started_at)?;
            history.check_and_observe_interval(
                envelope,
                &expected.issuer,
                &expected.reference,
                observed_at,
            )
        })
        .await
        .map_err(|_| StatusError::HistoryUnavailable)?
    }

    fn require_configured_identity(
        &self,
        issuer: &DidUri,
        reference: &StatusListRef,
    ) -> Result<(), StatusError> {
        let entry = self
            .catalogue
            .get(&reference.bucket_url)
            .ok_or_else(|| transport("status URL is not configured"))?;
        if issuer != &entry.expected.issuer {
            return Err(StatusError::IssuerMismatch {
                expected: entry.expected.issuer.clone(),
                actual: issuer.clone(),
            });
        }
        if reference.bucket != entry.expected.reference.bucket {
            return Err(StatusError::BucketMismatch {
                expected: entry.expected.reference.bucket,
                actual: reference.bucket,
            });
        }
        Ok(())
    }
}

fn check_catalogue_size(seeds: &[SnapshotBucket]) -> Result<(), StatusError> {
    if seeds.is_empty() || seeds.len() > MAX_SNAPSHOT_BUCKETS {
        return Err(transport("invalid configured status bucket count"));
    }
    Ok(())
}

fn parse_catalogue_entry(
    seed: &SnapshotBucket,
    history: &StatusHistory,
) -> Result<CatalogueEntry, StatusError> {
    let url = catalogue_url(&seed.url)?;
    if seed.envelope_bytes.len() > MAX_BUCKET_ENVELOPE_BYTES {
        return Err(transport("configured status envelope exceeds size limit"));
    }
    let envelope = Ed25519Envelope::decode(&seed.envelope_bytes)
        .map_err(|_| transport("invalid configured status envelope"))?;
    let expected = history.catalogue_entry(envelope, &seed.url)?;
    Ok(CatalogueEntry { url, expected })
}

fn catalogue_url(value: &str) -> Result<Url, StatusError> {
    if value.len() > MAX_SNAPSHOT_BUCKET_URL_LEN {
        return Err(transport("configured status URL exceeds size limit"));
    }
    let url = Url::parse(value).map_err(|_| transport("invalid configured URL"))?;
    if url.scheme() != "https"
        || !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.as_str() != value
    {
        return Err(transport(
            "status URL must be canonical HTTPS without credentials, query or fragment",
        ));
    }
    Ok(url)
}

impl StatusBucketProvider for HttpsStatusProvider {
    #[cfg(feature = "durable-status")]
    fn pinned_signing_key(&self, issuer: &DidUri) -> Option<[u8; 32]> {
        self.history.pinned_signing_key(issuer)
    }

    fn retained_withdrawals(
        &self,
        issuer: &DidUri,
        reference: &StatusListRef,
        now_ms: u64,
    ) -> Result<Option<WithdrawalEvidence>, StatusError> {
        if !self.retain_uncatalogued_denials {
            self.require_configured_identity(issuer, reference)?;
        }
        let now = local_time(&self.clock, &self.observed_time, now_ms)?;
        self.history
            .retained_withdrawals(issuer, reference, now.earliest_ms())
            .map(Some)
    }

    fn check_known(
        &self,
        references: &KnownStatusReferences,
        now_ms: u64,
    ) -> Result<KnownStatusCeiling, StatusError> {
        if self.retain_uncatalogued_denials {
            return Err(transport(
                "withdrawal reconciliation cannot authorize admission",
            ));
        }
        let now = local_time(&self.clock, &self.observed_time, now_ms)?;
        self.history.check_known(references, now.earliest_ms())
    }

    fn fetch_retained_at_interval(
        &self,
        issuer: &DidUri,
        reference: &StatusListRef,
        now: TimeInterval,
    ) -> Result<StatusListBucket, StatusError> {
        self.require_configured_identity(issuer, reference)?;
        let observed = local_time(&self.clock, &self.observed_time, now.earliest_ms())?;
        let interval =
            TimeInterval::new(now.earliest_ms(), now.latest_ms().max(observed.latest_ms()))?;
        self.history.read_current(issuer, reference, interval)
    }

    fn fetch(
        &self,
        issuer: &DidUri,
        reference: &StatusListRef,
        now_ms: u64,
    ) -> Result<StatusListBucket, StatusError> {
        self.require_configured_identity(issuer, reference)?;
        let now = local_time(&self.clock, &self.observed_time, now_ms)?;
        self.history.read_current(issuer, reference, now)
    }
}

// Observe time across operations without making a durable write for each
// member request. The durable history checks its committed floor separately.
fn local_time(
    clock: &DecisionTimeSource,
    floor: &AtomicU64,
    minimum: u64,
) -> Result<TimeInterval, StatusError> {
    let now = clock.sample()?;
    let earliest = now.earliest_ms();
    let previous = floor.fetch_max(earliest, Ordering::SeqCst);
    if earliest < minimum.max(previous) {
        return Err(StatusError::Rollback(StatusRollback::ObservationTime));
    }
    Ok(now)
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
    use std::{collections::HashMap, io::Write};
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
                )
                .is_err(),
                "{url}"
            );
        }
        let issuer = DidUri::new("did:web:site.example").unwrap();
        let key = SigningKey::from_bytes(&[7; 32]);
        let provider = HttpsStatusProvider::new(
            &[SnapshotBucket {
                url: CANONICAL_URL.into(),
                envelope_bytes: signed_bucket(CANONICAL_URL, &issuer, &key, 0),
            }],
            StatusHistory::in_memory(HashMap::from([(issuer.clone(), key.verifying_key())])),
            clock,
        )
        .unwrap();
        let unconfigured = StatusListRef::new("https://status.example/other", 0, 0).unwrap();
        assert!(matches!(
            provider.fetch(&issuer, &unconfigured, NOW),
            Err(StatusError::Transport(reason)) if reason == "status URL is not configured"
        ));
    }

    #[test]
    fn withdrawal_catalogue_excludes_both_duplicates_and_retains_exact_denials() {
        let issuer = DidUri::new("did:web:site.example").unwrap();
        let key = SigningKey::from_bytes(&[7; 32]);
        let reference = StatusListRef::new(CANONICAL_URL, 0, 0).unwrap();
        let history =
            StatusHistory::in_memory(HashMap::from([(issuer.clone(), key.verifying_key())]));
        let revoked = signed_bucket(CANONICAL_URL, &issuer, &key, 1);
        history
            .check_and_observe_interval(
                Ed25519Envelope::decode(&revoked).unwrap(),
                &issuer,
                &reference,
                TimeInterval::at(NOW),
            )
            .unwrap();
        let valid = "https://status.example/healthy";
        let seeds = [
            SnapshotBucket {
                url: CANONICAL_URL.into(),
                envelope_bytes: revoked,
            },
            SnapshotBucket {
                url: CANONICAL_URL.into(),
                envelope_bytes: vec![0xff],
            },
            SnapshotBucket {
                url: valid.into(),
                envelope_bytes: signed_bucket(valid, &issuer, &key, 0),
            },
        ];
        let time = Arc::new(FixedClock::new(NOW));
        assert!(HttpsStatusProvider::new(&seeds, history.clone(), time.clone()).is_err());
        let (provider, rejected) = HttpsStatusProvider::for_withdrawal_reconciliation(
            &seeds,
            history,
            DecisionTimeSource::Point(time),
        )
        .unwrap();
        assert_eq!(rejected, 2);
        assert_eq!(
            provider
                .catalogue
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            [valid]
        );
        assert!(provider.fetch(&issuer, &reference, NOW).is_err());
        assert!(provider
            .retained_withdrawals(&issuer, &reference, NOW)
            .unwrap()
            .unwrap()
            .has_revocation(0)
            .unwrap());
        let wrong = StatusListRef::new(CANONICAL_URL, 1, 0).unwrap();
        assert!(provider.retained_withdrawals(&issuer, &wrong, NOW).is_err());
    }

    async fn refresh_one(
        provider: &HttpsStatusProvider,
        entry: &CatalogueEntry,
    ) -> Result<StatusListBucket, StatusError> {
        let (envelope, started_at) = provider.fetch_entry(entry).await?;
        provider.observe_entry(entry, envelope, started_at).await
    }

    #[tokio::test]
    async fn refresh_bounds_and_authenticates_before_committing_history() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap();
        let url = format!("https://{host}/bucket");
        let healthy_url = format!("https://{host}/healthy");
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
        let healthy = signed_bucket(&healthy_url, &issuer, &key, 0);
        let server_clock = clock.clone();
        let server = tokio::spawn(async move {
            let mut main = [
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
            .peekable();
            let mut healthy_requests = 0;
            while main.peek().is_some() || healthy_requests < 2 {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut stream = acceptor.accept(tcp).await.unwrap();
                let mut request = vec![];
                while !request.ends_with(b"\r\n\r\n") {
                    assert!(request.len() < 2048);
                    request.push(stream.read_u8().await.unwrap());
                }
                if request.starts_with(b"GET /healthy HTTP/1.1") {
                    healthy_requests += 1;
                    let (status, body) = match healthy_requests {
                        1 => ("200 OK", healthy.as_slice()),
                        2 => ("503 Service Unavailable", b"".as_slice()),
                        _ => panic!("unexpected refresh of the healthy bucket"),
                    };
                    let head = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len(),
                    );
                    stream.write_all(head.as_bytes()).await.unwrap();
                    stream.write_all(body).await.unwrap();
                    stream.shutdown().await.unwrap();
                    continue;
                }
                assert!(request.starts_with(b"GET /bucket HTTP/1.1"));
                let (step, body) = main.next().unwrap();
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
        let provider = HttpsStatusProvider::new_with_tls_root(
            &[
                SnapshotBucket {
                    url: url.clone(),
                    envelope_bytes: signed_bucket(&url, &issuer, &key, 0),
                },
                SnapshotBucket {
                    url: healthy_url.clone(),
                    envelope_bytes: signed_bucket(&healthy_url, &issuer, &key, 0),
                },
            ],
            StatusHistory::in_memory(HashMap::from([(issuer.clone(), key.verifying_key())])),
            clock.clone(),
            test_root,
        )
        .unwrap();
        let reference = StatusListRef::new(url, 0, 0).unwrap();
        let healthy_ref = StatusListRef::new(healthy_url, 0, 0).unwrap();
        let entry = provider.catalogue.get(&reference.bucket_url).unwrap();
        assert!(matches!(
            provider.fetch(&issuer, &reference, NOW),
            Err(StatusError::MissingObservation(_))
        ));
        assert_eq!(
            provider.refresh().await,
            StatusRefreshSummary {
                observed: 2,
                unavailable: 0
            }
        );
        assert_eq!(
            provider.fetch(&issuer, &reference, NOW).unwrap().generation,
            0
        );
        assert!(matches!(
            refresh_one(&provider, entry).await,
            Err(StatusError::SignatureRejected(_))
        ));
        assert_eq!(
            provider.fetch(&issuer, &reference, NOW).unwrap().generation,
            0
        );
        let observed = provider.refresh_observed_buckets().await;
        let required = KnownStatusRef {
            issuer: issuer.clone(),
            reference: reference.clone(),
        };
        let unavailable = KnownStatusRef {
            issuer: issuer.clone(),
            reference: healthy_ref.clone(),
        };
        let other_issuer = KnownStatusRef {
            issuer: DidUri::new("did:web:other.example").unwrap(),
            reference: reference.clone(),
        };
        let other_bucket = KnownStatusRef {
            issuer: issuer.clone(),
            reference: StatusListRef::new(&reference.bucket_url, 1, 0).unwrap(),
        };
        for missing in [unavailable, other_issuer, other_bucket] {
            let both = KnownStatusReferences::new(vec![required.clone(), missing]).unwrap();
            assert!(!observed.covers(&both));
        }
        let only_required = KnownStatusReferences::new(vec![required]).unwrap();
        assert!(observed.covers(&only_required));
        let retained_healthy = provider.fetch(&issuer, &healthy_ref, NOW).unwrap();
        assert_eq!(retained_healthy.generation, 0);
        assert_eq!(retained_healthy.valid_until, NOW + 100);
        assert!(provider
            .fetch_retained_at_interval(&issuer, &reference, TimeInterval::at(NOW))
            .unwrap()
            .decompress()
            .unwrap()
            .is_revoked(0)
            .unwrap());
        assert!(matches!(
            provider.fetch_retained_at_interval(
                &issuer,
                &reference,
                TimeInterval::new(NOW, NOW + 100).unwrap(),
            ),
            Err(StatusError::InvalidBucket(_))
        ));
        assert!(matches!(
            refresh_one(&provider, entry).await,
            Err(StatusError::Rollback(StatusRollback::Generation))
        ));
        assert!(
            matches!(refresh_one(&provider, entry).await, Err(StatusError::Transport(reason)) if reason == "status HTTP response was not OK")
        );
        assert!(
            matches!(refresh_one(&provider, entry).await, Err(StatusError::Transport(reason)) if reason == "status response exceeds size limit")
        );
        assert!(
            matches!(refresh_one(&provider, entry).await, Err(StatusError::Transport(reason)) if reason == "status response exceeds size limit")
        );
        assert!(matches!(
            refresh_one(&provider, entry).await,
            Err(StatusError::InvalidBucket(_))
        ));
        assert!(matches!(
            provider.fetch(&issuer, &reference, NOW + 100),
            Err(StatusError::InvalidBucket(_))
        ));
        let retained = provider
            .retained_withdrawals(&issuer, &reference, NOW + 100)
            .unwrap()
            .unwrap();
        assert!(retained.has_revocation(0).unwrap());
        assert!(!retained.has_revocation(1).unwrap());
        let wrong_bucket = StatusListRef::new(reference.bucket_url.clone(), 1, 0).unwrap();
        assert!(matches!(
            provider.retained_withdrawals(&issuer, &wrong_bucket, NOW + 100),
            Err(StatusError::BucketMismatch { .. })
        ));

        // After observing expiry, an in-process rollback inside the signed
        // window cannot restore authority.
        clock.set(NOW + 50);
        assert!(matches!(
            provider.fetch(&issuer, &reference, NOW + 50),
            Err(StatusError::Rollback(StatusRollback::ObservationTime))
        ));
        server.await.unwrap();
    }
}

#[cfg(test)]
#[path = "status_https_vectors.rs"]
mod vectors;
