//! HTTPS fetch + caching for did:web DID Documents.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lru::LruCache;
use prudent_core::credentials::MAX_DID_URI_LEN;
use reqwest::{Client, ClientBuilder};
use thiserror::Error;

use super::document::{DidDocument, DidParseError, MAX_DID_DOCUMENT_BYTES};

/// Default HTTP fetch timeout (5 seconds per the plan).
pub const DEFAULT_FETCH_TIMEOUT: Duration = Duration::from_secs(5);
/// Default LRU cache capacity. 256 entries fits a federation of
/// dozens of Sites with extra room.
pub const DEFAULT_CACHE_CAPACITY: usize = 256;
/// Nominal TTL: 24 hours (`ADMISSION.md §5.2`).
pub const NOMINAL_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// Disaster-Mode TTL: 30 days (`ADMISSION.md §5.2`, §8.4).
pub const DISASTER_TTL: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Errors returned by [`DidResolver::resolve`].
#[derive(Debug, Error)]
pub enum ResolverError {
    /// The DID URI couldn't be mapped to an HTTPS URL — typically
    /// because it's not a `did:web:` URI or the host portion is
    /// malformed.
    #[error("unsupported or malformed DID URI: {0}")]
    UnsupportedDid(String),

    /// HTTPS request failed (network error, TLS error, non-200
    /// status, timeout).
    #[error("HTTPS fetch failed: {0}")]
    Http(String),

    /// A transfer timed out or the service temporarily could not serve it.
    #[error("HTTPS discovery publication is temporarily unavailable")]
    PublicationUnavailable,

    /// Document body exceeded the L7 size cap before parsing started.
    /// Caught by the fetch layer to avoid spending parse cycles on
    /// adversarial inputs.
    #[error("HTTPS response body exceeds its size limit")]
    BodyTooLarge,

    /// DID Document parse failed.
    #[error("document parse failed: {0}")]
    Parse(#[from] DidParseError),

    /// The fetched document claims a different identity.
    #[error("DID Document id does not match the requested DID")]
    DocumentIdMismatch,
}

/// Cache entry holding the parsed document + the raw bytes (needed
/// for `did.json.sig` validation) + the fetch timestamp.
#[derive(Clone, Debug)]
struct CachedDocument {
    document: DidDocument,
    body: Vec<u8>,
    fetched_at: Instant,
}

/// Combined return from [`DidResolver::resolve_with_body`]: the parsed
/// document alongside the raw bytes the document parsed from. Callers
/// that need to validate `did.json.sig` should use this rather than
/// the two-step `resolve` + `cached_body` dance, which is racy against
/// LRU eviction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedDocument {
    /// Parsed DID Document.
    pub document: DidDocument,
    /// Exact JSON bytes. Offline verification also requires the provisioned
    /// revision digest and a companion signed by the current Site root.
    pub body: Vec<u8>,
}

/// `did:web` resolver with HTTPS fetching and LRU caching.
///
/// Construct with [`DidResolver::new`]; resolve URIs via
/// [`DidResolver::resolve`]; introspect the cache via
/// [`DidResolver::cache_stats`] for L11 visibility.
#[derive(Clone, Debug)]
pub struct DidResolver {
    client: Client,
    cache: Arc<Mutex<LruCache<String, CachedDocument>>>,
    ttl: Duration,
}

/// Cache observability counters (L11).
#[derive(Clone, Copy, Debug, Default)]
pub struct CacheStats {
    pub entries: usize,
    pub capacity: usize,
}

impl DidResolver {
    /// Construct with default timeout (5s), default cache capacity
    /// (256 entries), and nominal TTL (24h).
    pub fn new() -> Result<Self, ResolverError> {
        Self::with_config(DEFAULT_FETCH_TIMEOUT, DEFAULT_CACHE_CAPACITY, NOMINAL_TTL)
    }

    /// Construct with custom timeout / capacity / TTL. Passing
    /// `DISASTER_TTL` switches to the 30-day partition-tolerant
    /// cache window.
    pub fn with_config(
        timeout: Duration,
        capacity: usize,
        ttl: Duration,
    ) -> Result<Self, ResolverError> {
        let client = Self::client_builder(timeout)
            .build()
            .map_err(|e| ResolverError::Http(format!("client build: {e}")))?;
        let cap = std::num::NonZeroUsize::new(capacity).unwrap_or(
            std::num::NonZeroUsize::new(DEFAULT_CACHE_CAPACITY)
                .expect("DEFAULT_CACHE_CAPACITY is nonzero"),
        );
        Ok(Self {
            client,
            cache: Arc::new(Mutex::new(LruCache::new(cap))),
            ttl,
        })
    }

    fn client_builder(timeout: Duration) -> ClientBuilder {
        Client::builder()
            .no_proxy()
            .timeout(timeout)
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
    }

    /// Resolve `did:web:host` → `DidDocument`. Returns cached entry
    /// if present and within TTL; otherwise fetches over HTTPS,
    /// parses, caches, and returns.
    ///
    /// Callers that also need the raw body (for `did.json.sig`
    /// validation) should call [`Self::resolve_with_body`] instead —
    /// the two-step `resolve` + `cached_body` dance is racy against
    /// LRU eviction.
    pub async fn resolve(&self, did_uri: &str) -> Result<DidDocument, ResolverError> {
        self.resolve_with_body(did_uri).await.map(|r| r.document)
    }

    /// Resolve `did:web:host` → ([`DidDocument`], raw body bytes).
    /// Returns cached entry if fresh; otherwise fetches over HTTPS,
    /// parses, caches, and returns. Stale entries are evicted before
    /// the re-fetch so `cache_stats()` reflects real freshness (L11).
    pub async fn resolve_with_body(
        &self,
        did_uri: &str,
    ) -> Result<ResolvedDocument, ResolverError> {
        if let Some(cached) = self.cache_get(did_uri) {
            return Ok(ResolvedDocument {
                document: cached.document,
                body: cached.body,
            });
        }

        let url = did_web_to_url(did_uri)?;
        let body = self.get_bounded(url, MAX_DID_DOCUMENT_BYTES).await?;
        let document = DidDocument::parse(&body)?;
        if document.id != did_uri {
            return Err(ResolverError::DocumentIdMismatch);
        }
        self.cache_put(
            did_uri.to_string(),
            CachedDocument {
                document: document.clone(),
                body: body.clone(),
                fetched_at: Instant::now(),
            },
        );
        Ok(ResolvedDocument { document, body })
    }

    pub(crate) async fn get_bounded(
        &self,
        url: reqwest::Url,
        limit: usize,
    ) -> Result<Vec<u8>, ResolverError> {
        let mut resp = self.client.get(url).send().await.map_err(fetch_error)?;
        if matches!(resp.status().as_u16(), 502..=504) {
            return Err(ResolverError::PublicationUnavailable);
        }
        if !resp.status().is_success() {
            return Err(ResolverError::Http(format!(
                "non-success status {}",
                resp.status()
            )));
        }
        // Length-cap check before consuming the body — saves bandwidth
        // on adversarial inputs (L7).
        if resp
            .content_length()
            .is_some_and(|length| length > limit as u64)
        {
            return Err(ResolverError::BodyTooLarge);
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(fetch_error)? {
            if chunk.len() > limit - body.len() {
                return Err(ResolverError::BodyTooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    /// Borrow the cached raw `did.json` body bytes (for use with
    /// `verify_did_sig`). Returns `None` if not in cache or stale.
    ///
    /// Prefer [`Self::resolve_with_body`] for new code — it returns
    /// the document and body atomically and isn't racy against LRU
    /// eviction between the two calls.
    pub fn cached_body(&self, did_uri: &str) -> Option<Vec<u8>> {
        self.cache_get(did_uri).map(|cached| cached.body)
    }

    /// Snapshot of cache observability counters (L11).
    pub fn cache_stats(&self) -> CacheStats {
        let cache = self
            .cache
            .lock()
            .expect("did-resolver cache mutex poisoned");
        CacheStats {
            entries: cache.len(),
            capacity: cache.cap().get(),
        }
    }

    fn cache_get(&self, did_uri: &str) -> Option<CachedDocument> {
        let mut cache = self
            .cache
            .lock()
            .expect("did-resolver cache mutex poisoned");
        if cache.peek(did_uri)?.fetched_at.elapsed() > self.ttl {
            cache.pop(did_uri);
            return None;
        }
        cache.get(did_uri).cloned()
    }

    fn cache_put(&self, did_uri: String, entry: CachedDocument) {
        let mut cache = self
            .cache
            .lock()
            .expect("did-resolver cache mutex poisoned");
        if cache
            .peek(&did_uri)
            .is_none_or(|cached| cached.fetched_at.elapsed() > self.ttl)
        {
            cache.put(did_uri, entry);
        }
    }

    /// Test-only: prime the cache with a synthetic entry whose
    /// `fetched_at` the caller controls. Used by the TTL-expiry test
    /// to drive the cache into a stale state without sleeping.
    #[cfg(test)]
    pub(crate) fn prime_cache_for_test(
        &self,
        did_uri: String,
        document: DidDocument,
        body: Vec<u8>,
        fetched_at: Instant,
    ) {
        self.cache_put(
            did_uri,
            CachedDocument {
                document,
                body,
                fetched_at,
            },
        );
    }

    /// Test-only: query whether `did_uri` is currently *fresh* in the
    /// cache (present and within TTL). Returns the cached document if
    /// fresh, `None` otherwise. The production resolve path uses the
    /// same predicate internally.
    #[cfg(test)]
    pub(crate) fn lookup_fresh(&self, did_uri: &str) -> Option<DidDocument> {
        self.cache_get(did_uri).map(|cached| cached.document)
    }
}

fn fetch_error(error: reqwest::Error) -> ResolverError {
    if error.is_timeout() {
        return ResolverError::PublicationUnavailable;
    }
    let mut cause = std::error::Error::source(&error);
    while let Some(current) = cause {
        if current.downcast_ref::<std::io::Error>().is_some_and(|io| {
            matches!(
                io.kind(),
                std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::HostUnreachable
                    | std::io::ErrorKind::NetworkUnreachable
            )
        }) {
            return ResolverError::PublicationUnavailable;
        }
        cause = current.source();
    }
    ResolverError::Http(error.without_url().to_string())
}

/// Map a `did:web:host` URI to its `.well-known/did.json` HTTPS URL.
///
/// Per W3C did:web spec:
/// - `did:web:example.com` → `https://example.com/.well-known/did.json`
/// - `did:web:example.com:user:alice` → `https://example.com/user/alice/did.json`
///
/// Phase 1A.3 supports the host-only form. Path-based dids are a
/// follow-up (the spec calls them out as less common in practice).
pub(crate) fn did_web_to_url(did_uri: &str) -> Result<reqwest::Url, ResolverError> {
    let invalid =
        || ResolverError::UnsupportedDid("expected a host-only did:web identifier".into());
    let rest = did_uri.strip_prefix("did:web:").ok_or_else(invalid)?;
    if did_uri.len() > MAX_DID_URI_LEN
        || rest.trim_end_matches('.').is_empty()
        || rest
            .strip_suffix('.')
            .unwrap_or(rest)
            .split('.')
            .any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
            })
        || !rest
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-')
    {
        return Err(invalid());
    }
    let url = reqwest::Url::parse(&format!("https://{rest}/.well-known/did.json"))
        .map_err(|_| invalid())?;
    if !url
        .host_str()
        .is_some_and(|host| host.eq_ignore_ascii_case(rest))
    {
        return Err(invalid());
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn did_web_to_url_host_only() {
        assert_eq!(
            did_web_to_url("did:web:site.example").unwrap().as_str(),
            "https://site.example/.well-known/did.json"
        );
    }

    #[test]
    fn did_web_to_url_rejects_non_web_dids() {
        let err =
            did_web_to_url("did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH").unwrap_err();
        assert!(matches!(err, ResolverError::UnsupportedDid(_)));
    }

    #[test]
    fn did_web_to_url_rejects_path_based_for_now() {
        let err = did_web_to_url("did:web:example.com:user:alice").unwrap_err();
        assert!(matches!(err, ResolverError::UnsupportedDid(_)));
    }

    #[test]
    fn did_web_to_url_rejects_empty_host() {
        let err = did_web_to_url("did:web:").unwrap_err();
        assert!(matches!(err, ResolverError::UnsupportedDid(_)));
    }

    #[test]
    fn did_web_requires_a_bounded_plain_host() {
        for did in [
            "did:web:site.example/path".to_owned(),
            "did:web:site.example?query".to_owned(),
            "did:web:site.example#fragment".to_owned(),
            "did:web:site.example%3A8443".to_owned(),
            "did:web:127.1".to_owned(),
            format!("did:web:{}.example", "s".repeat(MAX_DID_URI_LEN)),
        ] {
            assert!(matches!(
                did_web_to_url(&did),
                Err(ResolverError::UnsupportedDid(_))
            ));
        }
    }

    #[cfg(not(madsim))]
    async fn local_site_tls(
        host: &str,
    ) -> (
        DidResolver,
        tokio::net::TcpListener,
        tokio_rustls::TlsAcceptor,
    ) {
        use tokio::net::TcpListener;

        let key = rcgen::generate_simple_self_signed(vec![host.to_owned()]).unwrap();
        let pin = reqwest::Certificate::from_der(key.cert.der()).unwrap();
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![key.cert.der().to_owned()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(key.signing_key.serialize_der()).into(),
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut resolver = DidResolver::new().unwrap();
        resolver.client = DidResolver::client_builder(DEFAULT_FETCH_TIMEOUT)
            .no_proxy()
            .resolve(host, address)
            .tls_certs_only([pin])
            .build()
            .unwrap();
        (resolver, listener, acceptor)
    }

    #[cfg(not(madsim))]
    fn http_response(body: &[u8]) -> Vec<u8> {
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(body);
        response
    }

    #[cfg(not(madsim))]
    async fn serve_response(
        listener: &tokio::net::TcpListener,
        acceptor: &tokio_rustls::TlsAcceptor,
        path: &[u8],
        response: &[u8],
    ) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let (tcp, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(tcp).await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            assert!(request.len() < 2048);
            request.push(stream.read_u8().await.unwrap());
        }
        assert!(request.starts_with(path));
        let _ = stream.write_all(response).await;
        let _ = stream.shutdown().await;
    }

    #[cfg(not(madsim))]
    #[tokio::test]
    async fn fetches_only_bounded_site_documents_and_current_bundle_publications() {
        use crate::discovery::{BundleFetcher, DiscoveryError, HttpsBundleFetcher};
        use prudent_core::credentials::{DidUri, XSiteTrustBundle};

        const HOST: &str = "site-a.example";
        const DID: &str = "did:web:site-a.example";
        const DID_PATH: &[u8] = b"GET /.well-known/did.json HTTP/1.1";
        const BUNDLE_PATH: &[u8] = b"GET /trust.cbor HTTP/1.1";
        const VALID_BODY: &[u8] =
            include_bytes!("../../../../spec/vectors/did-document-signature/did.json");
        const PUBLISHED: &[u8] =
            include_bytes!("../../../../spec/vectors/x-site-trust-bundle/issued-link.cbor");
        const EMPTY: &[u8] =
            include_bytes!("../../../../spec/vectors/x-site-trust-bundle/empty.cbor");
        const LINK: &[u8] =
            include_bytes!("../../../../spec/vectors/credentials/positive/x-site-tc-001.cbor");
        let (resolver, listener, acceptor) = local_site_tls(HOST).await;

        let oversized = |limit: usize| {
            let mut response = format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",
                limit + 1
            ).into_bytes();
            response.resize(response.len() + limit + 1, b' ');
            response.extend_from_slice(b"\r\n0\r\n\r\n");
            response
        };
        let redirect = || {
            b"HTTP/1.1 302 Found\r\nLocation: /other\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
        };
        let mut wrong = XSiteTrustBundle::decode_payload(EMPTY).unwrap();
        wrong.issuer = DidUri::new("did:web:other.example").unwrap();
        let server = tokio::spawn(async move {
            for (path, response) in [
                (
                    DID_PATH,
                    http_response(br#"{"id":"did:web:other.example"}"#),
                ),
                (DID_PATH, redirect()),
                (DID_PATH, oversized(MAX_DID_DOCUMENT_BYTES)),
                (DID_PATH, http_response(VALID_BODY)),
                (BUNDLE_PATH, http_response(&wrong.encode_payload())),
                (BUNDLE_PATH, redirect()),
                (
                    BUNDLE_PATH,
                    oversized(prudent_core::credentials::x_site_trust_bundle::MAX_BUNDLE_PAYLOAD),
                ),
                (BUNDLE_PATH, http_response(PUBLISHED)),
                (BUNDLE_PATH, http_response(EMPTY)),
            ] {
                serve_response(&listener, &acceptor, path, &response).await;
            }
        });

        assert!(matches!(
            resolver.resolve(DID).await,
            Err(ResolverError::DocumentIdMismatch)
        ));
        assert_eq!(resolver.cache_stats().entries, 0);
        assert!(matches!(
            resolver.resolve(DID).await,
            Err(ResolverError::Http(message)) if message.contains("302")
        ));
        assert_eq!(resolver.cache_stats().entries, 0);
        assert!(matches!(
            resolver.resolve(DID).await,
            Err(ResolverError::BodyTooLarge)
        ));
        assert_eq!(resolver.cache_stats().entries, 0);
        assert_eq!(resolver.resolve(DID).await.unwrap().id, DID);
        assert_eq!(
            resolver.resolve_with_body(DID).await.unwrap().body,
            VALID_BODY
        );
        assert_eq!(resolver.cache_stats().entries, 1);
        let did = DidUri::new(DID).unwrap();
        let fetcher = HttpsBundleFetcher::new(resolver, [did.clone()].into());
        let unconfigured = DidUri::new("did:web:other.example").unwrap();
        assert!(matches!(
            fetcher.fetch(&unconfigured).await,
            Err(DiscoveryError::BundleSiteUnconfigured { .. })
        ));
        assert!(matches!(
            fetcher.fetch(&did).await,
            Err(DiscoveryError::BundleIssuerMismatch { .. })
        ));
        assert!(
            matches!(fetcher.fetch(&did).await, Err(DiscoveryError::Http { message, .. }) if message.contains("302"))
        );
        assert!(
            matches!(fetcher.fetch(&did).await, Err(DiscoveryError::Http { message, .. }) if message.contains("size limit"))
        );
        assert!(fetcher.confirm_published(&did, LINK).await.unwrap());
        assert!(!fetcher.confirm_published(&did, LINK).await.unwrap());
        server.await.unwrap();
    }

    #[cfg(not(madsim))]
    #[tokio::test]
    async fn live_https_publication_enforces_the_configured_admission_audience() {
        use std::{
            collections::HashMap,
            io::Write as _,
            sync::atomic::{AtomicUsize, Ordering},
        };

        use flate2::{write::GzEncoder, Compression};
        use prudent_core::{
            capability::{Scope, ScopeSet},
            clock::FixedClock,
            codec::{cose::HybridEnvelope44, cose_sign1::Ed25519Envelope, CosePurpose},
            credentials::{AdmissionAudience, DidUri, MemberVC, StatusListRef},
            identity::{derive_keyset_from_seed, KeySetBytes},
            status_list::StatusListBucket,
            transparency::{AnchorEntropy, CommitmentOpening},
        };

        use crate::{
            content_test,
            discovery::HttpsBundleFetcher,
            issuer::x_site_tc::{
                encode_x_site_publication, prepare_x_site_tc, XSiteTCIssuanceInput,
            },
            transparency::{LogId, MemorySTHCache},
            verifier::{
                ChainLink, InMemoryRawStatusProvider, SignedStatusProvider, StatusHistory,
                TrustedRoot, Verifier, VerifierError, VerifierInput,
            },
        };

        const HOST: &str = "site-a.example";
        const NOW: u64 = 1_700_500_000_000;
        const LOG: LogId = LogId([0xA3; 32]);
        let site = DidUri::new("did:web:site-a.example").unwrap();
        let peer = DidUri::new("did:web:site-b.example").unwrap();
        let (site_keys, site_secret) = derive_keyset_from_seed([0x81; 32]);
        let (peer_keys, peer_secret) = derive_keyset_from_seed([0x82; 32]);
        let (device_keys, _) = derive_keyset_from_seed([0x83; 32]);
        let site_keys = KeySetBytes::from(&site_keys);
        let peer_keys = KeySetBytes::from(&peer_keys);
        let device_keys = KeySetBytes::from(&device_keys);
        let audience = AdmissionAudience::new([0x85; 32]).unwrap();
        let mut other = *audience.as_bytes();
        other[31] ^= 1;
        let other_audience = AdmissionAudience::new(other).unwrap();
        let scopes = ScopeSet::from_strings(["mesh.peer"]).unwrap();
        let trust_status =
            StatusListRef::new("https://site-a.example/trust-status.cbor", 0, 0).unwrap();
        let member_status =
            StatusListRef::new("https://site-b.example/member-status.cbor", 0, 0).unwrap();
        let pending = prepare_x_site_tc(
            XSiteTCIssuanceInput {
                tc_id: [0x87; 16],
                issuer_did: site.clone(),
                subject_did: peer.clone(),
                subject_root_pubkeys: peer_keys.clone(),
                recognised_capabilities: scopes.clone(),
                issuer_parent_caps: scopes.clone(),
                valid_from: NOW - 1_000,
                valid_until: NOW + 60_000,
                status_list_ref: trust_status.clone(),
            },
            &site_secret,
            &audience,
            LOG,
            CommitmentOpening::new([0x88; 32]),
            AnchorEntropy::new([0x89; 32]),
        )
        .unwrap();
        let link = content_test::submit_prepared(pending, LOG);
        let member = MemberVC {
            vc_id: [0x8a; 16],
            issuer: peer.clone(),
            subject_pubkey_thumbprint: device_keys.thumbprint().unwrap(),
            subject_keys: device_keys,
            capabilities: scopes,
            valid_from: NOW - 1_000,
            valid_until: NOW + 60_000,
            status_list_ref: member_status.clone(),
        };
        let context = audience.context(CosePurpose::MemberVc);
        let envelope = HybridEnvelope44::sign(
            member.encode_payload(),
            context,
            &peer_secret.ed25519,
            &peer_secret.mldsa,
        )
        .unwrap();
        let mut input = VerifierInput::new(
            content_test::logged(envelope, context, &peer_keys, LOG),
            Scope::admission("mesh.peer").unwrap(),
            FixedClock::new(NOW).decision(),
        );
        input.evidence.chain.push(ChainLink::new(link));
        let checkpoints = Arc::new(MemorySTHCache::new());
        content_test::refresh(&mut input, &checkpoints, NOW / 1_000);
        let link_bytes = input.evidence.chain[0].envelope.encode().unwrap();
        let bundle = encode_x_site_publication(
            &site,
            &site_keys,
            &audience,
            LOG,
            checkpoints.as_ref(),
            NOW,
            &[link_bytes],
        )
        .unwrap();
        let withdrawn = encode_x_site_publication(
            &site,
            &site_keys,
            &audience,
            LOG,
            checkpoints.as_ref(),
            NOW,
            &[],
        )
        .unwrap();

        let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
        gzip.write_all(&[0]).unwrap();
        let bitstring = gzip.finish().unwrap();
        let raw = InMemoryRawStatusProvider::new();
        for (issuer, status, secret) in [
            (&site, trust_status, &site_secret.ed25519),
            (&peer, member_status, &peer_secret.ed25519),
        ] {
            let bucket = StatusListBucket {
                bucket: status.bucket,
                bucket_url: status.bucket_url.clone(),
                issuer_did: issuer.clone(),
                size: 8,
                frozen: false,
                issued_at: NOW,
                valid_until: NOW + 60_000,
                generation: 0,
                bitstring: bitstring.clone(),
            };
            raw.insert(
                &status.bucket_url,
                Ed25519Envelope::sign(bucket.encode_payload(), CosePurpose::StatusBucket, secret)
                    .unwrap(),
            );
        }
        let status = Arc::new(SignedStatusProvider::new(
            raw,
            StatusHistory::in_memory(HashMap::from([
                (site.clone(), site_secret.ed25519.verifying_key()),
                (peer.clone(), peer_secret.ed25519.verifying_key()),
            ])),
        ));
        let verifier = Verifier::new(
            vec![TrustedRoot {
                site: site.clone(),
                root_pubkeys: site_keys,
            }],
            status,
            checkpoints,
            LOG,
        );
        let (resolver, listener, acceptor) = local_site_tls(HOST).await;
        let fetcher = HttpsBundleFetcher::new(resolver, [site.clone()].into());
        let document = serde_json::to_vec(&serde_json::json!({
            "id": site.as_str(),
            "service": [{
                "id": "did:web:site-a.example#trust",
                "type": "XSiteTrustBundle",
                "serviceEndpoint": "https://site-a.example/trust.cbor",
            }],
        }))
        .unwrap();
        let served = Arc::new(AtomicUsize::new(0));
        let server = tokio::spawn({
            let served = served.clone();
            async move {
                for (path, body) in [
                    (&b"GET /.well-known/did.json HTTP/1.1"[..], document),
                    (&b"GET /trust.cbor HTTP/1.1"[..], bundle),
                    (&b"GET /trust.cbor HTTP/1.1"[..], withdrawn),
                ] {
                    serve_response(&listener, &acceptor, path, &http_response(&body)).await;
                    served.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
        assert!(matches!(
            verifier
                .with_admission_audience(other_audience)
                .verify_with_live_publication(input.clone(), &fetcher)
                .await,
            Err(VerifierError::ChainSignature { hop: 0 })
        ));
        assert_eq!(served.load(Ordering::Relaxed), 0);
        let verifier = verifier.with_admission_audience(audience);
        let accepted = verifier
            .verify_with_live_publication(input.clone(), &fetcher)
            .await
            .unwrap();
        assert_eq!(accepted.claim.issuer, peer);
        assert!(matches!(
            verifier.verify_with_live_publication(input, &fetcher).await,
            Err(VerifierError::ChainPublicationMismatch { hop: 0 })
        ));
        server.await.unwrap();
        assert_eq!(served.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn resolver_new_succeeds() {
        let _resolver = DidResolver::new().expect("default resolver builds");
    }

    #[test]
    fn cache_stats_reports_empty_on_fresh_resolver() {
        let r = DidResolver::new().unwrap();
        let s = r.cache_stats();
        assert_eq!(s.entries, 0);
        assert_eq!(s.capacity, DEFAULT_CACHE_CAPACITY);
    }

    /// Prime the cache with a synthetic entry whose `fetched_at` is
    /// in the past beyond the TTL; `lookup_fresh` must report `None`.
    #[test]
    fn ttl_expiry_marks_entry_stale() {
        // Construct a resolver with a tight 60s TTL.
        let r = DidResolver::with_config(DEFAULT_FETCH_TIMEOUT, 16, Duration::from_secs(60))
            .expect("resolver builds");
        let doc = super::super::document::DidDocument::parse(b"{\"id\":\"did:web:site.example\"}")
            .expect("parses");
        // fetched_at = now - 120s ⇒ outside the 60s TTL.
        let stale_at = Instant::now()
            .checked_sub(Duration::from_secs(120))
            .expect("subtracting 120s from now stays representable");
        r.prime_cache_for_test(
            "did:web:site.example".to_string(),
            doc,
            b"{\"id\":\"did:web:site.example\"}".to_vec(),
            stale_at,
        );
        assert!(
            r.lookup_fresh("did:web:site.example").is_none(),
            "stale entry must report as not fresh"
        );

        // A freshly-primed entry (just-now timestamp) IS fresh.
        let doc2 = super::super::document::DidDocument::parse(b"{\"id\":\"did:web:site.example\"}")
            .expect("parses");
        r.prime_cache_for_test(
            "did:web:site.example".to_string(),
            doc2,
            b"{\"id\":\"did:web:site.example\"}".to_vec(),
            Instant::now(),
        );
        assert!(
            r.lookup_fresh("did:web:site.example").is_some(),
            "just-primed entry must report as fresh"
        );
    }
}
