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

    /// Document body exceeded the L7 size cap before parsing started.
    /// Caught by the fetch layer to avoid spending parse cycles on
    /// adversarial inputs.
    #[error("response body exceeds {MAX_DID_DOCUMENT_BYTES} bytes")]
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
    /// Raw bytes the document parsed from (canonical JSON). Pass to
    /// `verify_did_sig` alongside a matching `did.json.sig`.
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
        // Cache check first.
        if let Some(cached) = self.cache_get(did_uri) {
            if cached.fetched_at.elapsed() <= self.ttl {
                return Ok(ResolvedDocument {
                    document: cached.document,
                    body: cached.body,
                });
            }
            // Stale: evict before re-fetch so `cache_stats()` doesn't
            // count entries that will be replaced anyway.
            self.cache_pop(did_uri);
        }

        let url = did_web_to_url(did_uri)?;
        let mut resp = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|e| ResolverError::Http(format!("{e}")))?;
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
            .is_some_and(|length| length > MAX_DID_DOCUMENT_BYTES as u64)
        {
            return Err(ResolverError::BodyTooLarge);
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| ResolverError::Http(format!("body read: {e}")))?
        {
            if chunk.len() > MAX_DID_DOCUMENT_BYTES - body.len() {
                return Err(ResolverError::BodyTooLarge);
            }
            body.extend_from_slice(&chunk);
        }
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

    /// Borrow the cached raw `did.json` body bytes (for use with
    /// `verify_did_sig`). Returns `None` if not in cache or stale.
    ///
    /// Prefer [`Self::resolve_with_body`] for new code — it returns
    /// the document and body atomically and isn't racy against LRU
    /// eviction between the two calls.
    pub fn cached_body(&self, did_uri: &str) -> Option<Vec<u8>> {
        self.cache_get(did_uri).and_then(|cached| {
            if cached.fetched_at.elapsed() <= self.ttl {
                Some(cached.body)
            } else {
                None
            }
        })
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
        cache.get(did_uri).cloned()
    }

    fn cache_put(&self, did_uri: String, entry: CachedDocument) {
        let mut cache = self
            .cache
            .lock()
            .expect("did-resolver cache mutex poisoned");
        cache.put(did_uri, entry);
    }

    fn cache_pop(&self, did_uri: &str) {
        let mut cache = self
            .cache
            .lock()
            .expect("did-resolver cache mutex poisoned");
        cache.pop(did_uri);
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
        self.cache_get(did_uri).and_then(|c| {
            if c.fetched_at.elapsed() <= self.ttl {
                Some(c.document)
            } else {
                None
            }
        })
    }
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
        || rest.is_empty()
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
    #[tokio::test]
    async fn only_caches_bounded_https_documents_for_the_requested_site() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        const HOST: &str = "site.example";
        const DID: &str = "did:web:site.example";
        const VALID_BODY: &str = r#"{"id":"did:web:site.example"}"#;
        let key = rcgen::generate_simple_self_signed(vec![HOST.to_owned()]).unwrap();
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

        let body_response = |body: &str| {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        };
        let oversized = format!("{VALID_BODY}{}", " ".repeat(MAX_DID_DOCUMENT_BYTES));
        let chunked = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{oversized}\r\n0\r\n\r\n",
            oversized.len()
        );
        let server = tokio::spawn(async move {
            for response in [
                body_response(r#"{"id":"did:web:other.example"}"#),
                "HTTP/1.1 302 Found\r\nLocation: /other\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_owned(),
                chunked,
                body_response(VALID_BODY),
            ] {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut stream = acceptor.accept(tcp).await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    assert!(request.len() < 2048);
                    request.push(stream.read_u8().await.unwrap());
                }
                assert!(request.starts_with(b"GET /.well-known/did.json HTTP/1.1"));
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        let mut resolver = DidResolver::new().unwrap();
        resolver.client = DidResolver::client_builder(DEFAULT_FETCH_TIMEOUT)
            .no_proxy()
            .resolve(HOST, address)
            .tls_certs_only([pin])
            .build()
            .unwrap();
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
        server.await.unwrap();
        assert_eq!(
            resolver.resolve_with_body(DID).await.unwrap().body,
            VALID_BODY.as_bytes()
        );
        assert_eq!(resolver.cache_stats().entries, 1);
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
