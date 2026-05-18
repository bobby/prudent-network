//! HTTPS fetch + caching for did:web DID Documents.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lru::LruCache;
use reqwest::Client;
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
}

/// Cache entry holding the parsed document + the raw bytes (needed
/// for `did.json.sig` validation) + the fetch timestamp.
#[derive(Clone, Debug)]
struct CachedDocument {
    document: DidDocument,
    body: Vec<u8>,
    fetched_at: Instant,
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
        let client = Client::builder()
            .timeout(timeout)
            .https_only(true)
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

    /// Resolve `did:web:host` → `DidDocument`. Returns cached entry
    /// if present and within TTL; otherwise fetches over HTTPS,
    /// parses, caches, and returns.
    pub async fn resolve(&self, did_uri: &str) -> Result<DidDocument, ResolverError> {
        // Cache check first.
        if let Some(cached) = self.cache_get(did_uri) {
            if cached.fetched_at.elapsed() <= self.ttl {
                return Ok(cached.document);
            }
        }

        let url = did_web_to_url(did_uri)?;
        let resp = self
            .client
            .get(&url)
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
        if let Some(content_length) = resp.content_length() {
            if content_length as usize > MAX_DID_DOCUMENT_BYTES {
                return Err(ResolverError::BodyTooLarge);
            }
        }
        let body = resp
            .bytes()
            .await
            .map_err(|e| ResolverError::Http(format!("body read: {e}")))?;
        if body.len() > MAX_DID_DOCUMENT_BYTES {
            return Err(ResolverError::BodyTooLarge);
        }
        let document = DidDocument::parse(&body)?;
        self.cache_put(
            did_uri.to_string(),
            CachedDocument {
                document: document.clone(),
                body: body.to_vec(),
                fetched_at: Instant::now(),
            },
        );
        Ok(document)
    }

    /// Borrow the cached raw `did.json` body bytes (for use with
    /// `verify_did_sig`). Returns `None` if not in cache or stale.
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
}

/// Map a `did:web:host` URI to its `.well-known/did.json` HTTPS URL.
///
/// Per W3C did:web spec:
/// - `did:web:example.com` → `https://example.com/.well-known/did.json`
/// - `did:web:example.com:user:alice` → `https://example.com/user/alice/did.json`
///
/// Phase 1A.3 supports the host-only form. Path-based dids are a
/// follow-up (the spec calls them out as less common in practice).
pub(crate) fn did_web_to_url(did_uri: &str) -> Result<String, ResolverError> {
    let rest = did_uri
        .strip_prefix("did:web:")
        .ok_or_else(|| ResolverError::UnsupportedDid(did_uri.to_string()))?;
    if rest.is_empty() {
        return Err(ResolverError::UnsupportedDid(did_uri.to_string()));
    }
    if rest.contains(':') {
        // Path-based DID — Phase 1A.3 doesn't support it.
        return Err(ResolverError::UnsupportedDid(format!(
            "path-based did:web not yet supported: {did_uri}"
        )));
    }
    Ok(format!("https://{rest}/.well-known/did.json"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn did_web_to_url_host_only() {
        assert_eq!(
            did_web_to_url("did:web:site.example").unwrap(),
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
}
