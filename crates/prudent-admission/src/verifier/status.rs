//! Status-bucket provider abstraction.
//!
//! The verifier needs to consult the issuer's W3C BSL 2025 status
//! bucket to decide whether a credential has been revoked. Fetching
//! is HTTP-bearing — deferred to the 1A.5 wiremock surface for
//! behavioural coverage. The sync verify path takes a
//! [`StatusBucketProvider`] trait so tests can inject pre-decoded
//! buckets keyed by URL.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use prudent_core::status_list::StatusListBucket;
use thiserror::Error;

/// Errors returned by [`StatusBucketProvider::fetch`].
#[derive(Debug, Error)]
pub enum StatusError {
    /// The provider has no bucket at the requested URL.
    #[error("status bucket not found for URL: {0}")]
    NotFound(String),

    /// The provider's transport rejected the request (network, TLS,
    /// HTTP status, size cap, parse, signature, etc.). Stringified to
    /// keep the provider implementation pluggable.
    #[error("status bucket transport failed: {0}")]
    Transport(String),
}

/// Trait the verifier consumes to fetch + cache W3C BSL 2025 buckets.
///
/// Implementations choose their own caching strategy. The verifier
/// calls `fetch` once per `(bucket_url)` per `verify()` call; the
/// provider is responsible for any cross-call caching.
///
/// # Implementor contract — MUST verify bucket signature
///
/// The verifier engine consumes the returned [`StatusListBucket`]
/// **without re-verifying its signature**. Every implementation of
/// `fetch` MUST authenticate the bucket against the issuer's
/// published status-list verifier key before returning it. A
/// provider that returns an unauthenticated bucket lets a network
/// attacker forge revocation state. The in-tree
/// [`InMemoryStatusProvider`] is exempt only because it's a test
/// injection point — its callers control bucket provenance.
///
/// A future `SignedStatusProvider` wrapper (Phase 1B) may enforce
/// this at the type system level for production deployments. For
/// now, the contract is documented and the engine depends on it.
pub trait StatusBucketProvider: Send + Sync {
    /// Resolve `bucket_url` → typed `StatusListBucket`. The provider
    /// MUST have verified the bucket's signature before returning;
    /// see the trait-level "Implementor contract" note.
    fn fetch(&self, bucket_url: &str) -> Result<StatusListBucket, StatusError>;
}

/// In-memory status provider keyed by URL. Used by tests that
/// pre-populate the buckets they expect the verifier to consult.
///
/// Thread-safe: holds `Arc<Mutex<HashMap<...>>>`. `insert()` /
/// `remove()` mutate the map; `fetch()` clones the matched bucket
/// (`StatusListBucket` already implements `Clone`).
#[derive(Clone, Debug, Default)]
pub struct InMemoryStatusProvider {
    buckets: Arc<Mutex<HashMap<String, StatusListBucket>>>,
}

impl InMemoryStatusProvider {
    /// Construct empty.
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert (or replace) the bucket at `url`.
    pub fn insert(&self, url: impl Into<String>, bucket: StatusListBucket) {
        self.buckets
            .lock()
            .expect("status bucket map mutex poisoned")
            .insert(url.into(), bucket);
    }

    /// Remove the bucket at `url` (returns the prior value, if any).
    /// Useful for tests that simulate provider failures.
    pub fn remove(&self, url: &str) -> Option<StatusListBucket> {
        self.buckets
            .lock()
            .expect("status bucket map mutex poisoned")
            .remove(url)
    }

    /// Count of buckets currently held — for test introspection.
    pub fn len(&self) -> usize {
        self.buckets
            .lock()
            .expect("status bucket map mutex poisoned")
            .len()
    }

    /// True if no buckets are held — for test introspection.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl StatusBucketProvider for InMemoryStatusProvider {
    fn fetch(&self, bucket_url: &str) -> Result<StatusListBucket, StatusError> {
        let guard = self
            .buckets
            .lock()
            .expect("status bucket map mutex poisoned");
        guard
            .get(bucket_url)
            .cloned()
            .ok_or_else(|| StatusError::NotFound(bucket_url.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    fn gzip_zero_byte() -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&[0u8]).expect("encode");
        enc.finish().expect("gzip finalise")
    }

    fn sample_bucket() -> StatusListBucket {
        // Direct-construct: the trait-level test only exercises the
        // provider plumbing, not the bucket-decode path. Signature
        // verification is the verifier's responsibility on the
        // provider's `fetch` side, not in this struct.
        StatusListBucket {
            bucket: 0,
            issuer_did: prudent_core::credentials::DidUri::new("did:web:issuer.example").unwrap(),
            size: 8,
            frozen: false,
            issued_at: 1_700_000_000_000,
            bitstring: gzip_zero_byte(),
        }
    }

    #[test]
    fn provider_round_trips_insert_then_fetch() {
        let provider = InMemoryStatusProvider::new();
        provider.insert("https://issuer.example/status/0.cbor", sample_bucket());
        let got = provider
            .fetch("https://issuer.example/status/0.cbor")
            .expect("fetch");
        assert_eq!(got.bucket, 0);
        assert!(!got.frozen);
    }

    #[test]
    fn provider_returns_not_found_for_unknown_url() {
        let provider = InMemoryStatusProvider::new();
        let err = provider.fetch("https://nope.example/0.cbor").unwrap_err();
        assert!(matches!(err, StatusError::NotFound(_)));
    }

    #[test]
    fn provider_remove_clears_url() {
        let provider = InMemoryStatusProvider::new();
        provider.insert("u", sample_bucket());
        assert_eq!(provider.len(), 1);
        let _ = provider.remove("u");
        assert!(provider.is_empty());
        assert!(matches!(provider.fetch("u"), Err(StatusError::NotFound(_))));
    }
}
