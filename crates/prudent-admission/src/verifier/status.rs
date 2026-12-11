//! Status-bucket provider abstraction.
//!
//! The verifier needs to consult the issuer's W3C BSL 2025 status
//! bucket to decide whether a credential has been revoked. Fetching
//! is HTTP-bearing — deferred to the 1A.5 wiremock surface for
//! behavioural coverage. The sync verify path takes a
//! [`StatusBucketProvider`] trait so tests can inject pre-decoded
//! buckets keyed by URL.

use std::collections::{hash_map::Entry, HashMap};
use std::sync::{Arc, Mutex};

use prudent_core::codec::cose_sign1::Ed25519Envelope;
use prudent_core::credentials::{DidUri, StatusListRef, MAX_BUCKET_URL_LEN};
use prudent_core::status_list::{DecompressedBucket, StatusListBucket, StatusListBucketError};
use thiserror::Error;

/// Errors returned by [`StatusBucketProvider::fetch`] and the
/// signed-provider stack.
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

    /// The signed-provider wrapper rejected the bucket envelope's
    /// signature — either no pinned issuer root key was registered
    /// for `bucket.issuer_did`, or the Ed25519 signature didn't
    /// verify against the registered key. Discriminator preserved
    /// per L11 so a verifier can distinguish forgery from network
    /// transport failures.
    #[error("status bucket signature rejected: {0}")]
    SignatureRejected(String),

    /// A correctly signed bucket from another configured issuer is not
    /// revocation evidence for the credential being checked.
    #[error("status bucket issuer mismatch: expected {expected}, got {actual}")]
    IssuerMismatch { expected: DidUri, actual: DidUri },

    #[error("status bucket URL mismatch: expected {expected}, got {actual}")]
    BucketUrlMismatch { expected: String, actual: String },

    #[error("status bucket number mismatch: expected {expected}, got {actual}")]
    BucketMismatch { expected: u32, actual: u32 },

    #[error("status reference URL exceeds {MAX_BUCKET_URL_LEN} bytes: {0}")]
    ReferenceTooLong(usize),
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
/// [`SignedStatusProvider`] supplies the stock signature-verifying wrapper.
/// The verifier and poller independently rebind issuer/bucket at every use;
/// signature verification alone does not establish reference identity or freshness.
pub trait StatusBucketProvider: Send + Sync {
    /// Resolve `bucket_url` → typed `StatusListBucket`. The provider
    /// MUST have verified the bucket's signature before returning;
    /// see the trait-level "Implementor contract" note.
    fn fetch(&self, bucket_url: &str) -> Result<StatusListBucket, StatusError>;
}

/// Per-operation evidence only. The verifier bounds credential/link/Group counts;
/// the poller bounds its registered member count. Never reuse across operations.
pub(crate) struct StatusChecks<'a> {
    provider: &'a dyn StatusBucketProvider,
    buckets: HashMap<String, (DidUri, u32, DecompressedBucket)>,
}

pub(crate) enum StatusCheckError {
    Fetch(StatusError),
    Bucket(StatusListBucketError),
}

impl<'a> StatusChecks<'a> {
    pub(crate) fn new(provider: &'a dyn StatusBucketProvider) -> Self {
        Self {
            provider,
            buckets: HashMap::new(),
        }
    }

    /// Query the selected bit after issuer/number binding.
    pub(crate) fn is_revoked(
        &mut self,
        issuer: &DidUri,
        reference: &StatusListRef,
    ) -> Result<bool, StatusCheckError> {
        self.bucket(issuer, reference)?
            .is_revoked(reference.bucket_index)
            .map_err(StatusCheckError::Bucket)
    }

    /// Authenticate/inflate once per URL, bind the issuer at every use, then
    /// query the credential's own bucket and bit. Freshness/rollback remains #80.
    pub(crate) fn bucket(
        &mut self,
        issuer: &DidUri,
        reference: &StatusListRef,
    ) -> Result<&DecompressedBucket, StatusCheckError> {
        if reference.bucket_url.len() > MAX_BUCKET_URL_LEN {
            return Err(StatusCheckError::Fetch(StatusError::ReferenceTooLong(
                reference.bucket_url.len(),
            )));
        }
        let (bucket_issuer, number, bits) = match self.buckets.entry(reference.bucket_url.clone()) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let bucket = self
                    .provider
                    .fetch(&reference.bucket_url)
                    .map_err(StatusCheckError::Fetch)?;
                if &bucket.issuer_did != issuer {
                    return Err(StatusCheckError::Fetch(StatusError::IssuerMismatch {
                        expected: issuer.clone(),
                        actual: bucket.issuer_did,
                    }));
                }
                if bucket.bucket_url != reference.bucket_url {
                    return Err(StatusCheckError::Fetch(StatusError::BucketUrlMismatch {
                        expected: reference.bucket_url.clone(),
                        actual: bucket.bucket_url,
                    }));
                }
                if bucket.bucket != reference.bucket {
                    return Err(StatusCheckError::Fetch(StatusError::BucketMismatch {
                        expected: reference.bucket,
                        actual: bucket.bucket,
                    }));
                }
                let bits = bucket.decompress().map_err(StatusCheckError::Bucket)?;
                entry.insert((bucket.issuer_did, bucket.bucket, bits))
            }
        };
        if bucket_issuer != issuer {
            return Err(StatusCheckError::Fetch(StatusError::IssuerMismatch {
                expected: issuer.clone(),
                actual: bucket_issuer.clone(),
            }));
        }
        if *number != reference.bucket {
            return Err(StatusCheckError::Fetch(StatusError::BucketMismatch {
                expected: reference.bucket,
                actual: *number,
            }));
        }
        Ok(bits)
    }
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

/// Trait the [`SignedStatusProvider`] wrapper consumes: returns the
/// raw [`Ed25519Envelope`] bytes that wrap a serialized
/// [`StatusListBucket`], so the wrapper can verify the bucket's
/// site signature before exposing the typed bucket.
///
/// Implementations choose their own caching strategy. A production
/// HTTP-backed impl fetches `bucket_url` via reqwest, reads the body
/// (with an L7 size cap), and returns the envelope bytes parsed into
/// an `Ed25519Envelope`.
pub trait RawStatusBucketProvider: Send + Sync {
    /// Fetch the envelope bytes wrapping the bucket at `bucket_url`.
    fn fetch_envelope(&self, bucket_url: &str) -> Result<Ed25519Envelope, StatusError>;
}

/// Wraps a [`RawStatusBucketProvider`] with site-signature
/// verification. Closes the Phase 1A.5 deferral noted in ADR-0016:
/// the original `StatusBucketProvider` trait documented "MUST verify
/// bucket signature" as an implementor contract, but in-tree there
/// was no type-system guard. This wrapper enforces it.
///
/// Construct with [`SignedStatusProvider::new`] and a map of pinned
/// `(issuer DID → Ed25519 verifying key)`. On each `fetch`:
///
/// 1. The inner provider returns an `Ed25519Envelope`.
/// 2. The wrapper decodes the envelope's payload as a `StatusListBucket`
///    so the issuer DID is known.
/// 3. The wrapper looks up the pinned root key for the bucket's
///    `issuer_did`. Missing key → [`StatusError::SignatureRejected`].
/// 4. The wrapper calls `Ed25519Envelope::verify` against the pinned
///    key. Failure → [`StatusError::SignatureRejected`].
/// 5. On success, the typed bucket is returned to the verifier.
pub struct SignedStatusProvider<R: RawStatusBucketProvider> {
    inner: R,
    issuer_root_keys: HashMap<DidUri, ed25519_dalek::VerifyingKey>,
}

impl<R: RawStatusBucketProvider> SignedStatusProvider<R> {
    /// Construct with the pinned issuer-root key map.
    pub fn new(inner: R, issuer_root_keys: HashMap<DidUri, ed25519_dalek::VerifyingKey>) -> Self {
        Self {
            inner,
            issuer_root_keys,
        }
    }

    /// Number of pinned issuer roots — operator visibility (L11).
    pub fn pinned_issuer_count(&self) -> usize {
        self.issuer_root_keys.len()
    }
}

impl<R: RawStatusBucketProvider> StatusBucketProvider for SignedStatusProvider<R> {
    fn fetch(&self, bucket_url: &str) -> Result<StatusListBucket, StatusError> {
        let envelope = self.inner.fetch_envelope(bucket_url)?;
        // Decode the bucket from the envelope payload to learn the
        // issuer DID. The decode itself enforces L7 caps; the
        // signature check below proves the bytes are authentic.
        let bucket = StatusListBucket::decode_payload(&envelope.payload)
            .map_err(|e| StatusError::Transport(format!("bucket decode: {e}")))?;
        let key = self
            .issuer_root_keys
            .get(&bucket.issuer_did)
            .ok_or_else(|| {
                StatusError::SignatureRejected(format!(
                    "no pinned root key for bucket issuer {}",
                    bucket.issuer_did
                ))
            })?;
        // Use the strict RFC COSE signing/verification API with the operation-selected
        // expected purpose/context (PROTOCOLS §3.1 / ADR-0090).

        (envelope)
            .verify(prudent_core::codec::CosePurpose::StatusBucket, key)
            .map_err(|e| StatusError::SignatureRejected(format!("bucket envelope verify: {e}")))?;
        if bucket.bucket_url != bucket_url {
            return Err(StatusError::BucketUrlMismatch {
                expected: bucket_url.to_string(),
                actual: bucket.bucket_url,
            });
        }
        Ok(bucket)
    }
}

/// In-memory raw provider for tests + the Phase-1B.0 / 1B.5 wiremock
/// surface. Holds pre-built `Ed25519Envelope` instances keyed by URL.
#[derive(Clone, Debug, Default)]
pub struct InMemoryRawStatusProvider {
    envelopes: Arc<Mutex<HashMap<String, Ed25519Envelope>>>,
}

impl InMemoryRawStatusProvider {
    /// Construct empty.
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert (or replace) the envelope at `url`.
    pub fn insert(&self, url: impl Into<String>, envelope: Ed25519Envelope) {
        self.envelopes
            .lock()
            .expect("raw status provider mutex poisoned")
            .insert(url.into(), envelope);
    }

    /// Remove the envelope at `url`.
    pub fn remove(&self, url: &str) -> Option<Ed25519Envelope> {
        self.envelopes
            .lock()
            .expect("raw status provider mutex poisoned")
            .remove(url)
    }
}

impl RawStatusBucketProvider for InMemoryRawStatusProvider {
    fn fetch_envelope(&self, bucket_url: &str) -> Result<Ed25519Envelope, StatusError> {
        let guard = self
            .envelopes
            .lock()
            .expect("raw status provider mutex poisoned");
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
            bucket_url: "https://issuer.example/status/0.cbor".to_string(),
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

    // --- SignedStatusProvider tests ---

    use prudent_core::identity::derive_keyset_from_seed;

    fn signed_envelope_for(
        bucket: &StatusListBucket,
        seed: u8,
    ) -> (Ed25519Envelope, ed25519_dalek::VerifyingKey) {
        let (typed, secrets) = derive_keyset_from_seed([seed; 32]);
        let payload = bucket.encode_payload();
        // Sign the L25 domain-separated signing input (ADR-0038) —
        // matches what `SignedStatusProvider::fetch` verifies against.

        let signature = prudent_core::codec::cose_sign1::Ed25519Envelope::sign(
            payload.to_vec(),
            prudent_core::codec::CosePurpose::StatusBucket,
            &secrets.ed25519,
        )
        .expect("COSE payload must fit the profile")
        .signature;
        let envelope = Ed25519Envelope { payload, signature };
        (envelope, typed.ed25519)
    }

    #[test]
    fn signed_provider_accepts_valid_envelope() {
        let bucket = sample_bucket();
        let (envelope, root_pk) = signed_envelope_for(&bucket, 0xA1);
        let raw = InMemoryRawStatusProvider::new();
        raw.insert("https://issuer.example/status/0.cbor", envelope);

        let mut keys = HashMap::new();
        keys.insert(bucket.issuer_did.clone(), root_pk);
        let signed = SignedStatusProvider::new(raw, keys);

        let got = signed
            .fetch("https://issuer.example/status/0.cbor")
            .expect("fetch verifies");
        assert_eq!(got.bucket, 0);
        assert_eq!(signed.pinned_issuer_count(), 1);
    }

    #[test]
    fn signed_provider_rejects_unknown_issuer() {
        let bucket = sample_bucket();
        let (envelope, _root_pk) = signed_envelope_for(&bucket, 0xA2);
        let raw = InMemoryRawStatusProvider::new();
        raw.insert("u", envelope);
        // No pinned key for the bucket's issuer.
        let signed = SignedStatusProvider::new(raw, HashMap::new());
        let err = signed.fetch("u").unwrap_err();
        assert!(
            matches!(err, StatusError::SignatureRejected(ref s) if s.contains("no pinned root key"))
        );
    }

    #[test]
    fn signed_provider_rejects_tampered_envelope() {
        let bucket = sample_bucket();
        let (envelope, root_pk) = signed_envelope_for(&bucket, 0xA3);
        // Sign with seed 0xA3 but pin a DIFFERENT key under the same
        // issuer DID. The signature won't verify.
        let (other_typed, _) = derive_keyset_from_seed([0xA4; 32]);
        let raw = InMemoryRawStatusProvider::new();
        raw.insert("u", envelope);
        let mut keys = HashMap::new();
        keys.insert(bucket.issuer_did.clone(), other_typed.ed25519);
        let signed = SignedStatusProvider::new(raw, keys);
        let err = signed.fetch("u").unwrap_err();
        assert!(
            matches!(err, StatusError::SignatureRejected(ref s) if s.contains("envelope verify"))
        );

        // Reference unused-binding so clippy doesn't complain.
        let _ = root_pk;
    }

    #[test]
    fn signed_provider_propagates_not_found() {
        let raw = InMemoryRawStatusProvider::new();
        let signed = SignedStatusProvider::new(raw, HashMap::new());
        let err = signed.fetch("nope").unwrap_err();
        assert!(matches!(err, StatusError::NotFound(_)));
    }

    #[test]
    fn raw_provider_remove_clears_url() {
        let raw = InMemoryRawStatusProvider::new();
        let bucket = sample_bucket();
        let (envelope, _) = signed_envelope_for(&bucket, 0xA5);
        raw.insert("u", envelope);
        let _ = raw.remove("u");
        assert!(matches!(
            raw.fetch_envelope("u"),
            Err(StatusError::NotFound(_))
        ));
    }
}
