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

use super::known_status::{
    KnownStatusCeiling, KnownStatusRef, KnownStatusReferences, MAX_KNOWN_STATUS_REFERENCES,
};
use super::status_history::{StatusHistory, StatusHistoryError};
use prudent_core::clock::{DecisionTime, DecisionTimeError, TimeInterval};
use prudent_core::codec::cose_sign1::Ed25519Envelope;
use prudent_core::credentials::{DidUri, StatusListRef, MAX_BUCKET_URL_LEN};
use prudent_core::status_list::{DecompressedBucket, StatusListBucket, StatusListBucketError};
use thiserror::Error;

/// Bounded history, retained without eviction until this provider is dropped.
pub const MAX_TRACKED_STATUS_BUCKETS: usize = 1024;
pub const MAX_STATUS_HISTORY_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum StatusRollback {
    #[error("generation regressed")]
    Generation,
    #[error("same generation has different signed contents")]
    Equivocation,
    #[error("publication time regressed")]
    PublicationTime,
    #[error("caller time regressed below an accepted observation")]
    ObservationTime,
    #[error("bucket size changed")]
    Size,
    #[error("frozen allocation was reopened")]
    Unfreeze,
    #[error("known revoked bits were cleared")]
    RevocationCleared,
}

/// Errors returned by [`StatusBucketProvider::fetch`] and the
/// signed-provider stack.
#[derive(Debug, Error)]
pub enum StatusError {
    #[error("known-status reference count {0} must be in 1..={MAX_KNOWN_STATUS_REFERENCES}")]
    KnownReferenceCount(usize),
    #[error("retained status observation missing for {0:?}")]
    MissingObservation(KnownStatusRef),
    #[error("locally known revocation for {0:?}")]
    KnownRevoked(KnownStatusRef),
    #[error("status history rejected: {0}")]
    History(#[from] StatusHistoryError),
    #[error("status bucket rejected: {0}")]
    InvalidBucket(#[from] StatusListBucketError),

    #[error("status rollback rejected: {0}")]
    Rollback(StatusRollback),
    #[error("status authority time: {0}")]
    AuthorityTime(#[from] DecisionTimeError),

    #[error("status observation history reached its count or byte cap")]
    HistoryFull,

    #[error("status observation history unavailable")]
    HistoryUnavailable,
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
/// calls `fetch_at_interval` once per bucket URL per verification. The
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
/// The stock wrapper additionally enforces signed freshness and bounded,
/// explicit memory or durable rollback history (ADR-0101/0102). Custom authenticated providers
/// must preserve monotonic observations too; the typed in-memory fixture provider
/// does not supply authentication or history. Whole-store restore anchoring remains
/// #80. `now_ms` is the caller's assertion of current time, not a time attestation.
/// `check_known` is separately mandatory: read one coherent local snapshot,
/// reject known revoked bits/missing state, and return an expiry ceiling without
/// contacting a source. It never renews the original authentication (ADR-0106).
pub trait StatusBucketProvider: Send + Sync {
    /// The pinned key that authenticates this issuer's status publications.
    /// A provider without a matching pin cannot serve lineage-backed admission.
    #[cfg(feature = "durable-status")]
    fn pinned_signing_key(&self, _issuer: &DidUri) -> Option<[u8; 32]> {
        None
    }

    /// Resolve the expected issuer and complete reference at current caller time.
    /// Authenticate, bind, check signed freshness and reject rollback before
    /// returning. Re-reading an envelope never renews its signed validity.
    fn fetch(
        &self,
        issuer: &DidUri,
        reference: &StatusListRef,
        now_ms: u64,
    ) -> Result<StatusListBucket, StatusError>;

    /// Read a bucket for a bounded clock sample. Providers that record a new
    /// observation must validate both bounds before committing the observation.
    fn fetch_at_interval(
        &self,
        issuer: &DidUri,
        reference: &StatusListRef,
        now: TimeInterval,
    ) -> Result<StatusListBucket, StatusError> {
        let bucket = self.fetch(issuer, reference, now.earliest_ms())?;
        bucket.validate_at(now.latest_ms())?;
        Ok(bucket)
    }

    /// Resolve a current authenticated bucket from retained history without
    /// source I/O. Missing history, expired evidence and clock rollback fail
    /// admission. Providers opt in explicitly to this offline read path.
    fn fetch_retained_at_interval(
        &self,
        _issuer: &DidUri,
        _reference: &StatusListRef,
        _now: TimeInterval,
    ) -> Result<StatusListBucket, StatusError> {
        Err(StatusError::HistoryUnavailable)
    }

    /// Read previously authenticated revocation bits for this precise
    /// bucket, including after the signed interval expires. A clear bit
    /// carries no positive authority. This lookup performs no source I/O.
    fn retained_withdrawals(
        &self,
        _issuer: &DidUri,
        _reference: &StatusListRef,
        _now_ms: u64,
    ) -> Result<Option<WithdrawalEvidence>, StatusError> {
        Ok(None)
    }

    /// Read only retained local state in one snapshot; never fetch remotely.
    /// Reject known revocations and missing/untrusted state. Return the earliest
    /// retained expiry as an additional ceiling, not renewed positive authority.
    fn check_known(
        &self,
        references: &KnownStatusReferences,
        now_ms: u64,
    ) -> Result<KnownStatusCeiling, StatusError>;
}

/// Authenticated denial evidence for the selected bucket. A missing bit
/// cannot establish freshness or authorize access.
pub struct WithdrawalEvidence(pub(super) DecompressedBucket);

impl WithdrawalEvidence {
    pub fn has_revocation(&self, index: u32) -> Result<bool, StatusListBucketError> {
        self.0.is_revoked(index)
    }
}

/// Per-operation evidence only. The verifier bounds credential/link/Group counts;
/// the poller bounds its registered member count. Never reuse across operations.
pub(crate) struct StatusChecks<'a> {
    provider: &'a dyn StatusBucketProvider,
    buckets: HashMap<String, CheckedStatusBucket>,
    time: DecisionTime,
    max_age_ms: u64,
    retained_only: bool,
    valid_until: u64,
    known_refs: Vec<KnownStatusRef>,
}

pub(crate) enum StatusCheckError {
    Fetch(StatusError),
    Bucket(StatusListBucketError),
    Time(DecisionTimeError),
}

/// The decoded bits and immutable identity of one authenticated observation.
pub(crate) struct CheckedStatusBucket {
    issuer: DidUri,
    number: u32,
    pub(crate) valid_until: u64,
    issued_at: u64,
    pub(crate) frozen: bool,
    bits: DecompressedBucket,
}

impl CheckedStatusBucket {
    pub(crate) fn fetch(
        provider: &dyn StatusBucketProvider,
        issuer: &DidUri,
        reference: &StatusListRef,
        time: &DecisionTime,
        now: TimeInterval,
        retained_only: bool,
    ) -> Result<Self, StatusCheckError> {
        let read = if retained_only {
            provider.fetch_retained_at_interval(issuer, reference, now)
        } else {
            provider.fetch_at_interval(issuer, reference, now)
        };
        let bucket = read.map_err(|error| match error {
            StatusError::InvalidBucket(error) => StatusCheckError::Bucket(error),
            other => StatusCheckError::Fetch(other),
        })?;
        bind_bucket(&bucket, issuer, reference).map_err(StatusCheckError::Fetch)?;
        let interval = time.interval().map_err(StatusCheckError::Time)?;
        bucket
            .validate_at(interval.earliest_ms())
            .map_err(StatusCheckError::Bucket)?;
        if interval.latest_ms() != interval.earliest_ms() {
            bucket
                .validate_at(interval.latest_ms())
                .map_err(StatusCheckError::Bucket)?;
        }
        let bits = bucket.decompress().map_err(StatusCheckError::Bucket)?;
        let interval = time
            .check_interval_until(bucket.valid_until)
            .map_err(StatusCheckError::Time)?;
        if interval.earliest_ms() < bucket.issued_at {
            return Err(StatusCheckError::Bucket(
                StatusListBucketError::NotYetValid {
                    issued_at: bucket.issued_at,
                    now: interval.earliest_ms(),
                },
            ));
        }
        Ok(Self {
            issuer: bucket.issuer_did,
            number: bucket.bucket,
            valid_until: bucket.valid_until,
            issued_at: bucket.issued_at,
            frozen: bucket.frozen,
            bits,
        })
    }

    pub(crate) fn deadline_with_max_age(&self, max_age_ms: u64) -> u64 {
        self.valid_until
            .min(self.issued_at.saturating_add(max_age_ms))
    }

    pub(crate) fn into_withdrawals(self) -> WithdrawalEvidence {
        WithdrawalEvidence(self.bits)
    }
}

impl<'a> StatusChecks<'a> {
    pub(crate) fn new(provider: &'a dyn StatusBucketProvider, time: DecisionTime) -> Self {
        Self {
            provider,
            buckets: HashMap::new(),
            time,
            max_age_ms: u64::MAX,
            retained_only: false,
            valid_until: u64::MAX,
            known_refs: Vec::new(),
        }
    }

    pub(crate) fn with_max_age(mut self, max_age_ms: u64) -> Self {
        self.max_age_ms = max_age_ms;
        self
    }

    pub(crate) fn retained_only(mut self, retained_only: bool) -> Self {
        self.retained_only = retained_only;
        self
    }

    pub(crate) fn valid_until(&self) -> u64 {
        self.valid_until
    }

    pub(crate) fn into_known_references(self) -> Result<KnownStatusReferences, StatusError> {
        KnownStatusReferences::new(self.known_refs)
    }

    /// Query the selected bit after issuer/number binding.
    pub(crate) fn is_revoked(
        &mut self,
        issuer: &DidUri,
        reference: &StatusListRef,
    ) -> Result<bool, StatusCheckError> {
        let revoked = self
            .bucket(issuer, reference)?
            .is_revoked(reference.bucket_index)
            .map_err(StatusCheckError::Bucket)?;
        if !revoked {
            if self.known_refs.len() >= MAX_KNOWN_STATUS_REFERENCES {
                return Err(StatusCheckError::Fetch(StatusError::KnownReferenceCount(
                    self.known_refs.len() + 1,
                )));
            }
            self.known_refs.push(KnownStatusRef {
                issuer: issuer.clone(),
                reference: reference.clone(),
            });
        }
        Ok(revoked)
    }

    /// Authenticate/inflate once per URL, bind the issuer at every use, then
    /// query the credential's own bucket and bit. Verify signed expiry again
    /// after the provider returns and before using its result.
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
        let now = self
            .time
            .check_interval_until(self.valid_until)
            .map_err(StatusCheckError::Time)?;
        let bucket = match self.buckets.entry(reference.bucket_url.clone()) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let bucket = CheckedStatusBucket::fetch(
                    self.provider,
                    issuer,
                    reference,
                    &self.time,
                    now,
                    self.retained_only,
                )?;
                self.valid_until = self
                    .valid_until
                    .min(bucket.deadline_with_max_age(self.max_age_ms));
                entry.insert(bucket)
            }
        };
        if &bucket.issuer != issuer {
            return Err(StatusCheckError::Fetch(StatusError::IssuerMismatch {
                expected: issuer.clone(),
                actual: bucket.issuer.clone(),
            }));
        }
        if bucket.number != reference.bucket {
            return Err(StatusCheckError::Fetch(StatusError::BucketMismatch {
                expected: reference.bucket,
                actual: bucket.number,
            }));
        }
        Ok(&bucket.bits)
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
    fn check_known(
        &self,
        references: &KnownStatusReferences,
        _now_ms: u64,
    ) -> Result<KnownStatusCeiling, StatusError> {
        // Explicit unauthenticated fixture policy, never a disk/source fallback.
        let guard = self
            .buckets
            .lock()
            .map_err(|_| StatusError::HistoryUnavailable)?;
        let mut inflated = HashMap::new();
        let mut deadline = u64::MAX;
        for query in references.as_slice() {
            let bucket = guard
                .get(&query.reference.bucket_url)
                .ok_or_else(|| StatusError::MissingObservation(query.clone()))?;
            bind_bucket(bucket, &query.issuer, &query.reference)?;
            let bits = match inflated.entry(&query.reference.bucket_url) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => entry.insert(bucket.decompress()?),
            };
            if bits.is_revoked(query.reference.bucket_index)? {
                return Err(StatusError::KnownRevoked(query.clone()));
            }
            deadline = deadline.min(bucket.valid_until);
        }
        Ok(KnownStatusCeiling::new(deadline))
    }

    fn fetch_retained_at_interval(
        &self,
        issuer: &DidUri,
        reference: &StatusListRef,
        now: TimeInterval,
    ) -> Result<StatusListBucket, StatusError> {
        self.fetch_at_interval(issuer, reference, now)
    }

    fn fetch(
        &self,
        issuer: &DidUri,
        reference: &StatusListRef,
        now_ms: u64,
    ) -> Result<StatusListBucket, StatusError> {
        let bucket_url = &reference.bucket_url;
        let guard = self
            .buckets
            .lock()
            .expect("status bucket map mutex poisoned");
        let bucket = guard
            .get(bucket_url)
            .cloned()
            .ok_or_else(|| StatusError::NotFound(bucket_url.to_string()))?;
        bind_bucket(&bucket, issuer, reference)?;
        bucket.validate_at(now_ms)?;
        Ok(bucket)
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
/// Construct with [`SignedStatusProvider::new`] and an explicit [`StatusHistory`]
/// holding the pinned `(issuer DID → Ed25519 verifying key)` map. On each `fetch`:
///
/// 1. The inner provider returns an `Ed25519Envelope`.
/// 2. The wrapper decodes the envelope's payload as a `StatusListBucket`
///    so the issuer DID is known.
/// 3. The wrapper looks up the pinned root key for the bucket's
///    `issuer_did`. Missing key → [`StatusError::SignatureRejected`].
/// 4. The wrapper calls `Ed25519Envelope::verify` against the pinned
///    key. Failure → [`StatusError::SignatureRejected`].
/// 5. Bind the expected issuer/URL/number and index, check signed freshness,
///    decompress within caps and atomically reject rollback (ADR-0101).
/// 6. On success, return the typed bucket. History is shared by clones and
///    bounded without eviction; persistent history commits before return (ADR-0102).
#[derive(Clone)]
pub struct SignedStatusProvider<R: RawStatusBucketProvider> {
    inner: R,
    history: StatusHistory,
}

pub(crate) fn bind_bucket(
    bucket: &StatusListBucket,
    issuer: &DidUri,
    reference: &StatusListRef,
) -> Result<(), StatusError> {
    if reference.bucket_url.len() > MAX_BUCKET_URL_LEN {
        return Err(StatusError::ReferenceTooLong(reference.bucket_url.len()));
    }
    if &bucket.issuer_did != issuer {
        return Err(StatusError::IssuerMismatch {
            expected: issuer.clone(),
            actual: bucket.issuer_did.clone(),
        });
    }
    if bucket.bucket_url != reference.bucket_url {
        return Err(StatusError::BucketUrlMismatch {
            expected: reference.bucket_url.clone(),
            actual: bucket.bucket_url.clone(),
        });
    }
    if bucket.bucket != reference.bucket {
        return Err(StatusError::BucketMismatch {
            expected: reference.bucket,
            actual: bucket.bucket,
        });
    }
    Ok(())
}

impl<R: RawStatusBucketProvider> SignedStatusProvider<R> {
    /// Explicit history selection; production chooses an existing durable store.
    pub fn new(inner: R, history: StatusHistory) -> Self {
        Self { inner, history }
    }
    pub fn pinned_issuer_count(&self) -> usize {
        self.history.pinned_issuer_count()
    }
}

impl<R: RawStatusBucketProvider> StatusBucketProvider for SignedStatusProvider<R> {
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
        self.history
            .retained_withdrawals(issuer, reference, now_ms)
            .map(Some)
    }

    fn check_known(
        &self,
        references: &KnownStatusReferences,
        now_ms: u64,
    ) -> Result<KnownStatusCeiling, StatusError> {
        self.history.check_known(references, now_ms)
    }

    fn fetch_retained_at_interval(
        &self,
        issuer: &DidUri,
        reference: &StatusListRef,
        now: TimeInterval,
    ) -> Result<StatusListBucket, StatusError> {
        self.history.read_current(issuer, reference, now)
    }

    fn fetch(
        &self,
        issuer: &DidUri,
        reference: &StatusListRef,
        now_ms: u64,
    ) -> Result<StatusListBucket, StatusError> {
        self.fetch_at_interval(issuer, reference, TimeInterval::at(now_ms))
    }

    fn fetch_at_interval(
        &self,
        issuer: &DidUri,
        reference: &StatusListRef,
        now: TimeInterval,
    ) -> Result<StatusListBucket, StatusError> {
        if reference.bucket_url.len() > MAX_BUCKET_URL_LEN {
            return Err(StatusError::ReferenceTooLong(reference.bucket_url.len()));
        }
        let envelope = self.inner.fetch_envelope(&reference.bucket_url)?;
        self.history
            .check_and_observe_interval(envelope, issuer, reference, now)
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
            valid_until: (1_700_000_000_000) + prudent_core::status_list::MAX_BUCKET_VALIDITY_MS,
            generation: 0,
            bitstring: gzip_zero_byte(),
        }
    }

    #[test]
    fn provider_round_trips_insert_then_fetch() {
        let provider = InMemoryStatusProvider::new();
        provider.insert("https://issuer.example/status/0.cbor", sample_bucket());
        let got = provider
            .fetch(
                &sample_bucket().issuer_did,
                &StatusListRef::new("https://issuer.example/status/0.cbor", 0, 0).unwrap(),
                1_700_000_000_000,
            )
            .expect("fetch");
        assert_eq!(got.bucket, 0);
        assert!(!got.frozen);
    }

    #[test]
    fn provider_returns_not_found_for_unknown_url() {
        let provider = InMemoryStatusProvider::new();
        let err = provider
            .fetch(
                &sample_bucket().issuer_did,
                &StatusListRef::new("https://nope.example/0.cbor", 0, 0).unwrap(),
                1_700_000_000_000,
            )
            .unwrap_err();
        assert!(matches!(err, StatusError::NotFound(_)));
    }

    #[test]
    fn provider_remove_clears_url() {
        let provider = InMemoryStatusProvider::new();
        provider.insert("u", sample_bucket());
        assert_eq!(provider.len(), 1);
        let _ = provider.remove("u");
        assert!(provider.is_empty());
        assert!(matches!(
            provider.fetch(
                &sample_bucket().issuer_did,
                &StatusListRef::new("u", 0, 0).unwrap(),
                1_700_000_000_000
            ),
            Err(StatusError::NotFound(_))
        ));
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
        let signed =
            SignedStatusProvider::new(raw, crate::verifier::StatusHistory::in_memory(keys));

        let got = signed
            .fetch(
                &sample_bucket().issuer_did,
                &StatusListRef::new("https://issuer.example/status/0.cbor", 0, 0).unwrap(),
                1_700_000_000_000,
            )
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
        let signed = SignedStatusProvider::new(
            raw,
            crate::verifier::StatusHistory::in_memory(HashMap::new()),
        );
        let err = signed
            .fetch(
                &sample_bucket().issuer_did,
                &StatusListRef::new("u", 0, 0).unwrap(),
                1_700_000_000_000,
            )
            .unwrap_err();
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
        let signed =
            SignedStatusProvider::new(raw, crate::verifier::StatusHistory::in_memory(keys));
        let err = signed
            .fetch(
                &sample_bucket().issuer_did,
                &StatusListRef::new("u", 0, 0).unwrap(),
                1_700_000_000_000,
            )
            .unwrap_err();
        assert!(
            matches!(err, StatusError::SignatureRejected(ref s) if s.contains("envelope verify"))
        );

        // Reference unused-binding so clippy doesn't complain.
        let _ = root_pk;
    }

    #[test]
    fn signed_provider_propagates_not_found() {
        let raw = InMemoryRawStatusProvider::new();
        let signed = SignedStatusProvider::new(
            raw,
            crate::verifier::StatusHistory::in_memory(HashMap::new()),
        );
        let err = signed
            .fetch(
                &sample_bucket().issuer_did,
                &StatusListRef::new("nope", 0, 0).unwrap(),
                1_700_000_000_000,
            )
            .unwrap_err();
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
