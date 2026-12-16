//! Status snapshot daily-signing automation (Phase 1D.4 / ADR-0035).
//!
//! Per `ADMISSION.md §8.1`: "Every Site publishes a daily snapshot of
//! every current status list bucket." This module is the issuer-side
//! helper that produces those snapshots.
//!
//! # Signing input — L25 day-one
//!
//! Use the strict RFC COSE signing/verification API with the operation-selected
//! expected purpose/context (PROTOCOLS §3.1 / ADR-0090).
//!
//! # Interval gating
//!
//! [`SnapshotSigner::maybe_sign`] is the production entry point: it
//! gates on `now_ms - last_signed_at_ms >= interval_ms` (default
//! 24h per `ADMISSION.md §8.1`) and returns `None` if a snapshot was
//! signed recently. Operators can force off-cadence signing via
//! [`SnapshotSigner::force_sign`] (e.g., after a manual
//! configuration change).
//!
//! # Determinism (L26)
//!
//! `now_ms` is caller-supplied; the signer holds no internal clock.
//! Tests + the madsim lane pass synthetic timestamps; production
//! callers wire a tokio interval driver against
//! `prudent_admission::agents::common::clock::Clock`.

use std::sync::Mutex;

use ed25519_dalek::SigningKey;
use prudent_core::codec::cose_sign1::Ed25519Envelope;
use prudent_core::credentials::DidUri;
use prudent_core::status_list::{
    BucketIndexEntry, StatusCatalogueId, StatusSnapshot, MAX_BUCKETS_PER_SNAPSHOT,
    MAX_ROUGHTIME_PROOF_LEN,
};
use thiserror::Error;

/// Default snapshot interval — 24 hours per `ADMISSION.md §8.1`.
pub const DEFAULT_SNAPSHOT_INTERVAL_MS: u64 = 24 * 60 * 60 * 1000;

/// Maximum number of [`BucketIndexEntry`] entries a single
/// [`SnapshotSigner::maybe_sign`] / [`SnapshotSigner::force_sign`]
/// call accepts. Mirrors
/// [`prudent_core::status_list::MAX_BUCKETS_PER_SNAPSHOT`] (the
/// wire-decoder L7 cap) so an over-cap signer call surfaces as a
/// discriminated [`SnapshotSignerError::TooManyBuckets`] **before**
/// signing rather than producing an envelope the verifier would
/// reject on decode. Per the CLAUDE.md §"Cap caller-controlled
/// `Vec<T>` iteration" corollary to L7.
pub const MAX_SIGNER_BUCKETS: usize = MAX_BUCKETS_PER_SNAPSHOT;

/// Maximum [`StatusSnapshot::roughtime_proof`] byte length the
/// signer accepts. Mirrors
/// [`prudent_core::status_list::MAX_ROUGHTIME_PROOF_LEN`].
pub const MAX_SIGNER_ROUGHTIME_PROOF: usize = MAX_ROUGHTIME_PROOF_LEN;

/// Discriminated rejections from [`SnapshotSigner::maybe_sign`] and
/// [`SnapshotSigner::force_sign`] (L11).
#[derive(Debug, Error, Eq, PartialEq)]
pub enum SnapshotSignerError {
    #[error("COSE signing rejected: {0}")]
    Cose(String),
    #[error("snapshot payload rejected: {0}")]
    Snapshot(String),
    /// `buckets.len()` exceeds [`MAX_SIGNER_BUCKETS`]. Caller passed
    /// an over-cap inventory; the signer refuses pre-sign so the
    /// caller learns the discrimination rather than producing an
    /// envelope that the wire decoder would later reject.
    #[error("snapshot bucket inventory size {actual} exceeds MAX_SIGNER_BUCKETS={max}")]
    TooManyBuckets { actual: usize, max: usize },

    /// `roughtime_proof.len()` exceeds [`MAX_SIGNER_ROUGHTIME_PROOF`].
    #[error("roughtime proof size {actual} exceeds MAX_SIGNER_ROUGHTIME_PROOF={max}")]
    RoughtimeProofTooLarge { actual: usize, max: usize },
}

/// Daily snapshot signer.
///
/// Holds the issuing Site, Ed25519 signing key, and catalogue alongside
/// the signing interval and the most recent successful signing time. Construct with [`SnapshotSigner::new`] or
/// [`SnapshotSigner::with_interval`]; drive via
/// [`SnapshotSigner::maybe_sign`] from a periodic scheduler.
#[derive(Debug)]
pub struct SnapshotSigner {
    issuer_did: DidUri,
    catalogue: StatusCatalogueId,
    ed25519_signing_key: SigningKey,
    interval_ms: u64,
    last_signed_at_ms: Mutex<Option<u64>>,
}

impl SnapshotSigner {
    /// Construct with the default 24-hour interval.
    pub fn new(
        issuer_did: DidUri,
        catalogue: StatusCatalogueId,
        ed25519_signing_key: SigningKey,
    ) -> Self {
        Self::with_interval(
            issuer_did,
            catalogue,
            ed25519_signing_key,
            DEFAULT_SNAPSHOT_INTERVAL_MS,
        )
    }

    /// Construct with a custom interval (useful in tests + for Sites
    /// that publish more / less frequently than the §8.1 default).
    pub fn with_interval(
        issuer_did: DidUri,
        catalogue: StatusCatalogueId,
        ed25519_signing_key: SigningKey,
        interval_ms: u64,
    ) -> Self {
        Self {
            issuer_did,
            catalogue,
            ed25519_signing_key,
            interval_ms,
            last_signed_at_ms: Mutex::new(None),
        }
    }

    /// The issuer DID this signer mints snapshots for.
    pub fn issuer_did(&self) -> &DidUri {
        &self.issuer_did
    }

    /// The configured inter-signing interval (ms).
    pub fn interval_ms(&self) -> u64 {
        self.interval_ms
    }

    /// Epoch-ms of the most recent successful signing, or `None`
    /// if no snapshot has been signed yet through this signer.
    pub fn last_signed_at_ms(&self) -> Option<u64> {
        *self.last_signed_at_ms.lock().expect("mutex")
    }

    /// Sign a snapshot if and only if the configured interval has
    /// elapsed since the previous signing. Returns
    /// `Ok(Some(envelope))` on signing, `Ok(None)` if the interval
    /// gate fired, and a discriminated error if the caller-supplied
    /// `buckets` or `roughtime_proof` exceed their respective caps.
    ///
    /// `buckets` is the Site's complete current bucket inventory at
    /// `now_ms`; `roughtime_proof` is the operator-supplied
    /// Roughtime attestation per §8.2.
    ///
    /// **Atomicity.** The gate-check, signature computation, and
    /// `last_signed_at_ms` baseline update all happen while holding
    /// the internal mutex. Two concurrent `maybe_sign` calls from
    /// different tokio tasks at the same `now_ms` produce exactly
    /// one envelope — the second observes the just-written baseline
    /// and returns `Ok(None)`. Holding the lock across the Ed25519
    /// sign costs ~microseconds, well within the 24h interval.
    pub fn maybe_sign(
        &self,
        buckets: Vec<BucketIndexEntry>,
        roughtime_proof: Vec<u8>,
        now_ms: u64,
    ) -> Result<Option<Ed25519Envelope>, SnapshotSignerError> {
        Self::check_caps(&buckets, &roughtime_proof)?;
        let mut last = self.last_signed_at_ms.lock().expect("mutex");
        if let Some(prev) = *last {
            if now_ms < prev.saturating_add(self.interval_ms) {
                // Interval not yet elapsed.
                return Ok(None);
            }
        }
        let envelope = self.do_sign(buckets, roughtime_proof, now_ms)?;
        *last = Some(now_ms);
        Ok(Some(envelope))
    }

    /// Sign a snapshot unconditionally, bypassing the interval gate.
    /// Updates `last_signed_at_ms` on success — a subsequent
    /// `maybe_sign` will respect the new baseline. Returns a
    /// discriminated error if the caller-supplied `buckets` or
    /// `roughtime_proof` exceed their respective caps.
    pub fn force_sign(
        &self,
        buckets: Vec<BucketIndexEntry>,
        roughtime_proof: Vec<u8>,
        now_ms: u64,
    ) -> Result<Ed25519Envelope, SnapshotSignerError> {
        Self::check_caps(&buckets, &roughtime_proof)?;
        let mut last = self.last_signed_at_ms.lock().expect("mutex");
        let envelope = self.do_sign(buckets, roughtime_proof, now_ms)?;
        *last = Some(now_ms);
        Ok(envelope)
    }

    fn check_caps(
        buckets: &[BucketIndexEntry],
        roughtime_proof: &[u8],
    ) -> Result<(), SnapshotSignerError> {
        if buckets.len() > MAX_SIGNER_BUCKETS {
            return Err(SnapshotSignerError::TooManyBuckets {
                actual: buckets.len(),
                max: MAX_SIGNER_BUCKETS,
            });
        }
        if roughtime_proof.len() > MAX_SIGNER_ROUGHTIME_PROOF {
            return Err(SnapshotSignerError::RoughtimeProofTooLarge {
                actual: roughtime_proof.len(),
                max: MAX_SIGNER_ROUGHTIME_PROOF,
            });
        }
        Ok(())
    }

    fn do_sign(
        &self,
        buckets: Vec<BucketIndexEntry>,
        roughtime_proof: Vec<u8>,
        now_ms: u64,
    ) -> Result<Ed25519Envelope, SnapshotSignerError> {
        let snapshot = StatusSnapshot {
            issuer_did: self.issuer_did.clone(),
            buckets,
            snapshot_at: now_ms,
            roughtime_proof,
        };
        Ed25519Envelope::sign(
            snapshot
                .encode_payload()
                .map_err(|e| SnapshotSignerError::Snapshot(e.to_string()))?,
            self.catalogue.bind(&self.issuer_did).snapshot_context(),
            &self.ed25519_signing_key,
        )
        .map_err(|e| SnapshotSignerError::Cose(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prudent_core::crypto::primitives::sign_ed25519;
    use prudent_core::crypto::primitives::verify_ed25519;
    use prudent_core::identity::derive_keyset_from_seed;
    use prudent_core::status_list::{StatusSnapshot, MAX_BUCKETS_PER_SNAPSHOT};

    fn catalogue() -> StatusCatalogueId {
        StatusCatalogueId::new([0xC1; 32]).unwrap()
    }

    const T0: u64 = 1_700_000_000_000;
    const ONE_HOUR_MS: u64 = 60 * 60 * 1000;
    const ONE_DAY_MS: u64 = 24 * ONE_HOUR_MS;

    fn issuer_keys() -> (
        DidUri,
        ed25519_dalek::VerifyingKey,
        ed25519_dalek::SigningKey,
    ) {
        let (ks, sks) = derive_keyset_from_seed([0x91; 32]);
        (
            DidUri::new("did:web:site.example").unwrap(),
            ks.ed25519,
            sks.ed25519.clone(),
        )
    }

    fn sample_buckets() -> Vec<BucketIndexEntry> {
        vec![
            BucketIndexEntry {
                bucket: 0,
                frozen: true,
                merkle_root: [0x11; 32],
                url: "https://site.example/status/0.cbor".into(),
            },
            BucketIndexEntry {
                bucket: 1,
                frozen: false,
                merkle_root: [0x22; 32],
                url: "https://site.example/status/1.cbor".into(),
            },
        ]
    }

    #[test]
    fn first_signing_emits_envelope_and_decodes_back_to_snapshot() {
        let (did, ed_pk, ed_sk) = issuer_keys();
        let signer = SnapshotSigner::new(did.clone(), catalogue(), ed_sk);
        assert!(signer.last_signed_at_ms().is_none());
        let buckets = sample_buckets();

        let env = signer
            .maybe_sign(buckets.clone(), vec![0xCC; 96], T0)
            .expect("caps ok")
            .expect("first signing must produce an envelope");

        // Envelope round-trips.
        let bytes = env.encode().expect("encode envelope");
        let reparsed = Ed25519Envelope::decode(&bytes).expect("decode envelope");
        assert_eq!(reparsed.encode().unwrap(), bytes);

        // Payload decodes back to the typed snapshot we just signed.
        let snapshot = StatusSnapshot::decode_payload(&reparsed.payload).expect("snapshot decode");
        assert_eq!(snapshot.issuer_did, did);
        assert_eq!(snapshot.buckets, buckets);
        assert_eq!(snapshot.snapshot_at, T0);

        StatusSnapshot::verify(&bytes, &did, catalogue(), &ed_pk).expect("verify");
        let other = StatusCatalogueId::new([0xC2; 32]).unwrap();
        assert!(StatusSnapshot::verify(&bytes, &did, other, &ed_pk).is_err());

        // last_signed_at_ms recorded.
        assert_eq!(signer.last_signed_at_ms(), Some(T0));
    }

    #[test]
    fn interval_gate_returns_none_before_24h_elapsed() {
        let (did, _, ed_sk) = issuer_keys();
        let signer = SnapshotSigner::new(did, catalogue(), ed_sk);
        let _ = signer
            .maybe_sign(sample_buckets(), vec![], T0)
            .expect("caps ok")
            .expect("first signing");
        // 23 hours later — still within the 24h interval.
        let result = signer
            .maybe_sign(sample_buckets(), vec![], T0 + 23 * ONE_HOUR_MS)
            .expect("caps ok");
        assert!(result.is_none());
    }

    #[test]
    fn interval_gate_allows_signing_after_24h() {
        let (did, _, ed_sk) = issuer_keys();
        let signer = SnapshotSigner::new(did, catalogue(), ed_sk);
        let _ = signer
            .maybe_sign(sample_buckets(), vec![], T0)
            .expect("caps ok")
            .expect("first signing");
        let again = signer
            .maybe_sign(sample_buckets(), vec![], T0 + ONE_DAY_MS)
            .expect("caps ok");
        assert!(again.is_some());
        assert_eq!(signer.last_signed_at_ms(), Some(T0 + ONE_DAY_MS));
    }

    #[test]
    fn force_sign_bypasses_interval() {
        let (did, _, ed_sk) = issuer_keys();
        let signer = SnapshotSigner::new(did, catalogue(), ed_sk);
        let _ = signer
            .maybe_sign(sample_buckets(), vec![], T0)
            .expect("caps ok")
            .expect("first signing");
        // Way before 24h. force_sign must still produce an envelope.
        let env = signer
            .force_sign(sample_buckets(), vec![], T0 + ONE_HOUR_MS)
            .expect("force-sign caps ok");
        let decoded =
            StatusSnapshot::decode_payload(&env.payload).expect("force-signed snapshot decodes");
        assert_eq!(decoded.snapshot_at, T0 + ONE_HOUR_MS);
        // force_sign updates the baseline.
        assert_eq!(signer.last_signed_at_ms(), Some(T0 + ONE_HOUR_MS));
    }

    #[test]
    fn custom_interval_is_respected() {
        let (did, _, ed_sk) = issuer_keys();
        // 1-hour interval — useful in tests + for Sites that want
        // tighter freshness guarantees.
        let signer = SnapshotSigner::with_interval(did, catalogue(), ed_sk, ONE_HOUR_MS);
        let _ = signer
            .maybe_sign(sample_buckets(), vec![], T0)
            .expect("caps ok")
            .expect("first signing");
        // 30 min later — still within.
        assert!(signer
            .maybe_sign(sample_buckets(), vec![], T0 + 30 * 60 * 1000)
            .expect("caps ok")
            .is_none());
        // 1 hour later — at the boundary; must sign.
        assert!(signer
            .maybe_sign(sample_buckets(), vec![], T0 + ONE_HOUR_MS)
            .expect("caps ok")
            .is_some());
    }

    #[test]
    fn empty_buckets_is_legal() {
        // A Site that has never issued a credential publishes an
        // empty-bucket snapshot. Verifiers handle this by failing
        // every lookup against the (empty) bucket index.
        let (did, _, ed_sk) = issuer_keys();
        let signer = SnapshotSigner::new(did, catalogue(), ed_sk);
        let env = signer
            .maybe_sign(vec![], vec![], T0)
            .expect("caps ok")
            .expect("empty buckets are legal");
        let snapshot = StatusSnapshot::decode_payload(&env.payload).expect("decode");
        assert!(snapshot.buckets.is_empty());
    }

    #[test]
    fn signs_at_max_buckets_per_snapshot() {
        // Boundary case: exactly MAX_BUCKETS_PER_SNAPSHOT buckets
        // must encode within MAX_SNAPSHOT_PAYLOAD and verify
        // through the production decoder.
        let (did, ed_pk, ed_sk) = issuer_keys();
        let signer = SnapshotSigner::new(did, catalogue(), ed_sk);
        let buckets: Vec<BucketIndexEntry> = (0..MAX_BUCKETS_PER_SNAPSHOT as u32)
            .map(|i| BucketIndexEntry {
                bucket: i,
                frozen: false,
                merkle_root: [i as u8; 32],
                url: format!("https://site.example/status/{i}.cbor"),
            })
            .collect();
        let env = signer
            .maybe_sign(buckets, vec![0xDD; 96], T0)
            .expect("caps ok")
            .expect("max-bucket snapshot signs");
        let snapshot = StatusSnapshot::decode_payload(&env.payload).expect("decodes back");
        assert_eq!(snapshot.buckets.len(), MAX_BUCKETS_PER_SNAPSHOT);

        StatusSnapshot::verify(
            &env.encode().unwrap(),
            signer.issuer_did(),
            catalogue(),
            &ed_pk,
        )
        .expect("verify");
    }

    #[test]
    fn bare_payload_signing_input_does_not_verify() {
        let (did, ed_pk, ed_sk) = issuer_keys();
        let signer = SnapshotSigner::new(did, catalogue(), ed_sk.clone());
        let env = signer
            .maybe_sign(sample_buckets(), vec![], T0)
            .expect("caps ok")
            .expect("signing");
        // The envelope authenticates the COSE signing structure.
        assert!(verify_ed25519(&ed_pk, &env.payload, &env.signature).is_err());
        let bare_sig = sign_ed25519(&ed_sk, &env.payload);
        let bare_env = Ed25519Envelope {
            payload: env.payload.clone(),
            signature: bare_sig,
        };
        assert!(StatusSnapshot::verify(
            &bare_env.encode().unwrap(),
            signer.issuer_did(),
            catalogue(),
            &ed_pk,
        )
        .is_err());
    }

    #[test]
    fn too_many_buckets_rejects_pre_sign() {
        let (did, _, ed_sk) = issuer_keys();
        let signer = SnapshotSigner::new(did, catalogue(), ed_sk);
        let buckets: Vec<BucketIndexEntry> = (0..=MAX_SIGNER_BUCKETS as u32)
            .map(|i| BucketIndexEntry {
                bucket: i,
                frozen: false,
                merkle_root: [0u8; 32],
                url: "https://site.example/status/x.cbor".into(),
            })
            .collect();
        let err = signer
            .maybe_sign(buckets, vec![], T0)
            .expect_err("must reject");
        assert!(
            matches!(
                err,
                SnapshotSignerError::TooManyBuckets { actual, max: MAX_SIGNER_BUCKETS }
                if actual == MAX_SIGNER_BUCKETS + 1
            ),
            "expected TooManyBuckets, got {err:?}"
        );
        // Baseline NOT updated — a follow-up maybe_sign with a valid
        // input must still produce a first signing.
        assert!(signer.last_signed_at_ms().is_none());
    }

    #[test]
    fn oversize_roughtime_proof_rejects_pre_sign() {
        let (did, _, ed_sk) = issuer_keys();
        let signer = SnapshotSigner::new(did, catalogue(), ed_sk);
        let proof = vec![0xAA; MAX_SIGNER_ROUGHTIME_PROOF + 1];
        let err = signer
            .force_sign(sample_buckets(), proof, T0)
            .expect_err("must reject");
        assert!(
            matches!(
                err,
                SnapshotSignerError::RoughtimeProofTooLarge {
                    actual,
                    max: MAX_SIGNER_ROUGHTIME_PROOF
                } if actual == MAX_SIGNER_ROUGHTIME_PROOF + 1
            ),
            "expected RoughtimeProofTooLarge, got {err:?}"
        );
        assert!(signer.last_signed_at_ms().is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_maybe_sign_only_signs_once_per_interval() {
        // Locks the atomicity of gate-check + sign + baseline-update.
        // N concurrent maybe_sign calls at the same `now_ms` must
        // yield exactly one envelope; the rest observe the
        // just-written baseline and return Ok(None).
        use std::sync::Arc;

        let (did, _, ed_sk) = issuer_keys();
        let signer = Arc::new(SnapshotSigner::new(did, catalogue(), ed_sk));

        const N: usize = 16;
        let mut handles = Vec::with_capacity(N);
        for _ in 0..N {
            let s = signer.clone();
            handles.push(tokio::spawn(async move {
                s.maybe_sign(sample_buckets(), vec![], T0).expect("caps ok")
            }));
        }
        let mut signed: usize = 0;
        for h in handles {
            if h.await.expect("task").is_some() {
                signed += 1;
            }
        }
        assert_eq!(signed, 1, "exactly one task must produce an envelope");
        assert_eq!(signer.last_signed_at_ms(), Some(T0));
    }

    #[test]
    fn reciprocal_status_index_vectors() {
        let issuer = DidUri::new("did:web:site-a.example").unwrap();
        let key = SigningKey::from_bytes(&[0x63; 32]);
        let pinned = key.verifying_key();
        assert_eq!(
            pinned.as_bytes(),
            include_bytes!("../../../../spec/vectors/status-index/root-ed25519.bin")
        );
        let signer = SnapshotSigner::new(issuer.clone(), catalogue(), key);
        for wire in [
            include_bytes!("../../../../spec/vectors/status-index/empty.cose").as_slice(),
            include_bytes!("../../../../spec/vectors/status-index/indexed.cose").as_slice(),
        ] {
            let verified = StatusSnapshot::verify(wire, &issuer, catalogue(), &pinned)
                .expect("verify Go index");
            let reproduced = signer
                .force_sign(
                    verified.buckets,
                    verified.roughtime_proof,
                    verified.snapshot_at,
                )
                .expect("reproduce Go index")
                .encode()
                .expect("encode COSE");
            assert_eq!(reproduced, wire);
        }

        for invalid in [
            include_bytes!("../../../../spec/vectors/status-index/negative/duplicate-bucket.cose")
                .as_slice(),
            include_bytes!("../../../../spec/vectors/status-index/negative/unknown-field.cose")
                .as_slice(),
            include_bytes!("../../../../spec/vectors/status-index/negative/integer-bool.cose")
                .as_slice(),
            include_bytes!("../../../../spec/vectors/status-index/negative/wrong-purpose.cose")
                .as_slice(),
        ] {
            assert!(StatusSnapshot::verify(invalid, &issuer, catalogue(), &pinned).is_err());
        }
        let before = signer.last_signed_at_ms();
        let buckets = sample_buckets();
        assert!(matches!(
            signer.force_sign(vec![buckets[0].clone(); 2], vec![], T0 + ONE_DAY_MS),
            Err(SnapshotSignerError::Snapshot(_))
        ));
        assert_eq!(signer.last_signed_at_ms(), before);
    }
}
