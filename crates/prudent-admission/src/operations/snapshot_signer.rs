//! Status snapshot daily-signing automation (Phase 1D.4 / ADR-0035).
//!
//! Per `ADMISSION.md §8.1`: "Every Site publishes a daily snapshot of
//! every current status list bucket." This module is the issuer-side
//! helper that produces those snapshots.
//!
//! # Signing input — L25 day-one
//!
//! Snapshot signing uses the
//! [`prudent_core::status_list::status_snapshot_signing_input`]
//! helper introduced alongside this module: SHA-256 over
//! `STATUS_SNAPSHOT_DOMAIN_TAG ‖ len_be(payload) ‖ payload`. The
//! Site root Ed25519 key signs many Prudent artifacts (the four
//! hybrid-signed credentials via ADR-0033, OfflineOffer, DID
//! Documents, …); domain separation at the signing-input layer is
//! the load-bearing defense — canonical-CBOR `"type"` discriminators
//! are defense-in-depth only.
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
use prudent_core::crypto::primitives::sign_ed25519;
use prudent_core::status_list::{
    status_snapshot_signing_input, BucketIndexEntry, StatusSnapshot,
};

/// Default snapshot interval — 24 hours per `ADMISSION.md §8.1`.
pub const DEFAULT_SNAPSHOT_INTERVAL_MS: u64 = 24 * 60 * 60 * 1000;

/// Daily snapshot signer.
///
/// Holds the issuing Site's DID + Ed25519 signing key + the
/// inter-signing interval + the timestamp of the last signed
/// snapshot. Construct with [`SnapshotSigner::new`] or
/// [`SnapshotSigner::with_interval`]; drive via
/// [`SnapshotSigner::maybe_sign`] from a periodic scheduler.
#[derive(Debug)]
pub struct SnapshotSigner {
    issuer_did: DidUri,
    ed25519_signing_key: SigningKey,
    interval_ms: u64,
    last_signed_at_ms: Mutex<Option<u64>>,
}

impl SnapshotSigner {
    /// Construct with the default 24-hour interval.
    pub fn new(issuer_did: DidUri, ed25519_signing_key: SigningKey) -> Self {
        Self::with_interval(issuer_did, ed25519_signing_key, DEFAULT_SNAPSHOT_INTERVAL_MS)
    }

    /// Construct with a custom interval (useful in tests + for Sites
    /// that publish more / less frequently than the §8.1 default).
    pub fn with_interval(
        issuer_did: DidUri,
        ed25519_signing_key: SigningKey,
        interval_ms: u64,
    ) -> Self {
        Self {
            issuer_did,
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
    /// elapsed since the previous signing. Returns `Some(envelope)`
    /// on signing, `None` if the interval gate fired.
    ///
    /// `buckets` is the Site's complete current bucket inventory at
    /// `now_ms`; `roughtime_proof` is the operator-supplied
    /// Roughtime attestation per §8.2 (the signer is opaque about
    /// the proof bytes per
    /// [`prudent_core::status_list::MAX_ROUGHTIME_PROOF_LEN`]).
    pub fn maybe_sign(
        &self,
        buckets: Vec<BucketIndexEntry>,
        roughtime_proof: Vec<u8>,
        now_ms: u64,
    ) -> Option<Ed25519Envelope> {
        {
            let last = self.last_signed_at_ms.lock().expect("mutex");
            if let Some(prev) = *last {
                if now_ms < prev.saturating_add(self.interval_ms) {
                    // Interval not yet elapsed.
                    return None;
                }
            }
        }
        Some(self.do_sign(buckets, roughtime_proof, now_ms))
    }

    /// Sign a snapshot unconditionally, bypassing the interval gate.
    /// Updates `last_signed_at_ms` on success — a subsequent
    /// `maybe_sign` will respect the new baseline.
    pub fn force_sign(
        &self,
        buckets: Vec<BucketIndexEntry>,
        roughtime_proof: Vec<u8>,
        now_ms: u64,
    ) -> Ed25519Envelope {
        self.do_sign(buckets, roughtime_proof, now_ms)
    }

    fn do_sign(
        &self,
        buckets: Vec<BucketIndexEntry>,
        roughtime_proof: Vec<u8>,
        now_ms: u64,
    ) -> Ed25519Envelope {
        let snapshot = StatusSnapshot {
            issuer_did: self.issuer_did.clone(),
            buckets,
            snapshot_at: now_ms,
            roughtime_proof,
        };
        let payload = snapshot.encode_payload();
        let signing_input = status_snapshot_signing_input(&payload);
        let signature = sign_ed25519(&self.ed25519_signing_key, &signing_input);
        *self.last_signed_at_ms.lock().expect("mutex") = Some(now_ms);
        Ed25519Envelope { payload, signature }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prudent_core::crypto::primitives::verify_ed25519;
    use prudent_core::identity::derive_keyset_from_seed;
    use prudent_core::status_list::{StatusSnapshot, MAX_BUCKETS_PER_SNAPSHOT};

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
        let signer = SnapshotSigner::new(did.clone(), ed_sk);
        assert!(signer.last_signed_at_ms().is_none());
        let buckets = sample_buckets();

        let env = signer
            .maybe_sign(buckets.clone(), vec![0xCC; 96], T0)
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

        // Signature verifies over the L25 domain-separated digest.
        let digest = status_snapshot_signing_input(&reparsed.payload);
        verify_ed25519(&ed_pk, &digest, &reparsed.signature).expect("verify");

        // last_signed_at_ms recorded.
        assert_eq!(signer.last_signed_at_ms(), Some(T0));
    }

    #[test]
    fn interval_gate_returns_none_before_24h_elapsed() {
        let (did, _, ed_sk) = issuer_keys();
        let signer = SnapshotSigner::new(did, ed_sk);
        let _ = signer
            .maybe_sign(sample_buckets(), vec![], T0)
            .expect("first signing");
        // 23 hours later — still within the 24h interval.
        let result = signer.maybe_sign(sample_buckets(), vec![], T0 + 23 * ONE_HOUR_MS);
        assert!(result.is_none());
    }

    #[test]
    fn interval_gate_allows_signing_after_24h() {
        let (did, _, ed_sk) = issuer_keys();
        let signer = SnapshotSigner::new(did, ed_sk);
        let _ = signer
            .maybe_sign(sample_buckets(), vec![], T0)
            .expect("first signing");
        let again = signer.maybe_sign(sample_buckets(), vec![], T0 + ONE_DAY_MS);
        assert!(again.is_some());
        assert_eq!(signer.last_signed_at_ms(), Some(T0 + ONE_DAY_MS));
    }

    #[test]
    fn force_sign_bypasses_interval() {
        let (did, _, ed_sk) = issuer_keys();
        let signer = SnapshotSigner::new(did, ed_sk);
        let _ = signer
            .maybe_sign(sample_buckets(), vec![], T0)
            .expect("first signing");
        // Way before 24h. force_sign must still produce an envelope.
        let env = signer.force_sign(sample_buckets(), vec![], T0 + ONE_HOUR_MS);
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
        let signer = SnapshotSigner::with_interval(did, ed_sk, ONE_HOUR_MS);
        let _ = signer
            .maybe_sign(sample_buckets(), vec![], T0)
            .expect("first signing");
        // 30 min later — still within.
        assert!(signer
            .maybe_sign(sample_buckets(), vec![], T0 + 30 * 60 * 1000)
            .is_none());
        // 1 hour later — at the boundary; must sign.
        assert!(signer
            .maybe_sign(sample_buckets(), vec![], T0 + ONE_HOUR_MS)
            .is_some());
    }

    #[test]
    fn empty_buckets_is_legal() {
        // A Site that has never issued a credential publishes an
        // empty-bucket snapshot. Verifiers handle this by failing
        // every lookup against the (empty) bucket index.
        let (did, _, ed_sk) = issuer_keys();
        let signer = SnapshotSigner::new(did, ed_sk);
        let env = signer
            .maybe_sign(vec![], vec![], T0)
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
        let signer = SnapshotSigner::new(did, ed_sk);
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
            .expect("max-bucket snapshot signs");
        let snapshot = StatusSnapshot::decode_payload(&env.payload).expect("decodes back");
        assert_eq!(snapshot.buckets.len(), MAX_BUCKETS_PER_SNAPSHOT);
        let digest = status_snapshot_signing_input(&env.payload);
        verify_ed25519(&ed_pk, &digest, &env.signature).expect("verify");
    }

    #[test]
    fn bare_payload_signing_input_does_not_verify() {
        // Sanity check that the L25 domain tag is load-bearing: a
        // sig produced over the bare payload (no domain tag) must
        // NOT verify against the helper-produced digest, and vice
        // versa. Catches accidental migrations back to bare-payload
        // signing.
        let (did, ed_pk, ed_sk) = issuer_keys();
        let signer = SnapshotSigner::new(did, ed_sk.clone());
        let env = signer
            .maybe_sign(sample_buckets(), vec![], T0)
            .expect("signing");
        // The envelope sig was over the digest; verifying it
        // against the bare payload must fail.
        assert!(verify_ed25519(&ed_pk, &env.payload, &env.signature).is_err());
        // Conversely, a bare-payload sig must NOT verify under the
        // domain-separated digest.
        let bare_sig = sign_ed25519(&ed_sk, &env.payload);
        let digest = status_snapshot_signing_input(&env.payload);
        assert!(verify_ed25519(&ed_pk, &digest, &bare_sig).is_err());
    }
}
