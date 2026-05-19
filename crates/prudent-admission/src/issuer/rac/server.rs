//! `RacServer` — synchronous state machine for the three-message
//! Re-Affirmation Credential flow.

use std::sync::{Arc, Mutex};

use bloomfilter::Bloom;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use prudent_core::codec::cose_sign1::Ed25519Envelope;
use prudent_core::credentials::{DidUri, Rac, StatusListRef};
use prudent_core::crypto::primitives::{verify_ed25519, ED25519_SIG_LEN};
use prudent_core::identity::PubkeyThumbprint;
use prudent_core::reaffirmation::{
    proof_signing_input, ReAffirmChallenge, ReAffirmProof, ReAffirmRequest,
    DEFAULT_CHALLENGE_VALIDITY_MS, DEFAULT_RAC_VALIDITY_MS,
};

use super::error::RacError;
use super::store::{CachedChallenge, ChallengeStore};
use crate::verifier::status::StatusBucketProvider;

/// Member-key store entry. The RAC server looks these up by `vc_id`
/// at Message 1 to find the member's Ed25519 signing pubkey + the
/// VC's status-list pointer + the L15 thumbprint sanity check.
#[derive(Clone, Debug)]
pub struct MemberKeyEntry {
    /// The member's Ed25519 verifying key (the signing key half of
    /// the four-key keyset). Server verifies Message 3 against this.
    pub member_ed25519_pub: VerifyingKey,
    /// Pointer to the member's status-list bucket — server uses this
    /// to check VC liveness before issuing a challenge.
    pub status_list_ref: StatusListRef,
    /// L15 thumbprint over the four pubkeys (per ADR-0014). Server
    /// cross-checks against Message 1's echoed thumbprint to detect
    /// VC-ID / pubkey swap attacks.
    pub subject_pubkey_thumbprint: PubkeyThumbprint,
}

/// Trait the RAC server consumes to look up a member by `vc_id`.
pub trait MemberKeyStore: Send + Sync {
    /// `None` → member not known to this server. Production
    /// deployments may walk an X-Site TC chain via the existing
    /// [`crate::verifier::chain::walk_chain`] surface before populating
    /// the store with a cross-Site member.
    fn lookup(&self, vc_id: &[u8; 16]) -> Option<MemberKeyEntry>;
}

/// Random material the server uses to build a challenge. Pulled
/// out as a parameter so tests can pin determinism; production
/// callers fill it from `rand::random()` per request.
pub struct NonceMaterial {
    /// 16 random bytes — the challenge nonce.
    pub nonce: [u8; 16],
    /// 16 random bytes — the UUIDv7-shaped challenge ID.
    pub challenge_id: [u8; 16],
}

/// Output of a successful Message 3 redemption: the issued
/// [`Rac`] plus the envelope (with site-root signature).
#[derive(Debug)]
pub struct IssuedRac {
    pub rac: Rac,
    pub envelope: Ed25519Envelope,
}

/// The `RacServer` orchestrator. Holds the site root signing key +
/// pluggable stores + an optional `StatusBucketProvider` for the
/// VC-liveness check.
///
/// The server is `Clone` (all fields are `Arc`-shared). Multiple
/// per-request workers can share one server instance.
#[derive(Clone)]
pub struct RacServer {
    site_did: DidUri,
    site_signing_key: Arc<SigningKey>,
    challenge_store: Arc<dyn ChallengeStore>,
    member_keys: Arc<dyn MemberKeyStore>,
    nonce_filter: Arc<Mutex<Bloom<[u8; 16]>>>,
    status_provider: Option<Arc<dyn StatusBucketProvider>>,
    challenge_validity_ms: u64,
    rac_validity_ms: u64,
    timestamp_tolerance_ms: u64,
}

/// Default bloom-filter capacity: ~10× peak issuance rate of 100
/// RACs/sec over 300 s = 300_000 entries, sized for 0.1% FPR.
/// Memory footprint at that sizing is ~4 MB per filter — bounded.
const DEFAULT_BLOOM_CAPACITY: usize = 300_000;
/// Default bloom-filter false-positive rate (0.1%).
const DEFAULT_BLOOM_FPR: f64 = 0.001;
/// Default timestamp tolerance: ±60 seconds = 60_000 ms.
pub const DEFAULT_TIMESTAMP_TOLERANCE_MS: u64 = 60_000;

impl RacServer {
    /// Construct a server with defaults: 5-min challenge validity,
    /// 1-hr RAC validity, 60s timestamp tolerance, bloom at 300k
    /// capacity / 0.1% FPR, no liveness check.
    pub fn new(
        site_did: DidUri,
        site_signing_key: SigningKey,
        challenge_store: Arc<dyn ChallengeStore>,
        member_keys: Arc<dyn MemberKeyStore>,
    ) -> Self {
        let nonce_filter = Bloom::new_for_fp_rate(DEFAULT_BLOOM_CAPACITY, DEFAULT_BLOOM_FPR)
            .expect("bloomfilter::Bloom::new_for_fp_rate with default sizing succeeds");
        Self {
            site_did,
            site_signing_key: Arc::new(site_signing_key),
            challenge_store,
            member_keys,
            nonce_filter: Arc::new(Mutex::new(nonce_filter)),
            status_provider: None,
            challenge_validity_ms: DEFAULT_CHALLENGE_VALIDITY_MS,
            rac_validity_ms: DEFAULT_RAC_VALIDITY_MS,
            timestamp_tolerance_ms: DEFAULT_TIMESTAMP_TOLERANCE_MS,
        }
    }

    /// Attach a `StatusBucketProvider` to enable the VC-liveness
    /// check at Message 1. Without this, the server skips the
    /// revocation check — appropriate for test setups but NOT for
    /// production (cf. `ADMISSION.md §7.2`).
    pub fn with_status_provider(mut self, provider: Arc<dyn StatusBucketProvider>) -> Self {
        self.status_provider = Some(provider);
        self
    }

    /// Override timestamp tolerance — useful for tests that want a
    /// wider window than 60s.
    pub fn with_timestamp_tolerance_ms(mut self, ms: u64) -> Self {
        self.timestamp_tolerance_ms = ms;
        self
    }

    /// The server's site DID.
    pub fn site_did(&self) -> &DidUri {
        &self.site_did
    }

    /// The site's root verifying key (consumers verify the
    /// challenge envelope + issued RAC envelope against this).
    pub fn site_verifying_key(&self) -> VerifyingKey {
        self.site_signing_key.verifying_key()
    }

    /// Handle Message 1. Validates timestamp + target Site + member
    /// key lookup + L15 thumbprint cross-check + optional VC
    /// liveness, then builds a [`ReAffirmChallenge`], signs it
    /// under the site root, caches it under `nonce.challenge_id`,
    /// and returns the signed envelope.
    pub fn handle_request(
        &self,
        request_bytes: &[u8],
        nonce: NonceMaterial,
        now_ms: u64,
    ) -> Result<Ed25519Envelope, RacError> {
        let req = ReAffirmRequest::decode(request_bytes).map_err(RacError::RequestDecode)?;
        // Timestamp tolerance (§7.2).
        let drift = now_ms.abs_diff(req.member_timestamp);
        if drift > self.timestamp_tolerance_ms {
            return Err(RacError::TimestampOutOfTolerance {
                now: now_ms,
                member_timestamp: req.member_timestamp,
            });
        }
        // Target Site must be us.
        if req.target_site_did != self.site_did {
            return Err(RacError::TargetSiteMismatch {
                expected: self.site_did.as_str().to_string(),
                actual: req.target_site_did.as_str().to_string(),
            });
        }
        // Look up member key.
        let entry = self
            .member_keys
            .lookup(&req.vc_id)
            .ok_or(RacError::MemberNotKnown)?;
        // L15 thumbprint cross-check (defends VC-ID/key-swap).
        if entry.subject_pubkey_thumbprint != req.subject_pubkey_thumbprint {
            return Err(RacError::SubjectThumbprintMismatch);
        }
        // VC liveness check (optional).
        if let Some(provider) = &self.status_provider {
            let bucket = provider.fetch(&entry.status_list_ref.bucket_url)?;
            let decompressed = bucket.decompress()?;
            if decompressed.is_revoked(entry.status_list_ref.bucket_index)? {
                return Err(RacError::VcRevoked);
            }
        }
        // Build challenge.
        let valid_until = now_ms.saturating_add(self.challenge_validity_ms);
        let challenge = ReAffirmChallenge {
            nonce: nonce.nonce,
            site_timestamp: now_ms,
            site_did: self.site_did.clone(),
            valid_until,
            challenge_id: nonce.challenge_id,
        };
        let payload = challenge.encode_payload();
        let sig_bytes = self.site_signing_key.sign(&payload).to_bytes();
        let mut sig = [0u8; ED25519_SIG_LEN];
        sig.copy_from_slice(&sig_bytes);
        let envelope = Ed25519Envelope {
            payload,
            signature: sig,
        };
        // Cache challenge.
        self.challenge_store.insert(CachedChallenge {
            challenge_id: nonce.challenge_id,
            nonce: nonce.nonce,
            site_timestamp_ms: now_ms,
            valid_until_ms: valid_until,
            vc_id: req.vc_id,
        });
        Ok(envelope)
    }

    /// Handle Message 3. Validates challenge_id (single-use) +
    /// temporal + nonce/timestamp/vc_id echoes + member signature,
    /// then issues a 1-hour-validity [`Rac`] under the site root.
    /// Returns the typed RAC plus the signed envelope.
    pub fn handle_proof(
        &self,
        proof_bytes: &[u8],
        now_ms: u64,
        rac_id: [u8; 16],
    ) -> Result<IssuedRac, RacError> {
        let proof = ReAffirmProof::decode(proof_bytes).map_err(RacError::ProofDecode)?;
        // Single-use challenge lookup.
        let cached = self
            .challenge_store
            .take(&proof.challenge_id)
            .ok_or(RacError::ChallengeNotFound)?;
        // Temporal.
        if now_ms > cached.valid_until_ms {
            return Err(RacError::ChallengeExpired {
                now: now_ms,
                valid_until: cached.valid_until_ms,
            });
        }
        // Echoes.
        if proof.nonce_echo != cached.nonce {
            return Err(RacError::NonceEchoMismatch);
        }
        if proof.site_timestamp_echo != cached.site_timestamp_ms {
            return Err(RacError::SiteTimestampEchoMismatch);
        }
        if proof.vc_id != cached.vc_id {
            return Err(RacError::VcIdMismatch);
        }
        // Nonce bloom — replay defence even across the
        // single-use cache (e.g., a nonce that was used in a
        // request, redeemed in a proof, and is now being replayed
        // after the cache evicted the challenge).
        {
            let mut filter = self.nonce_filter.lock().expect("nonce filter poisoned");
            if filter.check(&proof.nonce_echo) {
                return Err(RacError::NonceReplay);
            }
            filter.set(&proof.nonce_echo);
        }
        // Verify member signature.
        let member_entry = self
            .member_keys
            .lookup(&proof.vc_id)
            .ok_or(RacError::MemberNotKnown)?;
        let signing_input = proof_signing_input(
            &proof.nonce_echo,
            proof.site_timestamp_echo,
            &proof.vc_id,
            &self.site_did,
        );
        verify_ed25519(
            &member_entry.member_ed25519_pub,
            &signing_input,
            &proof.member_sig,
        )
        .map_err(|_| RacError::MemberSignatureFailed)?;
        // Issue the RAC.
        let rac = Rac {
            rac_id,
            vc_id_ref: proof.vc_id,
            issued_at: now_ms,
            valid_until: now_ms.saturating_add(self.rac_validity_ms),
            issuer_did: self.site_did.clone(),
        };
        let payload = rac.encode_payload();
        let sig_bytes = self.site_signing_key.sign(&payload).to_bytes();
        let mut sig = [0u8; ED25519_SIG_LEN];
        sig.copy_from_slice(&sig_bytes);
        let envelope = Ed25519Envelope {
            payload,
            signature: sig,
        };
        Ok(IssuedRac { rac, envelope })
    }

    /// Evict expired challenges from the cache. Callers invoke
    /// periodically (e.g., from a 1-minute interval task) to free
    /// memory; correctness doesn't depend on it because
    /// [`Self::handle_proof`] checks `now > valid_until` regardless.
    pub fn tick_evict(&self, now_ms: u64) {
        self.challenge_store.evict_expired(now_ms);
    }

    /// Replace the nonce bloom filter — call after a 5-minute roll
    /// to keep false-positive rate bounded. The filter is sized for
    /// 5-min worth of issuance; running indefinitely without a roll
    /// degrades FPR. Production deployments wire this to a ticker.
    pub fn rotate_nonce_filter(&self) {
        let new_filter = Bloom::new_for_fp_rate(DEFAULT_BLOOM_CAPACITY, DEFAULT_BLOOM_FPR)
            .expect("bloomfilter sizing succeeds");
        let mut guard = self.nonce_filter.lock().expect("nonce filter poisoned");
        *guard = new_filter;
    }
}

#[cfg(test)]
mod tests {
    use super::super::store::{InMemoryChallengeStore, InMemoryMemberKeyStore};
    use super::*;

    fn build_server(site_did: &DidUri, sk: SigningKey) -> RacServer {
        RacServer::new(
            site_did.clone(),
            sk,
            Arc::new(InMemoryChallengeStore::new()),
            Arc::new(InMemoryMemberKeyStore::new()),
        )
    }

    #[test]
    fn server_accessors_round_trip() {
        let did = DidUri::new("did:web:site.example").unwrap();
        let sk = SigningKey::from_bytes(&[0xAA; 32]);
        let pk = sk.verifying_key();
        let server = build_server(&did, sk);
        assert_eq!(server.site_did(), &did);
        assert_eq!(server.site_verifying_key().to_bytes(), pk.to_bytes());
    }

    #[test]
    fn tick_evict_no_op_when_empty() {
        let did = DidUri::new("did:web:site.example").unwrap();
        let sk = SigningKey::from_bytes(&[0xAA; 32]);
        let server = build_server(&did, sk);
        server.tick_evict(0);
    }

    #[test]
    fn rotate_nonce_filter_clears_replay_history() {
        let did = DidUri::new("did:web:site.example").unwrap();
        let sk = SigningKey::from_bytes(&[0xAA; 32]);
        let server = build_server(&did, sk);
        // Manually exercise the filter — simulate a redemption.
        let nonce = [0x42u8; 16];
        {
            let mut f = server.nonce_filter.lock().unwrap();
            f.set(&nonce);
            assert!(f.check(&nonce));
        }
        server.rotate_nonce_filter();
        {
            let f = server.nonce_filter.lock().unwrap();
            assert!(!f.check(&nonce));
        }
    }
}
