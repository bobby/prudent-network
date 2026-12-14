//! Receiver-side validation of a signed offline offer envelope.
//!
//! The receiver verifies the offer against the pinned issuer, the
//! signed expiry, and the expected COSE purpose. Then it atomically
//! redeems the authenticated issuer and offer ID (ADR-0139).

use std::collections::HashSet;
use std::sync::Mutex;

use ed25519_dalek::VerifyingKey;
use prudent_core::clock::DecisionTime;
use prudent_core::codec::cose_sign1::Ed25519Envelope;
use prudent_core::credentials::{DidUri, OfflineCredentialOffer};
use thiserror::Error;

use super::error::OfferError;

/// Maximum authenticated claims retained by the reference in-memory store.
pub const MAX_REDEEMED_OFFERS: usize = 4096;

/// A failure to store a redemption.
#[derive(Debug, Error, Eq, PartialEq)]
pub enum ReplayCacheError {
    #[error("offline offer replay store is unavailable")]
    Unavailable,
    #[error("offline offer replay store is at capacity")]
    AtCapacity,
}

/// Store for verified offline offer redemptions.
pub trait ReplayCache: Send + Sync {
    /// Atomically insert the issuer and offer ID. Return `Ok(true)` only
    /// for the first claim, and `Ok(false)` if the pair is already
    /// claimed. Preserve claims through any restart or worker changes
    /// covered by this storage backend.
    fn redeem_once(&self, issuer: &DidUri, offer_id: [u8; 16]) -> Result<bool, ReplayCacheError>;
}

/// Process-local redemption history. Claims stay for the life of this
/// store. Use a shared durable implementation for single use across processes.
#[derive(Default)]
pub struct InMemoryReplayCache {
    seen: Mutex<HashSet<(DidUri, [u8; 16])>>,
}

impl InMemoryReplayCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> Result<usize, ReplayCacheError> {
        Ok(self
            .seen
            .lock()
            .map_err(|_| ReplayCacheError::Unavailable)?
            .len())
    }

    pub fn is_empty(&self) -> Result<bool, ReplayCacheError> {
        self.len().map(|len| len == 0)
    }
}

impl ReplayCache for InMemoryReplayCache {
    fn redeem_once(&self, issuer: &DidUri, offer_id: [u8; 16]) -> Result<bool, ReplayCacheError> {
        let mut seen = self
            .seen
            .lock()
            .map_err(|_| ReplayCacheError::Unavailable)?;
        let key = (issuer.clone(), offer_id);
        if seen.contains(&key) {
            return Ok(false);
        }
        if seen.len() >= MAX_REDEEMED_OFFERS {
            return Err(ReplayCacheError::AtCapacity);
        }
        Ok(seen.insert(key))
    }
}

/// Successful-validation output: the decoded offer plus the embedded
/// credential bytes (already extracted from the offer for the
/// caller's convenience — the credential bytes are intended for the
/// admission verifier's `decode_and_verify` paths).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedOffer {
    pub offer: OfflineCredentialOffer,
}

impl ValidatedOffer {
    /// Borrow the embedded `HybridEnvelope44`-bytes of the wrapped
    /// credential for downstream verification.
    pub fn credential_bytes(&self) -> &[u8] {
        &self.offer.credential
    }
}

/// Verify an offer envelope and atomically claim its redemption.
/// The returned credential still requires normal admission verification.
pub fn validate_offer(
    envelope_bytes: &[u8],
    expected_issuer_did: &DidUri,
    expected_issuer_root_pubkey: &VerifyingKey,
    now_ms: u64,
    replay_cache: &dyn ReplayCache,
) -> Result<ValidatedOffer, OfferError> {
    let offer = authenticate_offer(
        envelope_bytes,
        expected_issuer_did,
        expected_issuer_root_pubkey,
        |expires_at| {
            if now_ms > expires_at {
                return Err(OfferError::Expired {
                    now: now_ms,
                    expires_at,
                });
            }
            Ok(())
        },
    )?;
    redeem(offer, replay_cache)
}

/// Redeem under the bounded outage policy. Both clock bounds must remain
/// valid through release. A claim that commits before a clock failure stays
/// recorded even when the credential cannot be released.
pub fn validate_offer_with_time(
    envelope_bytes: &[u8],
    expected_issuer_did: &DidUri,
    expected_issuer_root_pubkey: &VerifyingKey,
    time: DecisionTime,
    replay_cache: &dyn ReplayCache,
) -> Result<ValidatedOffer, OfferError> {
    let check = |expires_at| {
        time.check_interval_until(expires_at)
            .map(|_| ())
            .map_err(OfferError::from)
    };
    let offer = authenticate_offer(
        envelope_bytes,
        expected_issuer_did,
        expected_issuer_root_pubkey,
        check,
    )?;
    check(offer.expires_at)?;
    let validated = redeem(offer, replay_cache)?;
    check(validated.offer.expires_at)?;
    Ok(validated)
}

fn authenticate_offer(
    envelope_bytes: &[u8],
    expected_issuer_did: &DidUri,
    expected_issuer_root_pubkey: &VerifyingKey,
    check_expiry: impl FnOnce(u64) -> Result<(), OfferError>,
) -> Result<OfflineCredentialOffer, OfferError> {
    let env = Ed25519Envelope::decode(envelope_bytes)?;
    let offer = OfflineCredentialOffer::decode_from_envelope(&env)?;
    if offer.issuer_did != *expected_issuer_did {
        return Err(OfferError::IssuerDidMismatch {
            expected: expected_issuer_did.as_str().to_string(),
            actual: offer.issuer_did.as_str().to_string(),
        });
    }
    check_expiry(offer.expires_at)?;
    env.verify(
        prudent_core::codec::CosePurpose::OfflineOffer,
        expected_issuer_root_pubkey,
    )?;
    Ok(offer)
}

fn redeem(
    offer: OfflineCredentialOffer,
    replay_cache: &dyn ReplayCache,
) -> Result<ValidatedOffer, OfferError> {
    if !replay_cache.redeem_once(&offer.issuer_did, offer.offer_id)? {
        return Err(OfferError::Replayed);
    }
    Ok(ValidatedOffer { offer })
}
