//! Receiver-side validation of a signed offline offer envelope.
//!
//! The receiver verifies the offer against the pinned issuer, the
//! signed expiry, and the expected COSE purpose. Then it atomically
//! redeems the authenticated issuer and offer ID (ADR-0139).

use std::collections::HashSet;
use std::sync::Mutex;

use ed25519_dalek::VerifyingKey;
use prudent_core::clock::DecisionTime;
use prudent_core::codec::{cose_sign1::Ed25519Envelope, CoseContext, CosePurpose};
use prudent_core::credentials::{offline_offer::MAX_OFFER_PAYLOAD, DidUri, OfflineCredentialOffer};
use prudent_core::identity::PubkeyThumbprint;
use thiserror::Error;

use super::error::OfferError;
use crate::verifier::{MembershipEvidence, Verifier};

const MAX_OFFER_ENVELOPE_BYTES: usize = MAX_OFFER_PAYLOAD + 128;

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
        CosePurpose::OfflineOffer.into(),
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
        CosePurpose::OfflineOffer.into(),
        check,
    )?;
    check(offer.expires_at)?;
    let validated = redeem(offer, replay_cache)?;
    check(validated.offer.expires_at)?;
    Ok(validated)
}

/// Redeem through the independently configured deployment verifier.
/// The verifier uses the operator's retained status and checkpoint sources.
/// Failed issuer, audience, device or membership checks leave the offer usable.
pub fn validate_offer_for_deployment(
    envelope_bytes: &[u8],
    expected_issuer_did: &DidUri,
    expected_device: &PubkeyThumbprint,
    verifier: &Verifier,
    time: DecisionTime,
    replay_cache: &dyn ReplayCache,
) -> Result<ValidatedOffer, OfferError> {
    let audience = verifier
        .admission_audience()
        .ok_or(OfferError::DeploymentPolicy)?;
    let root = verifier
        .trusted_roots()
        .iter()
        .find(|root| &root.site == expected_issuer_did)
        .ok_or(OfferError::DeploymentPolicy)?;
    let key = VerifyingKey::from_bytes(&root.root_pubkeys.ed25519)
        .map_err(|_| OfferError::DeploymentPolicy)?;
    let offer = authenticate_offer(
        envelope_bytes,
        expected_issuer_did,
        &key,
        audience.context(CosePurpose::OfflineOffer),
        |expires_at| Ok(time.check_interval_until(expires_at).map(|_| ())?),
    )?;
    let (logged, claim) = super::logged_offer_member(&offer)?;
    if &claim.subject_pubkey_thumbprint != expected_device {
        return Err(OfferError::CredentialDeviceMismatch);
    }
    let membership =
        verifier.authenticate_member(&MembershipEvidence::new(logged), time.clone())?;
    let deadline = offer.expires_at.min(membership.authority_valid_until());
    let check = || -> Result<(), OfferError> {
        membership.check_interval()?;
        time.check_interval_until(deadline)?;
        Ok(())
    };
    check()?;
    let validated = redeem(offer, replay_cache)?;
    check()?;
    Ok(validated)
}

fn authenticate_offer(
    envelope_bytes: &[u8],
    expected_issuer_did: &DidUri,
    expected_issuer_root_pubkey: &VerifyingKey,
    context: CoseContext<'_>,
    check_expiry: impl FnOnce(u64) -> Result<(), OfferError>,
) -> Result<OfflineCredentialOffer, OfferError> {
    let env = Ed25519Envelope::decode_with_limit(envelope_bytes, MAX_OFFER_ENVELOPE_BYTES)?;
    let offer = OfflineCredentialOffer::decode_from_envelope(&env)?;
    if offer.issuer_did != *expected_issuer_did {
        return Err(OfferError::IssuerDidMismatch {
            expected: expected_issuer_did.as_str().to_string(),
            actual: offer.issuer_did.as_str().to_string(),
        });
    }
    check_expiry(offer.expires_at)?;
    env.verify(context, expected_issuer_root_pubkey)?;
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
