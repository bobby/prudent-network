//! Receiver-side validation of a signed offline offer envelope.
//!
//! The receiver (member's device, or a relying party that wants to
//! audit-trail offers) walks four checks in order:
//!
//! 1. Decode the COSE_Sign1 envelope (structural — alg, sig length,
//!    no detached payload).
//! 2. Decode the inner [`OfflineCredentialOffer`] payload (type
//!    discriminator + L7 caps + field shapes).
//! 3. Cryptographically verify the envelope signature against the
//!    pinned issuer Ed25519 root key.
//! 4. Enforce non-cryptographic invariants: `issuer_did` matches the
//!    caller's expectation, `now <= expires_at`, optional
//!    [`ReplayCache`] reports the `offer_id` as not-yet-redeemed.
//!
//! Replay protection is OUTSIDE the cryptographic guarantee: the
//! delivery proof binds the offer bytes to the Site root, but nothing
//! about the cryptography prevents the QR from being captured and
//! redeemed multiple times. The caller supplies a [`ReplayCache`] to
//! enforce single-use per `offer_id`; an in-memory implementation is
//! provided for tests / single-process deployments.

use std::collections::HashSet;
use std::sync::Mutex;

use ed25519_dalek::VerifyingKey;
use prudent_core::codec::cose_sign1::{CoseSign1Error, Ed25519Envelope};
use prudent_core::credentials::{offer_signing_input, DidUri, OfflineCredentialOffer};
use prudent_core::crypto::primitives::verify_ed25519;

use super::error::OfferError;

/// Trait the validator consumes to check + mark an `offer_id` as
/// redeemed. The non-consuming `contains` lets the validator do
/// `contains → cryptographic verify → record` so that a malformed
/// offer doesn't burn a legitimate `offer_id` (mirrors the
/// validate-before-consume discipline applied to OID4VCI access
/// tokens; see `feedback_validate_before_consume`).
pub trait ReplayCache: Send + Sync {
    /// `true` iff this `offer_id` has been recorded as redeemed.
    fn contains(&self, offer_id: &[u8; 16]) -> bool;

    /// Mark `offer_id` as redeemed. Idempotent: a second call is a
    /// no-op. Called by the validator only after all cryptographic
    /// and temporal checks pass.
    fn record(&self, offer_id: [u8; 16]);
}

/// In-memory `ReplayCache` backed by a `HashSet`. Suitable for tests
/// + single-process deployments. Production multi-process callers
///   supply a Redis-backed (or similar) implementation.
#[derive(Default)]
pub struct InMemoryReplayCache {
    seen: Mutex<HashSet<[u8; 16]>>,
}

impl InMemoryReplayCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.seen.lock().expect("poisoned").len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.lock().expect("poisoned").is_empty()
    }
}

impl ReplayCache for InMemoryReplayCache {
    fn contains(&self, offer_id: &[u8; 16]) -> bool {
        self.seen.lock().expect("poisoned").contains(offer_id)
    }

    fn record(&self, offer_id: [u8; 16]) {
        self.seen.lock().expect("poisoned").insert(offer_id);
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

/// Validate an offer envelope end-to-end.
///
/// Order of operations matters: cryptographic verification runs
/// before the replay-cache consume so a malformed-but-valid-looking
/// envelope can't burn a legitimate `offer_id`. The
/// caller-controlled `replay_cache` is checked twice: a non-
/// consuming `contains` early to fail fast on replays of fully-valid
/// offers, and a `record` only after everything else passes.
pub fn validate_offer(
    envelope_bytes: &[u8],
    expected_issuer_did: &DidUri,
    expected_issuer_root_pubkey: &VerifyingKey,
    now_ms: u64,
    replay_cache: &dyn ReplayCache,
) -> Result<ValidatedOffer, OfferError> {
    let env = Ed25519Envelope::decode(envelope_bytes)?;
    let offer = OfflineCredentialOffer::decode_from_envelope(&env)?;

    if offer.issuer_did != *expected_issuer_did {
        return Err(OfferError::IssuerDidMismatch {
            expected: expected_issuer_did.as_str().to_string(),
            actual: offer.issuer_did.as_str().to_string(),
        });
    }

    if now_ms > offer.expires_at {
        return Err(OfferError::Expired {
            now: now_ms,
            expires_at: offer.expires_at,
        });
    }

    // Non-consuming replay check before the heavy signature verify.
    // The `record` happens after the sig verify passes so a
    // malformed offer can't burn the offer_id.
    if replay_cache.contains(&offer.offer_id) {
        return Err(OfferError::Replayed);
    }

    // Verify the signature against the domain-separated digest, NOT
    // the raw envelope payload (see `offer_signing_input` for why).
    // `Ed25519Envelope::verify` signs over `payload` directly and is
    // therefore the WRONG verifier for this artifact — calling it
    // here would accept any signature produced over the bare payload
    // (the pre-domain-tag posture).
    let signing_input = offer_signing_input(&env.payload);
    verify_ed25519(expected_issuer_root_pubkey, &signing_input, &env.signature)
        .map_err(|e| OfferError::EnvelopeDecode(CoseSign1Error::Verify(e)))?;

    replay_cache.record(offer.offer_id);
    Ok(ValidatedOffer { offer })
}
