//! Issuer-side helper for building a signed [`Ed25519Envelope`]
//! around an [`OfflineCredentialOffer`].
//!
//! The issuer flow is one shot — no state machine, no stores. A Site
//! that wants to deliver a pre-issued credential out-of-band:
//!
//! 1. Issues the [`MemberVC`](prudent_core::credentials::MemberVC)
//!    through the normal hybrid-signature path and encodes it to its
//!    canonical [`HybridEnvelope44`](prudent_core::codec::cose::HybridEnvelope44)
//!    bytes. Those bytes are the offer's `credential` field.
//! 2. Builds an [`OfflineCredentialOffer`] with a UUIDv7 `offer_id`
//!    + caller-chosen `expires_at`.
//! 3. Calls [`build_offer`] which canonicalises the offer payload and
//!    signs it with the Site root's Ed25519 signing key.
//! 4. Renders the resulting envelope via [`super::qr::encode_qr`] for
//!    QR / DataMatrix transport.
//!
//! The signing input is the SHA-256 digest of
//! `OFFLINE_OFFER_DOMAIN_TAG ‖ len_be(canonical_payload) ‖ canonical_payload`
//! (computed by
//! [`prudent_core::credentials::offer_signing_input`]). The explicit
//! domain tag puts the cross-protocol replay defense at the signing
//! layer, not at the decode-and-check-type layer — important because
//! the Site root Ed25519 key signs many other Prudent artifacts
//! (Member VCs, RACs, status mutations, disaster log entries) under
//! the L15 cross-protocol binding.

use ed25519_dalek::SigningKey;
use prudent_core::codec::cose_sign1::Ed25519Envelope;
use prudent_core::credentials::{offer_signing_input, OfflineCredentialOffer};
use prudent_core::crypto::primitives::sign_ed25519;

/// Sign an offer payload with the Site root Ed25519 signing key and
/// return the envelope ready for QR transport.
pub fn build_offer(
    offer: &OfflineCredentialOffer,
    site_signing_key: &SigningKey,
) -> Ed25519Envelope {
    let payload = offer.encode_payload();
    let signing_input = offer_signing_input(&payload);
    let signature = sign_ed25519(site_signing_key, &signing_input);
    Ed25519Envelope { payload, signature }
}
