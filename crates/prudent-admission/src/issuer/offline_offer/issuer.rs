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
//! The signing input is the same canonical-CBOR bytes that
//! [`OfflineCredentialOffer::encode_payload`] produces, with the
//! `"type": "offline_credential_offer"` discriminator providing
//! domain separation from other Site-signed artifacts (the Rac, the
//! status snapshot, etc. — each has its own type tag inside the
//! signed payload).

use ed25519_dalek::SigningKey;
use prudent_core::codec::cose_sign1::Ed25519Envelope;
use prudent_core::credentials::OfflineCredentialOffer;
use prudent_core::crypto::primitives::sign_ed25519;

/// Sign an offer payload with the Site root Ed25519 signing key and
/// return the envelope ready for QR transport.
pub fn build_offer(
    offer: &OfflineCredentialOffer,
    site_signing_key: &SigningKey,
) -> Ed25519Envelope {
    let payload = offer.encode_payload();
    let signature = sign_ed25519(site_signing_key, &payload);
    Ed25519Envelope { payload, signature }
}
