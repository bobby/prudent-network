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
//! Use the strict RFC COSE signing/verification API with the operation-selected
//! expected purpose/context (PROTOCOLS §3.1 / ADR-0090).

use ed25519_dalek::SigningKey;
use prudent_core::{
    codec::{cose_sign1::Ed25519Envelope, CosePurpose},
    credentials::{AdmissionAudience, OfflineCredentialOffer},
    identity::SecretKeyBundle,
};

/// Sign an offer payload with the Site root Ed25519 signing key and
/// return the envelope ready for QR transport.
pub fn build_offer(
    offer: &OfflineCredentialOffer,
    site_signing_key: &SigningKey,
) -> Result<Ed25519Envelope, super::error::OfferError> {
    Ok(Ed25519Envelope::sign(
        offer.encode_payload(),
        CosePurpose::OfflineOffer,
        site_signing_key,
    )?)
}

/// Sign an offer carrying a logged direct Member VC for the approved deployment.
pub fn build_offer_for_deployment(
    offer: &OfflineCredentialOffer,
    site: &SecretKeyBundle,
    audience: &AdmissionAudience,
) -> Result<Ed25519Envelope, super::OfferError> {
    let (logged, _) = super::logged_offer_member(offer)?;
    let keys = site.public_keys();
    logged.envelope.verify(
        audience.context(CosePurpose::MemberVc),
        &keys.ed25519,
        &keys.mldsa,
    )?;
    Ok(Ed25519Envelope::sign(
        offer.encode_payload(),
        audience.context(CosePurpose::OfflineOffer),
        &site.ed25519,
    )?)
}
