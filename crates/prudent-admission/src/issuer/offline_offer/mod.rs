//! Offline (QR-bound) Credential Offer issuance + validation
//! (ADR-0020, Phase 1B.3).
//!
//! The offline path delivers a pre-issued
//! [`prudent_core::credentials::MemberVC`] over an out-of-band
//! channel (QR code, DataMatrix, sneakernet) when the OID4VCI HTTPS
//! endpoint is unreachable — disaster, partition, in-person
//! onboarding ceremony, deliberate air-gap. See `ADMISSION.md §6.2`.
//!
//! # Surface
//!
//! - [`issuer::build_offer`] — sign an
//!   [`prudent_core::credentials::OfflineCredentialOffer`] payload
//!   with the Site root Ed25519 signing key and return the
//!   [`prudent_core::codec::cose_sign1::Ed25519Envelope`] ready for QR
//!   rendering.
//! - [`qr::encode_qr`] / [`qr::decode_qr`] — base64url-no-pad codec
//!   for the envelope bytes.
//! - [`validator::validate_offer`] — receiver-side offer verification
//!   followed by atomic redemption.
//! - [`validator::ReplayCache`] + [`validator::InMemoryReplayCache`]
//!   — single-use tracking of `offer_id` to defend against QR
//!   capture-and-replay.
//!
//! # Trust model
//!
//! The receiver must pin the issuing Site's Ed25519 root verifying
//! key (the `KeySetBytes::ed25519` half of the four-key keyset).
//! Validation requires both the pinned key AND the pinned DID
//! string — a valid signature under the wrong DID is rejected with
//! [`error::OfferError::IssuerDidMismatch`]. This bundles the
//! caller's intent ("I want a credential from Site X") with the
//! cryptographic check so a wallet that's been MITM'd to pin a
//! different Site's key won't silently accept a different-Site
//! credential.
//!
//! # Replay protection
//!
//! A receiver checks the signed expiry and atomically records the
//! authenticated issuer DID and offer ID. A shared store allows one
//! successful redemption for that pair. Use a durable store when the
//! guarantee must survive restarts or cover multiple workers. The
//! `durable-status` feature provides `SqliteReplayCache` for receivers
//! sharing a protected database on one host (ADR-0140).

pub mod error;
pub mod issuer;
pub mod qr;
#[cfg(feature = "durable-status")]
mod sqlite;
pub mod validator;

use prudent_core::{
    credentials::{offline_offer::MAX_OFFER_CREDENTIAL_BYTES, MemberVC, OfflineCredentialOffer},
    transparency::LoggedEnvelope44,
};

fn logged_offer_member(
    offer: &OfflineCredentialOffer,
) -> Result<(LoggedEnvelope44, MemberVC), OfferError> {
    let logged =
        LoggedEnvelope44::decode_with_limit(&offer.credential, MAX_OFFER_CREDENTIAL_BYTES)?;
    let member = MemberVC::decode_from_envelope(&logged.envelope)?;
    if member.issuer != offer.issuer_did {
        return Err(OfferError::CredentialIssuerMismatch);
    }
    Ok((logged, member))
}

pub use error::OfferError;
pub use issuer::{build_offer, build_offer_for_deployment};
pub use qr::{decode_qr, encode_qr};
#[cfg(feature = "durable-status")]
pub use sqlite::{SqliteReplayCache, SqliteReplayCacheError, MAX_DURABLE_REDEEMED_OFFERS};
pub use validator::{
    validate_offer, validate_offer_for_deployment, validate_offer_with_time, InMemoryReplayCache,
    ReplayCache, ReplayCacheError, ValidatedOffer, MAX_REDEEMED_OFFERS,
};
