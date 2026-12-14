//! Discriminated [`OfferError`] enum (L11).

use prudent_core::codec::cose_sign1::CoseSign1Error;
use prudent_core::credentials::CredentialError;
use thiserror::Error;

/// Errors returned by the offline-offer build / validate / QR-codec
/// surface.
#[derive(Debug, Error)]
pub enum OfferError {
    /// The offer envelope failed structural / cryptographic
    /// decoding. Covers oversize, malformed COSE_Sign1, wrong
    /// alg, wrong sig length.
    #[error("offer envelope decode failed: {0}")]
    EnvelopeDecode(#[from] CoseSign1Error),

    /// The offer payload (CBOR map) failed to decode — wrong type
    /// discriminator, missing field, L7 cap exceeded, malformed
    /// dCBOR.
    #[error("offer payload decode failed: {0}")]
    PayloadDecode(#[from] CredentialError),

    /// The offer's `issuer_did` doesn't match the DID the caller
    /// pinned for the expected issuer pubkey. Defends against an
    /// offer that's validly signed by some Site but a *different*
    /// Site than the one the caller intended to trust.
    #[error("offer issuer DID mismatch: expected {expected}, got {actual}")]
    IssuerDidMismatch { expected: String, actual: String },

    /// `now > expires_at`. The offer expired before the receiver
    /// presented it.
    #[error("offer expired: now={now} > expires_at={expires_at}")]
    Expired { now: u64, expires_at: u64 },

    /// Trusted interval time could not establish authority to redeem.
    #[error(transparent)]
    Time(#[from] prudent_core::clock::DecisionTimeError),

    /// This verified issuer and offer ID have already been redeemed.
    #[error("offer replayed: issuer and offer_id already redeemed")]
    Replayed,

    /// The replay store could not record a redemption.
    #[error(transparent)]
    ReplayCache(#[from] super::validator::ReplayCacheError),

    /// The QR / DataMatrix string handed to [`super::qr::decode_qr`]
    /// exceeded [`super::qr::MAX_QR_STRING_LEN`]. Defends against an
    /// adversary feeding a multi-megabyte base64url string whose
    /// decoded length would inflate to ~75% of the input before any
    /// inner cap can fire. (Sharpens L7 at the QR boundary.)
    #[error("QR string too large: {actual} bytes (max {max})")]
    QrTooLarge { actual: usize, max: usize },

    /// QR base64url decode failed (malformed character set, bad
    /// padding, etc.).
    #[error("QR base64url decode failed: {0}")]
    QrDecode(String),
}
