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
//! - [`validator::validate_offer`] — receiver-side end-to-end check
//!   (envelope decode → payload decode → issuer-DID match → expiry
//!   → optional replay-cache → Ed25519 sig verify → record).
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
//! The cryptographic signature binds the bytes to the Site, but
//! says nothing about freshness. The validator enforces freshness
//! through two complementary mechanisms:
//!
//! - **Per-offer expiry** (`expires_at` in the offer payload). The
//!   Site bakes a deadline into the offer at issuance; receivers
//!   reject past it.
//! - **`offer_id` single-use** via the
//!   [`validator::ReplayCache`] trait. The receiver records
//!   redeemed `offer_id`s and rejects any seen-before. The
//!   `contains → verify → record` ordering follows the
//!   validate-before-consume discipline so a malformed offer cannot
//!   burn a legitimate `offer_id`.

pub mod error;
pub mod issuer;
pub mod qr;
pub mod validator;

pub use error::OfferError;
pub use issuer::build_offer;
pub use qr::{decode_qr, encode_qr};
pub use validator::{validate_offer, InMemoryReplayCache, ReplayCache, ValidatedOffer};
