//! Re-Affirmation Credential challenge-response wire types
//! (`ADMISSION.md §7.1`).
//!
//! Three messages on the wire:
//!
//! 1. [`ReAffirmRequest`] (member → site) — NOT signed. Carries the
//!    member's timestamp + VC reference + the expected Site DID. The
//!    request itself is unauthenticated; integrity comes from the
//!    nonce echo + member signature in Message 3, which proves the
//!    member who issued Message 1 also possesses the signing key.
//!
//! 2. [`ReAffirmChallenge`] (site → member) — Ed25519-signed
//!    ([`crate::codec::cose_sign1::Ed25519Envelope`]). Carries a
//!    16-byte random `nonce`, the
//!    site's timestamp, the site DID, a `valid_until = site_timestamp
//!    + 300_000` (5-minute window per §7.2), and a UUIDv7
//!    `challenge_id`. The site root key signs the envelope.
//!
//! 3. [`ReAffirmProof`] (member → site) — plain 64-byte Ed25519
//!    signature (NOT an envelope; size matters at QR scale per
//!    `PROTOCOLS §3.1`). Member signs
//!    `SHA-256(nonce ‖ site_timestamp ‖ vc_id ‖ site_did)` with the
//!    member's Ed25519 signing key. Echoes `challenge_id`,
//!    `nonce`, and `site_timestamp` so the server can match against
//!    its in-memory challenge cache.
//!
//! On valid Message 3, the server issues a [`crate::credentials::Rac`]
//! per `ADMISSION.md §7.1` (Phase 1A.1 wire type; this module + the
//! `prudent_admission::issuer::rac` server tie the protocol around it).
//!
//! # Replay protection (per §7.2)
//!
//! - **Member timestamp ±60s** of site's wall-clock — server-enforced.
//! - **Challenge validity 5 minutes.** Server rejects Message 3 with
//!   `now > valid_until`.
//! - **Nonce uniqueness** — Bloom filter at the server with ~10× peak
//!   issuance rate × 300 s capacity, 0.1% FPR. Rotated every 5 min.
//! - **Challenge-ID single-use** — server in-memory cache.
//! - **VC liveness** — server rejects if VC is revoked in active
//!   status list.
//!
//! # L7 cap
//!
//! Every message decodes via a crate-private `open_message_with_limit`
//! helper capped at [`MAX_REAFFIRM_MESSAGE_BYTES`] = 4 KiB. The
//! largest realistic message ([`ReAffirmChallenge`]) is ~300 bytes
//! including framing; 4 KiB leaves comfortable headroom.

use dcbor::{CBORCase, Map};
use thiserror::Error;

use crate::codec::cbor::{decode_with_limit, CodecError};
use crate::credentials::{CredentialError, DidUri};

pub mod challenge;
pub mod proof;
pub mod request;

pub use challenge::ReAffirmChallenge;
pub use proof::ReAffirmProof;
pub use request::ReAffirmRequest;

/// Maximum byte length of a single Re-Affirmation protocol message
/// (request, challenge, or proof). L7 cap at the decode boundary.
pub const MAX_REAFFIRM_MESSAGE_BYTES: usize = 4 * 1024;

/// Default validity window for a [`ReAffirmChallenge`] in milliseconds
/// (5 minutes per `ADMISSION.md §7.2`).
pub const DEFAULT_CHALLENGE_VALIDITY_MS: u64 = 5 * 60 * 1000;

/// Default validity for the issued [`crate::credentials::Rac`] in
/// milliseconds (1 hour per `ADMISSION.md §7.1`).
pub const DEFAULT_RAC_VALIDITY_MS: u64 = 60 * 60 * 1000;

/// Errors returned by Re-Affirmation message decode.
///
/// Re-uses [`CredentialError`] for field-shape errors so the
/// decode-helper surface stays consistent with the credential
/// types; adds a single message-cap discriminator since the
/// per-message cap differs from `MAX_CREDENTIAL_PAYLOAD`.
#[derive(Debug, Error)]
pub enum ReAffirmError {
    /// Message exceeded the L7 size cap.
    #[error("re-affirmation message exceeds {MAX_REAFFIRM_MESSAGE_BYTES} bytes: {0} bytes")]
    MessageTooLarge(usize),

    /// Field-shape error surfaced from the shared decode helpers.
    #[error("re-affirmation message field error: {0}")]
    Credential(#[from] CredentialError),

    /// CBOR-layer rejection (canonical form, framing, etc.).
    #[error("re-affirmation message CBOR rejected: {0}")]
    Cbor(#[from] CodecError),
}

/// Open a re-affirmation protocol message: enforce the L7 size cap
/// then decode the outer CBOR map.
pub(crate) fn open_message_with_limit(payload: &[u8]) -> Result<Map, ReAffirmError> {
    let cbor = decode_with_limit(payload, MAX_REAFFIRM_MESSAGE_BYTES)?;
    match cbor.into_case() {
        CBORCase::Map(m) => Ok(m),
        _ => Err(ReAffirmError::Credential(CredentialError::NotAMap(
            "re-affirmation top-level CBOR is not a map",
        ))),
    }
}

/// Compute the canonical hash the member signs in Message 3:
/// `SHA-256(nonce ‖ site_timestamp_be ‖ vc_id ‖ site_did)`.
///
/// `site_timestamp` is encoded big-endian u64 (8 bytes); `vc_id` is
/// the 16-byte UUIDv7; `site_did` is the UTF-8 byte sequence of the
/// site's DID URI. Both the member (when building Message 3) and
/// the RAC server (when verifying Message 3) call this helper, so
/// the canonical input is byte-identical on both sides.
pub fn proof_signing_input(
    nonce: &[u8; 16],
    site_timestamp_ms: u64,
    vc_id: &[u8; 16],
    site_did: &DidUri,
) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(nonce);
    h.update(site_timestamp_ms.to_be_bytes());
    h.update(vc_id);
    h.update(site_did.as_str().as_bytes());
    let out = h.finalize();
    let mut a = [0u8; 32];
    a.copy_from_slice(&out);
    a
}
