//! base64url-no-pad codec for the offer envelope bytes.
//!
//! The offer is a binary CBOR envelope; QR / DataMatrix renderers
//! accept arbitrary bytes in alphanumeric mode best when those bytes
//! are URL-safe ASCII. base64url-no-pad gives ~4 chars per 3 bytes
//! (vs hex's 2 chars per byte) so a 10-KiB MemberVC envelope wrapped
//! in an offer renders in roughly 14 KB of QR data — within the
//! capacity of a Version 40 ECC-L QR (≈4296 alphanumeric chars per
//! code, so this becomes a ~4-code sequence for a typical offer or a
//! single high-density DataMatrix).
//!
//! The encoder uses `base64::URL_SAFE_NO_PAD` (RFC 4648 §5 without
//! padding) — same alphabet OID4VCI's credential-offer URLs use,
//! same alphabet `sigstore` URLs use.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

use super::error::OfferError;

/// Maximum permitted length of a base64url-no-pad QR / DataMatrix
/// string presented to [`decode_qr`]. Sized at 96 KiB — comfortably
/// larger than the worst-case encoding of a [`MAX_OFFER_PAYLOAD`]-sized
/// offer envelope (48 KiB × 4/3 ≈ 64 KiB), with headroom for the
/// envelope's COSE_Sign1 framing.
///
/// Without this cap an attacker can hand `decode_qr` an arbitrarily
/// large ASCII string; the base64 decoder allocates ~75% of the input
/// as the decoded `Vec<u8>` before any inner cap on
/// [`prudent_core::codec::cose_sign1::Ed25519Envelope::decode`] (1 MiB)
/// or [`prudent_core::credentials::offline_offer::MAX_OFFER_PAYLOAD`]
/// (48 KiB) can fire. Sharpens L7 at the QR boundary.
///
/// [`MAX_OFFER_PAYLOAD`]: prudent_core::credentials::offline_offer::MAX_OFFER_PAYLOAD
pub const MAX_QR_STRING_LEN: usize = 96 * 1024;

/// Encode the envelope bytes to a base64url-no-pad ASCII string
/// ready for QR/DataMatrix rendering.
pub fn encode_qr(envelope_bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(envelope_bytes)
}

/// Decode a base64url-no-pad string back to envelope bytes. The
/// returned bytes still need to flow through
/// [`super::validator::validate_offer_for_deployment`].
///
/// Enforces [`MAX_QR_STRING_LEN`] BEFORE invoking the base64 decoder
/// so an oversize input cannot drive a large allocation.
pub fn decode_qr(s: &str) -> Result<Vec<u8>, OfferError> {
    if s.len() > MAX_QR_STRING_LEN {
        return Err(OfferError::QrTooLarge {
            actual: s.len(),
            max: MAX_QR_STRING_LEN,
        });
    }
    URL_SAFE_NO_PAD
        .decode(s.as_bytes())
        .map_err(|e| OfferError::QrDecode(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let bytes: Vec<u8> = (0u8..=255).collect();
        let s = encode_qr(&bytes);
        // base64url-no-pad alphabet — no '+', no '/', no '='.
        assert!(s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        let decoded = decode_qr(&s).expect("decode");
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn decode_rejects_bad_alphabet() {
        // '+' is in the standard base64 alphabet but NOT base64url.
        let err = decode_qr("aGVsbG8+").unwrap_err();
        assert!(matches!(err, OfferError::QrDecode(_)));
    }

    #[test]
    fn encode_produces_no_padding() {
        // Input length 1 → base64 would emit "??==" (4 chars). The
        // no-pad variant emits 2.
        let s = encode_qr(&[0x42]);
        assert_eq!(s.len(), 2);
        assert!(!s.contains('='));
    }

    #[test]
    fn decode_rejects_oversize_string() {
        // One byte past the cap. We don't even bother making it valid
        // base64; the size check runs first.
        let s = "A".repeat(MAX_QR_STRING_LEN + 1);
        let err = decode_qr(&s).unwrap_err();
        assert!(matches!(
            err,
            OfferError::QrTooLarge {
                actual,
                max,
            } if actual == MAX_QR_STRING_LEN + 1 && max == MAX_QR_STRING_LEN
        ));
    }
}
