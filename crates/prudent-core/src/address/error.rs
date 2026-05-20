//! Discriminated [`AddressError`] enum (L11).

use thiserror::Error;

use crate::identity::ThumbprintError;

/// Errors returned by the `prudent_core::address` helpers.
#[derive(Debug, Error, Eq, PartialEq)]
pub enum AddressError {
    /// A four-pubkey input had a wrong-length field — the same
    /// length validation that `PubkeyThumbprint::from_pubkeys`
    /// runs (L7). Reusing the variant keeps the L15 cross-binding
    /// failure mode identical on the address side.
    ///
    /// We carry the inner [`ThumbprintError`] as a payload (not as
    /// `#[from] #[source]`) because `ThumbprintError` only impls
    /// `std::error::Error` under the `std` feature; the `address`
    /// module is `no_std + alloc` capable per ADR-0008 and the
    /// `#[source]` attribute would require `core::error::Error`.
    #[error("keyset length mismatch: {0:?}")]
    KeysetLengthMismatch(ThumbprintError),

    /// CGA `Sec` parameter outside `[0, CGA_SEC_MAX]` per RFC 3972 §1.
    #[error("invalid CGA Sec parameter: {sec} (max {max})")]
    InvalidCgaSec { sec: u8, max: u8 },

    /// CGA `Sec` PoW verification failed — the leftmost `16*Sec`
    /// bits of `SHA-1(counter ‖ ikm)` were NOT all zero.
    #[error("CGA Sec PoW failed: leftmost {expected_zero_bits} bits of Hash2 were not zero")]
    CgaPowFailed { expected_zero_bits: usize },
}

impl From<ThumbprintError> for AddressError {
    fn from(e: ThumbprintError) -> Self {
        AddressError::KeysetLengthMismatch(e)
    }
}
