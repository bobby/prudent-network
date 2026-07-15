//! Shared hex-field decoding for the membership loaders + the pinned
//! status-signer keys.
//!
//! The static [`peers`](super::peers) loader, the live-feed
//! [`roster`](super::roster) loader, and the `[admission]` pinned-key decoder
//! all need the same "hex string → exactly-N-bytes" step with an exact-length
//! check. Keeping one decoder here means a change to the accepted hex form (trim
//! behaviour, error wording) lives in one place instead of drifting across three
//! independent copies. Each caller maps [`HexFieldError`] into its own
//! path-attributed error variant.

/// Why a hex key field failed to decode.
#[derive(Debug)]
pub enum HexFieldError {
    /// The string was not valid hexadecimal.
    BadHex(String),
    /// The decode succeeded but produced the wrong number of bytes.
    WrongLen { expected: usize, got: usize },
}

impl HexFieldError {
    /// A human-readable reason, matching the loaders' historical wording.
    pub fn msg(&self) -> String {
        match self {
            HexFieldError::BadHex(e) => format!("invalid hex: {e}"),
            HexFieldError::WrongLen { expected, got } => {
                format!("expected {expected} bytes, got {got}")
            }
        }
    }
}

/// Decode a hex string (leading/trailing whitespace trimmed) into exactly
/// `expected` bytes.
pub fn decode_hex_exact(s: &str, expected: usize) -> Result<Vec<u8>, HexFieldError> {
    let bytes = hex::decode(s.trim()).map_err(|e| HexFieldError::BadHex(e.to_string()))?;
    if bytes.len() != expected {
        return Err(HexFieldError::WrongLen {
            expected,
            got: bytes.len(),
        });
    }
    Ok(bytes)
}

/// Decode a hex string into a fixed-size `[u8; N]` array (exactly `N` bytes).
pub fn decode_hex_fixed<const N: usize>(s: &str) -> Result<[u8; N], HexFieldError> {
    let v = decode_hex_exact(s, N)?;
    let mut out = [0u8; N];
    out.copy_from_slice(&v);
    Ok(out)
}
