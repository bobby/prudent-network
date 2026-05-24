use crate::Error;

/// Maximum bytes a varint may occupy (L7 cap).
const MAX_VARINT_BYTES: usize = 10;

/// Encode a `u64` as an MSB-first base-128 varint.
///
/// Hoyte's format: each byte carries 7 bits of payload in the low
/// bits; the high bit is set on all but the final byte.
pub fn encode_varint(val: u64) -> alloc::vec::Vec<u8> {
    let mut val = val;
    let mut buf = alloc::vec::Vec::new();
    loop {
        let mut byte = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        buf.push(byte);
        if val == 0 {
            break;
        }
    }
    buf
}

/// Decode an MSB-first base-128 varint from `buf`.
///
/// Returns `(value, bytes_consumed)` on success.
///
/// # Errors
///
/// - [`Error::Truncated`] if the buffer ends before the varint terminates.
/// - [`Error::InvalidVarint`] if the varint exceeds 10 bytes (L7 cap).
pub fn decode_varint(buf: &[u8]) -> Result<(u64, usize), Error> {
    let mut val: u64 = 0;
    let mut shift: u32 = 0;
    for (i, &byte) in buf.iter().enumerate() {
        if i >= MAX_VARINT_BYTES {
            return Err(Error::InvalidVarint);
        }
        let payload = (byte & 0x7f) as u64;
        val |= payload << shift;
        if byte & 0x80 == 0 {
            return Ok((val, i + 1));
        }
        shift += 7;
        if shift >= 64 {
            // Prevent overflow on malformed input
            return Err(Error::InvalidVarint);
        }
    }
    Err(Error::Truncated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_boundary_values() {
        let cases = [0u64, 1, 127, 128, 16383, 16384, u64::MAX - 1, u64::MAX];
        for &expected in &cases {
            let encoded = encode_varint(expected);
            let (decoded, consumed) = decode_varint(&encoded).unwrap();
            assert_eq!(decoded, expected, "varint round-trip failed for {expected}");
            assert_eq!(
                consumed,
                encoded.len(),
                "consumed bytes mismatch for {expected}"
            );
        }
    }

    #[test]
    fn invalid_varint_too_long() {
        // 11 bytes, all with continuation bit set
        let buf = [0x80u8; 11];
        assert_eq!(decode_varint(&buf), Err(Error::InvalidVarint));
    }

    #[test]
    fn truncated_varint() {
        // 3 bytes, all with continuation bit set, no terminator
        let buf = [0x80u8; 3];
        assert_eq!(decode_varint(&buf), Err(Error::Truncated));
    }
}
