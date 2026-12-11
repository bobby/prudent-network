//! Assertion helpers shared across the conformance test set.
//!
//! Two patterns dominate:
//!
//! 1. **Round-trip canonicality**: decode `bytes` → re-encode → assert
//!    byte-identity. Used by the codec vector tests.
//! 2. **Oracle byte-equality**: two implementations produce a byte
//!    blob over the same input; assert they match. Used by the KAT
//!    oracle tests (prudent-core's `ml-dsa` vs independent
//!    `libcrux-ml-dsa`).

/// Assert that two byte slices match. Panics on mismatch with a
/// helpful diff-style message containing the first divergent index
/// and the diverging bytes.
pub fn assert_bytes_eq(left: &[u8], right: &[u8], context: &str) {
    if left == right {
        return;
    }
    let first_diff = left
        .iter()
        .zip(right.iter())
        .position(|(a, b)| a != b)
        .unwrap_or(left.len().min(right.len()));
    panic!(
        "byte-equality assertion failed [{context}]: lengths {} vs {}; first diff at index {} \
         (left={:#04x?} right={:#04x?})",
        left.len(),
        right.len(),
        first_diff,
        left.get(first_diff),
        right.get(first_diff),
    );
}

/// Assert that `encode(decode(bytes)) == bytes`. The decoder/encoder
/// are taken as closures so this helper composes with any
/// type-specific pair (codec::cose envelopes, codec::cbor values, …).
pub fn assert_roundtrip<T>(
    bytes: &[u8],
    decode: impl Fn(&[u8]) -> Result<T, String>,
    encode: impl Fn(&T) -> Result<Vec<u8>, String>,
    context: &str,
) {
    let value = decode(bytes).unwrap_or_else(|e| panic!("decode failed [{context}]: {e}"));
    let re_encoded = encode(&value).unwrap_or_else(|e| panic!("encode failed [{context}]: {e}"));
    assert_bytes_eq(&re_encoded, bytes, context);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assert_bytes_eq_passes_on_match() {
        assert_bytes_eq(b"abc", b"abc", "test");
    }

    #[test]
    #[should_panic(expected = "byte-equality assertion failed")]
    fn assert_bytes_eq_panics_on_mismatch() {
        assert_bytes_eq(b"abc", b"abd", "test");
    }

    #[test]
    fn assert_roundtrip_succeeds_on_identity() {
        assert_roundtrip(
            b"hello",
            |b| Ok(b.to_vec()),
            |v: &Vec<u8>| Ok(v.clone()),
            "identity",
        );
    }
}
