//! Domain-separated SHA-256 commitments (ADR-0040).
//!
//! The digest binds an explicit tag and a single length-prefixed payload.
//! A commitment alone is not the protocol's raw signing input. Shared-key
//! raw signing uses literal purpose tags in the bytes delivered to the
//! signing algorithm (L25). Standard COSE uses its RFC Sig_structure and
//! authenticated purpose/context instead (ADR-0087).

use sha2::{Digest, Sha256};

/// Width of the length prefix this helper writes — 4 bytes, big-endian.
///
/// Locked here so any future refactor either (a) keeps the same shape,
/// or (b) version-bumps every consumer's domain tag in lockstep.
pub const DOMAIN_SEP_LEN_PREFIX_BYTES: usize = 4;

/// Compute the canonical 32-byte SHA-256 digest over a domain-tagged,
/// length-prefixed payload.
///
/// The hash input is `tag ‖ (payload.len() as u32).to_be_bytes() ‖ payload`.
///
#[inline]
pub fn domain_separated_digest(tag: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(tag);
    h.update((payload.len() as u32).to_be_bytes());
    h.update(payload);
    let out = h.finalize();
    let mut a = [0u8; 32];
    a.copy_from_slice(&out);
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    /// External witness: the digest of the empty payload under a
    /// fixed tag. Pin a hex value so a port to Go (or any future
    /// implementation) can byte-equality check both the tag-and-length
    /// shape AND the SHA-256 implementation without needing to
    /// generate a payload first.
    ///
    /// Reproduce with:
    ///
    /// ```text
    /// python3 -c "import hashlib; \
    ///   print(hashlib.sha256(b'prudent-test-v1\\x00' + (0).to_bytes(4, 'big') + b'').hexdigest())"
    /// ```
    #[test]
    fn external_witness_empty_payload_under_test_tag() {
        let digest = domain_separated_digest(b"prudent-test-v1\0", b"");
        // Hand-typed from the Python one-liner above. If this fails on
        // a port, either the tag bytes, the length-prefix shape, or
        // the SHA-256 implementation diverged.
        let expected: [u8; 32] = [
            0x82, 0x9a, 0xf7, 0x50, 0xd5, 0x5f, 0x24, 0x91, 0x71, 0xdb, 0x31, 0xb4, 0xd0, 0xe1,
            0x50, 0x2d, 0xfb, 0x0d, 0x98, 0x43, 0x26, 0x5d, 0x4e, 0xee, 0x01, 0x66, 0xbd, 0x98,
            0xda, 0xb3, 0x6b, 0x4f,
        ];
        assert_eq!(
            digest, expected,
            "domain_separated_digest layout drifted — tag bytes, u32 BE length prefix, or SHA-256 diverged"
        );
    }

    #[test]
    fn length_prefix_is_load_bearing() {
        // `nonce=b"abc" ‖ ts=...` must be distinguishable from
        // `nonce=b"ab" ‖ ts'=c...` even under the same tag.
        let a = domain_separated_digest(b"prudent-test-v1\0", b"abc");
        let b = domain_separated_digest(b"prudent-test-v1\0", b"abcd");
        assert_ne!(a, b, "length-extension must change the digest");
    }

    #[test]
    fn tag_is_load_bearing() {
        let a = domain_separated_digest(b"prudent-test-v1\0", b"same payload");
        let b = domain_separated_digest(b"prudent-test-v2\0", b"same payload");
        assert_ne!(a, b, "tag swap must change the digest");
    }
}
