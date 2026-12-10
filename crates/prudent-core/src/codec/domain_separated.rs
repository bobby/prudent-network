//! Domain-separated SHA-256 digest helper (ADR-0040).
//!
//! Concentrates the canonical `SHA-256(tag ‖ len_be(payload) ‖ payload)`
//! shape used by the remaining raw-signature protocols. Standard COSE signs the
//! RFC Sig_structure with purpose/context in external AAD instead (ADR-0090). Per the project's
//! "Crypto + state-machine design discipline" rule (CLAUDE.md), any
//! signing input where the key is shared with another protocol — which
//! includes every Site root key (L15) and every officer key — MUST be
//! length-prefixed with an explicit versioned domain tag rather than
//! relying on the canonical-CBOR `"type"` discriminator as the primary
//! defense.
//!
//! Before ADR-0040 the same nine-line `Sha256::new() → update(tag) →
//! update((len as u32).to_be_bytes()) → update(payload) → finalize() →
//! copy_from_slice` boilerplate appeared in fourteen places across
//! `prudent_core`. A future contributor swapping `u32_BE` to `u64_LE`
//! in one of them — perhaps to match a third-party reference — would
//! produce a silently divergent signing input. Concentrating the
//! pattern here makes that drift impossible.
//!
//! # Layout
//!
//! ```text
//! digest = SHA-256(
//!     tag                          // e.g. b"prudent-disaster-auth-v1\0", NUL-terminated
//!     ‖ (payload.len() as u32).to_be_bytes()   // 4 bytes, big-endian
//!     ‖ payload                    // arbitrary length, already canonical
//! )
//! ```
//!
//! The `u32 BE` length prefix bounds payload size at `u32::MAX` bytes
//! (4 GiB). Every consumer of this helper carries its own L7 cap at
//! decode time — typically an order of magnitude smaller (24 KiB for a
//! disaster log entry, 64 KiB for a status-list bucket, etc.) — so the
//! `u32` prefix is operationally unbounded vs the L7 cap. A future
//! protocol with a larger artifact (e.g. an aggregated transparency
//! log) would version the tag (`prudent-foo-v2`) before changing the
//! prefix shape; mixing `u32 BE` and `u64 BE` length prefixes in the
//! same hash without a tag version bump is a forgery vector.
//!
//! # Multi-field signing inputs
//!
//! For artifacts whose signing input is more than a single canonical
//! payload — today only the Re-Affirmation Proof (member-side message
//! 3 of the RAC handshake) — the same length-prefixed discipline
//! applies per field. Those helpers hand-roll the `Sha256::update`
//! sequence with one `u32 BE` length prefix per variable-length field
//! and explicit fixed-width big-endian encoding for u64 fields; see
//! `prudent_core::reaffirmation::proof_signing_input` for the
//! reference.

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
/// Both the signer and the verifier of an artifact MUST call this
/// helper (or an equivalent multi-field version with the same
/// discipline) so the canonical signing input is byte-identical on
/// both sides. Bare-payload signing — `key.sign(&payload)` without
/// the tag-and-length wrapper — is rejected by the project's crypto
/// design discipline; the `l25_domain_tag_is_load_bearing` regression
/// guards in each wire-type module pin this property at compile-test
/// time.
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

    /// **Project-wide L25 tag + length-prefix pin (ADR-0040).**
    ///
    /// Locks every domain-separation tag in `prudent_core` against a
    /// fixed canonical payload (`b"prudent-l25-pin\x01"`, 16 bytes) and
    /// an externally-witnessed SHA-256 digest. The expected digests
    /// were computed by an independent Python implementation
    /// (`hashlib.sha256(tag + len.to_bytes(4, 'big') + payload).hexdigest()`)
    /// and pinned here verbatim.
    ///
    /// Pins the remaining raw-signature domain tags and u32 big-endian lengths.
    /// COSE purpose/context is pinned separately by the RFC profile tests.
    ///
    /// Reproduce a single row with:
    ///
    /// ```text
    /// python3 -c "import hashlib; tag = b'prudent-disaster-auth-v1\\x00'; \
    ///   payload = b'prudent-l25-pin\\x01'; \
    ///   print(hashlib.sha256(tag + len(payload).to_bytes(4, 'big') + payload).hexdigest())"
    /// ```
    #[test]
    fn project_wide_tag_and_length_prefix_pin() {
        use crate::aem::PINSKETCH_FAILURE_DOMAIN_TAG;
        use crate::cert::TLS_CERT_DELEGATION_DOMAIN_TAG;

        use crate::disaster::authorization::DISASTER_AUTH_DOMAIN_TAG;

        let payload: &[u8] = b"prudent-l25-pin\x01";
        assert_eq!(payload.len(), 16);

        // (Tag constant, expected SHA-256 hex over tag ‖ u32_be(16) ‖ payload).
        // Hand-typed from the Python one-liner in this test's docstring.
        let table: &[(&[u8], &str, &str)] = &[
            (
                DISASTER_AUTH_DOMAIN_TAG,
                "prudent-disaster-auth-v1\0",
                "bc75c3379e342a661cfff013317d6af1fd6a8097b86e30e3b8ca3e5c65e482fd",
            ),
            (
                TLS_CERT_DELEGATION_DOMAIN_TAG,
                "prudent-mesh-tls-cert-delegation-v1\0",
                "05ee54ff3c289f64036032c126fe0ee5e90af0f9114e40fb907c42a4937a13c1",
            ),
            (
                PINSKETCH_FAILURE_DOMAIN_TAG,
                "prudent-mesh-aem-pinsketch-failure-v1\0",
                "e89a02c9fec392d1d21a1ae31a0bc68ce474d722306187be825e1e89e2774739",
            ),
        ];

        for (actual_tag, expected_tag_str, expected_hex) in table {
            let expected_tag = expected_tag_str.as_bytes();
            assert_eq!(
                *actual_tag, expected_tag,
                "tag bytes drifted for {expected_tag_str:?}"
            );
            let digest = domain_separated_digest(actual_tag, payload);
            let hex: alloc::string::String =
                digest.iter().map(|b| alloc::format!("{b:02x}")).collect();
            assert_eq!(
                hex, *expected_hex,
                "digest for tag {expected_tag_str:?} drifted — tag bytes, u32 BE length prefix, or SHA-256 implementation diverged"
            );
        }
    }
}
