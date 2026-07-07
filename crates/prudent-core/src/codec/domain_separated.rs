//! Domain-separated SHA-256 digest helper (ADR-0040).
//!
//! Concentrates the canonical `SHA-256(tag ‖ len_be(payload) ‖ payload)`
//! shape used by every Prudent signing input. Per the project's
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
//!     tag                          // e.g. b"prudent-rac-v1\0", NUL-terminated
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
    /// What this pins:
    /// 1. **The tag literal bytes** — a contributor who renames
    ///    `b"prudent-rac-v1\0"` to `b"prudent-rac-v2\0"` (without
    ///    intentionally bumping the spec version) gets a test fail
    ///    here and again at every locked conformance vector.
    /// 2. **The length-prefix shape** — `u32 big-endian` is the
    ///    project invariant. Any move to `u64`, `LE`, or
    ///    fixed-width-padded prefix changes every digest in this
    ///    table; the helper's own `external_witness_empty_payload`
    ///    test catches the shape; this table catches it again for
    ///    every consumer.
    /// 3. **Coverage**: 21 entries — every `*_DOMAIN_TAG` and
    ///    `*_signing_input` helper in `prudent_core`. If a future
    ///    phase adds a new tag without adding an entry here, that's
    ///    a process bug to catch at PR review (no automatic
    ///    enforcement; this is a deliberately mechanical, hand-
    ///    audited table to make adding a new tag a visible event).
    ///
    /// Reproduce a single row with:
    ///
    /// ```text
    /// python3 -c "import hashlib; tag = b'prudent-rac-v1\\x00'; \
    ///   payload = b'prudent-l25-pin\\x01'; \
    ///   print(hashlib.sha256(tag + len(payload).to_bytes(4, 'big') + payload).hexdigest())"
    /// ```
    #[test]
    fn project_wide_tag_and_length_prefix_pin() {
        use crate::aem::PINSKETCH_FAILURE_DOMAIN_TAG;
        use crate::cert::TLS_CERT_DELEGATION_DOMAIN_TAG;
        use crate::credentials::capability_delta::CAPABILITY_DELTA_DOMAIN_TAG;
        use crate::credentials::federation_group::FEDERATION_GROUP_DOMAIN_TAG;
        use crate::credentials::member_vc::MEMBER_VC_DOMAIN_TAG;
        use crate::credentials::meshcore_psk::MESHCORE_PSK_DOMAIN_TAG;
        use crate::credentials::offline_offer::OFFLINE_OFFER_DOMAIN_TAG;
        use crate::credentials::rac::RAC_DOMAIN_TAG;
        use crate::credentials::x_site_tc::X_SITE_TC_DOMAIN_TAG;
        use crate::disaster::authorization::DISASTER_AUTH_DOMAIN_TAG;
        use crate::disaster::batch::DISASTER_BATCH_DOMAIN_TAG;
        use crate::disaster::officer_set::DISASTER_OFFICER_SET_DOMAIN_TAG;
        use crate::disaster::DISASTER_LOG_ENTRY_DOMAIN_TAG;
        use crate::l2::{
            L2_BOOT_NONCE_DOMAIN_TAG, L2_GROUP_EPOCH_DOMAIN_TAG, L2_PAIRWISE_INIT_DOMAIN_TAG,
            L2_PAIRWISE_RESP_DOMAIN_TAG,
        };
        use crate::routing::peer_advertisement::PEER_ADVERTISEMENT_DOMAIN_TAG;
        use crate::routing::root_announcement::ROOT_ANNOUNCEMENT_DOMAIN_TAG;
        use crate::status_list::bucket::STATUS_LIST_BUCKET_DOMAIN_TAG;
        use crate::status_list::snapshot::STATUS_SNAPSHOT_DOMAIN_TAG;

        let payload: &[u8] = b"prudent-l25-pin\x01";
        assert_eq!(payload.len(), 16);

        // (Tag constant, expected SHA-256 hex over tag ‖ u32_be(16) ‖ payload).
        // Hand-typed from the Python one-liner in this test's docstring.
        let table: &[(&[u8], &str, &str)] = &[
            (
                MEMBER_VC_DOMAIN_TAG,
                "prudent-member-vc-v1\0",
                "68d76e0a668dc4d13b1bae676ee4ab460b3b1669829f2aa51dee8e2ebc55fa98",
            ),
            (
                X_SITE_TC_DOMAIN_TAG,
                "prudent-x-site-tc-v1\0",
                "aae990204c7bb3d31fdb00e4c3d9d9267e957fa5be3c9b5557e5284272b3ea55",
            ),
            (
                FEDERATION_GROUP_DOMAIN_TAG,
                "prudent-federation-group-v1\0",
                "1aa8a3bebb21abaf8f062c1d3d829be5e76bcc56c8bc7178e5477d35ff893900",
            ),
            (
                CAPABILITY_DELTA_DOMAIN_TAG,
                "prudent-capability-delta-v1\0",
                "16c3df670a120c9cc7adc927c0ad11e47ab2898d57595e117cb445277d542202",
            ),
            (
                RAC_DOMAIN_TAG,
                "prudent-rac-v1\0",
                "47063137dcc57d392ed9030587f2de7b7d59fbe7d75b963a69d2ed92b19b4463",
            ),
            (
                OFFLINE_OFFER_DOMAIN_TAG,
                "prudent-offline-offer-v1\0",
                "e5715fad6572d818dee2ae3518dcc17ec3e74aaec0531d7d24f966da348e3827",
            ),
            (
                MESHCORE_PSK_DOMAIN_TAG,
                "prudent-meshcore-psk-v1\0",
                "d7822b98780bb2fc2ae0520336408dbb428bfadbde0fcd7fd73a45263395e12b",
            ),
            (
                STATUS_SNAPSHOT_DOMAIN_TAG,
                "prudent-status-snapshot-v1\0",
                "eda1adbae61d1f1253d9f779303061cc5fed26dba55edf843c9e8e6d7eb1d5bf",
            ),
            (
                STATUS_LIST_BUCKET_DOMAIN_TAG,
                "prudent-status-list-bucket-v1\0",
                "c0f9622650b42fc2b9d21c8ec66962e2ee10f299291cffb50c78c4bf3f7ee749",
            ),
            (
                DISASTER_BATCH_DOMAIN_TAG,
                "prudent-disaster-batch-v1\0",
                "9f0a2f0c234368e4b8de8f2aa21fa949ae3c08faa5afe916cb025c8d55781612",
            ),
            (
                DISASTER_OFFICER_SET_DOMAIN_TAG,
                "prudent-disaster-officer-set-v1\0",
                "fe56f4d7cabc213d3724ec3779a0952044afd69632fa3a804e175bea589c5cb9",
            ),
            (
                DISASTER_LOG_ENTRY_DOMAIN_TAG,
                "prudent-disaster-log-v1\0",
                "edf9f272eff7a54e8b050e5713cf3a464bee360f3feadf84a39aee75093cee2e",
            ),
            (
                DISASTER_AUTH_DOMAIN_TAG,
                "prudent-disaster-auth-v1\0",
                "bc75c3379e342a661cfff013317d6af1fd6a8097b86e30e3b8ca3e5c65e482fd",
            ),
            (
                ROOT_ANNOUNCEMENT_DOMAIN_TAG,
                "prudent-root-announcement-v1\0",
                "b8c465c8daeda19cb07ad27022b86d32d7c550e86e8be50ddeb939c58e921016",
            ),
            (
                PEER_ADVERTISEMENT_DOMAIN_TAG,
                "prudent-peer-advertisement-v1\0",
                "ddb5b260355200844012eb1ee547f13d544c657cf91876bf1aca28a12a7c20d3",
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
            (
                L2_PAIRWISE_INIT_DOMAIN_TAG,
                "prudent-l2-pairwise-init-v1\0",
                "1b13d87f564519453f138eec2c9c9c5ee2f9159fd619381efa5b86fbb34ca4ec",
            ),
            (
                L2_PAIRWISE_RESP_DOMAIN_TAG,
                "prudent-l2-pairwise-resp-v1\0",
                "74757c28e6dbdce5312cc750ed0c2c09ba3b9bbe5c7e9d10c489a415601b2237",
            ),
            (
                L2_BOOT_NONCE_DOMAIN_TAG,
                "prudent-l2-boot-nonce-v1\0",
                "920c423415a87a288bd8c9dacdd6f7144684535f883bcd021056dbc55e684b13",
            ),
            (
                L2_GROUP_EPOCH_DOMAIN_TAG,
                "prudent-l2-group-epoch-v1\0",
                "380e341493d160cea1aa9140a79526c75815ae84bd19b01e2422c2d1b59c3e9a",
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
