//! Hybrid TLS-cert delegation signing-input helper (Phase 2C.3, ADR-0050).
//!
//! Prudent Mesh's inter-peer TLS handshake (`MESH_ROUTING.md §4.1`) uses
//! a **dedicated TLS Ed25519 keypair** as the cert's
//! `SubjectPublicKeyInfo`, separate from the node's long-term hybrid
//! Ed25519 + ML-DSA-44 identity. This separation is load-bearing for
//! L25: the long-term Ed25519 key is already shared across at least
//! four signing contexts (member VC, RAC, RootAnnouncement,
//! PeerAdvertisement); reusing it for the per-handshake TLS 1.3
//! `CertificateVerify` proof-of-possession would introduce a fifth
//! shared-context that is governed by a non-Prudent protocol's signing-
//! input format (RFC 8446 §4.4.3, `"TLS 1.3, server
//! CertificateVerify\\x00…transcript_hash"`).
//!
//! The hybrid delegation signature in the cert's custom extension
//! cryptographically binds the dedicated TLS Ed25519 pubkey into the
//! long-term identity at a specific IPv6 address and `not_after`
//! validity bound. The signing input is the domain-separated digest
//! computed here.
//!
//! # Signing input
//!
//! ```text
//! payload = tls_ed25519_pub                          //  32 bytes
//!         ‖ ipv6_address                              //  16 bytes
//!         ‖ not_after_unix_secs.to_be_bytes()         //   8 bytes (big-endian u64)
//!
//! digest  = domain_separated_digest(
//!     tag      = b"prudent-mesh-tls-cert-delegation-v1\\x00"
//!     payload  = payload (56 bytes, fixed-width)
//! )
//! ```
//!
//! Every field is fixed-width, so the SHA-256 input length is constant
//! (4-byte BE length prefix + 56 = 60 bytes after the tag). A future
//! protocol revision that wants to add a field (e.g. `not_before`)
//! version-bumps the tag to `-v2` and includes the new field in the
//! payload concatenation; the verifier is then strict about which
//! version it accepts.
//!
//! # Why this lives in prudent-core
//!
//! The same module pattern as [`crate::routing`]: the signing-input
//! helper is in `prudent-core` so both signer (`prudent-mesh::tls::cert`
//! builder) and verifier (`prudent-mesh::tls::verifier`) consume the
//! same canonical bytes. The cert *structure* (X.509 DER) lives in
//! `prudent-mesh` because it depends on `rcgen` / `x509-cert` /
//! `rustls::pki_types`, none of which belong on `prudent-core`'s
//! dependency surface.

use crate::codec::domain_separated_digest;

// ADR-0108's successor contract. The raw helper below is removed with the
// immediately following runtime migration; it is still used by today's TLS.
mod delegation;
pub use delegation::{
    TlsDelegationError, TlsKeyDelegation, MAX_TLS_DELEGATION_ENVELOPE_BYTES,
    MAX_TLS_DELEGATION_PAYLOAD_BYTES, MAX_TLS_UNIX_SECONDS, TLS_MLDSA44_SIGNATURE_SCHEME,
};

/// Domain tag for the hybrid TLS-cert delegation signing input.
///
/// This is the project-wide L25 tag for binding a dedicated TLS
/// Ed25519 keypair into the long-term identity at a specific IPv6
/// address and validity-end timestamp. Listed in the
/// `project_wide_tag_and_length_prefix_pin` test in
/// [`crate::codec::domain_separated`] so any future drift in the tag
/// bytes, the `u32 BE` length-prefix shape, or the SHA-256 layout is
/// caught at test time.
pub const TLS_CERT_DELEGATION_DOMAIN_TAG: &[u8] = b"prudent-mesh-tls-cert-delegation-v1\0";

/// Length of the fixed-width signing-input payload, in bytes.
///
/// `tls_ed25519_pub (32) ‖ ipv6_address (16) ‖ not_after_be (8)`.
/// Exposed as a constant so the conformance test can assert the
/// payload-shape pin alongside the tag pin.
pub const TLS_CERT_DELEGATION_PAYLOAD_LEN: usize = 32 + 16 + 8;

/// Compute the canonical signing-input digest for the hybrid TLS-cert
/// delegation signature.
///
/// The dedicated TLS Ed25519 public key `tls_ed25519_pub` is bound to
/// the long-term identity at IPv6 address `ipv6_address` until UNIX
/// time `not_after_unix_secs`. The caller's long-term Ed25519 +
/// ML-DSA-44 keys produce a hybrid signature over this digest using
/// [`crate::crypto::hybrid::sign_hybrid_44`].
///
/// The verifier reconstructs the same digest from the values it
/// extracts from the cert + its own knowledge of the network GID
/// (to re-derive the expected IPv6 address from the four-pubkey
/// thumbprint) and re-runs the hybrid verify against the same digest.
/// Any drift on any of the three fields → digest mismatch → verify
/// fail → handshake aborts.
pub fn tls_cert_delegation_signing_input(
    tls_ed25519_pub: &[u8; 32],
    ipv6_address: &[u8; 16],
    not_after_unix_secs: u64,
) -> [u8; 32] {
    let mut payload = [0u8; TLS_CERT_DELEGATION_PAYLOAD_LEN];
    payload[0..32].copy_from_slice(tls_ed25519_pub);
    payload[32..48].copy_from_slice(ipv6_address);
    payload[48..56].copy_from_slice(&not_after_unix_secs.to_be_bytes());
    domain_separated_digest(TLS_CERT_DELEGATION_DOMAIN_TAG, &payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_length_pin() {
        // The three fixed-width fields sum to 56 bytes. If a future
        // change reorders or adds a field, this constant moves; any
        // drift between the public constant + the per-call
        // construction is caught at test time.
        assert_eq!(TLS_CERT_DELEGATION_PAYLOAD_LEN, 56);
    }

    #[test]
    fn signing_input_changes_with_each_field() {
        let zero_pub = [0u8; 32];
        let zero_addr = [0u8; 16];
        let baseline = tls_cert_delegation_signing_input(&zero_pub, &zero_addr, 0);

        // Bump `tls_ed25519_pub` byte 0.
        let mut p = zero_pub;
        p[0] = 1;
        let with_pub = tls_cert_delegation_signing_input(&p, &zero_addr, 0);
        assert_ne!(baseline, with_pub, "tls_ed25519_pub must be in the digest");

        // Bump `ipv6_address` byte 0.
        let mut a = zero_addr;
        a[0] = 1;
        let with_addr = tls_cert_delegation_signing_input(&zero_pub, &a, 0);
        assert_ne!(baseline, with_addr, "ipv6_address must be in the digest");

        // Bump `not_after_unix_secs`.
        let with_ts = tls_cert_delegation_signing_input(&zero_pub, &zero_addr, 1);
        assert_ne!(
            baseline, with_ts,
            "not_after_unix_secs must be in the digest"
        );
    }

    #[test]
    fn signing_input_is_deterministic() {
        let pubkey = [0x42u8; 32];
        let addr = [0xfdu8; 16];
        let ts: u64 = 1_900_000_000;
        let a = tls_cert_delegation_signing_input(&pubkey, &addr, ts);
        let b = tls_cert_delegation_signing_input(&pubkey, &addr, ts);
        assert_eq!(a, b);
    }

    /// External witness — keep the layout byte-portable to the
    /// second-implementation gate (Go). Reproduce with:
    ///
    /// ```text
    /// python3 -c "import hashlib; \
    ///   tag = b'prudent-mesh-tls-cert-delegation-v1\\x00'; \
    ///   payload = b'\\x00' * 56; \
    ///   print(hashlib.sha256(tag + (56).to_bytes(4, 'big') + payload).hexdigest())"
    /// ```
    #[test]
    fn external_witness_all_zero_payload() {
        let zero_pub = [0u8; 32];
        let zero_addr = [0u8; 16];
        let digest = tls_cert_delegation_signing_input(&zero_pub, &zero_addr, 0);
        // Hand-typed from the Python one-liner above. If this fails,
        // either the tag bytes, the payload concatenation order, the
        // length prefix shape, or the SHA-256 implementation diverged.
        let expected: [u8; 32] = [
            0xd0, 0xaf, 0x10, 0xb7, 0xa2, 0x20, 0x8e, 0x7c, 0x65, 0x7a, 0xa0, 0xea, 0x26, 0xe9,
            0xff, 0x6d, 0xf1, 0x0f, 0x1f, 0x25, 0xab, 0x3c, 0x00, 0x4b, 0x91, 0xdb, 0xb0, 0x78,
            0x76, 0x24, 0x5e, 0xd5,
        ];
        assert_eq!(
            digest, expected,
            "tls_cert_delegation_signing_input layout drifted — \
             tag bytes, payload concat order, length prefix, or SHA-256 diverged"
        );
    }
}
