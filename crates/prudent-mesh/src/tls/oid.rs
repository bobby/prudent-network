//! X.509 custom-extension OIDs for the prudent-mesh hybrid cert
//! (Phase 2C.3, ADR-0050).
//!
//! The hybrid cert carries five custom non-critical extensions:
//!
//! | OID | Content |
//! |-----|---------|
//! | [`OID_PRUDENT_TLS_EXT_LONG_TERM_ED25519_PUB`] | 32-byte raw Ed25519 public key |
//! | [`OID_PRUDENT_TLS_EXT_LONG_TERM_MLDSA44_PUB`] | 1312-byte raw ML-DSA-44 public key |
//! | [`OID_PRUDENT_TLS_EXT_LONG_TERM_X25519_PUB`] | 32-byte raw X25519 public key |
//! | [`OID_PRUDENT_TLS_EXT_LONG_TERM_MLKEM768_PUB`] | 1184-byte raw ML-KEM-768 public key |
//! | [`OID_PRUDENT_TLS_EXT_HYBRID_DELEGATION_SIG`] | `HybridSignature44` (Ed25519 ‖ ML-DSA-44) over the `prudent-mesh-tls-cert-delegation-v1` signing input |
//!
//! All five OIDs live under the **provisional** arc
//! `1.3.6.1.4.1.99999.1.1.<n>` (n ∈ {1,…,5}). The arc `99999` is a
//! placeholder Private Enterprise Number; the Prudent project does
//! not own a real PEN yet. When a PEN is registered (during the v1
//! conformance-freeze process), every OID here moves to the real arc
//! in lockstep — and every conformance vector that captures the cert
//! DER respins. The tag prefix in
//! [`prudent_core::cert::TLS_CERT_DELEGATION_DOMAIN_TAG`] is
//! independent of the OID arc: it pins the signing-input shape; the
//! OID pins where the resulting signature lives on the wire.
//!
//! # Why non-critical extensions
//!
//! We initially proposed marking these critical (so a non-prudent-
//! mesh validator would reject the cert by definition), but rustls
//! itself rejects unrecognised critical extensions BEFORE delegating
//! to a custom `ServerCertVerifier` — i.e., our own configs would
//! refuse our own certs. The interop-accident risk that motivated
//! criticality is mitigated by other means: the cert's SubjectCN is
//! an IPv6 ULA address (`fdXX:...`), the SAN is an IP entry (not a
//! DNS name), no chain to a standard trust root exists, and the
//! prudent-mesh verifier is the only path that uses these OIDs. See
//! the matching comment on `cert::ext_with_octet_string`.

use der::oid::ObjectIdentifier;

/// 32-byte raw long-term Ed25519 public key. Same key as the one in
/// the four-pubkey thumbprint per L15 / `PROTOCOLS.md §4.1`.
pub const OID_PRUDENT_TLS_EXT_LONG_TERM_ED25519_PUB: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.99999.1.1.1");

/// 1312-byte raw long-term ML-DSA-44 public key.
pub const OID_PRUDENT_TLS_EXT_LONG_TERM_MLDSA44_PUB: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.99999.1.1.2");

/// 32-byte raw long-term X25519 public key.
pub const OID_PRUDENT_TLS_EXT_LONG_TERM_X25519_PUB: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.99999.1.1.3");

/// 1184-byte raw long-term ML-KEM-768 public key.
pub const OID_PRUDENT_TLS_EXT_LONG_TERM_MLKEM768_PUB: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.99999.1.1.4");

/// `HybridSignature44` over `prudent_core::cert::tls_cert_delegation_signing_input`
/// — wire format: `ed25519_sig (64 bytes) ‖ mldsa44_sig (2420 bytes)`.
///
/// The signing key is the **long-term** hybrid Ed25519 + ML-DSA-44
/// pair; the signed payload is the domain-separated digest binding
/// the dedicated TLS Ed25519 pubkey + the L15-derived IPv6 address +
/// the cert's `not_after` validity bound (ADR-0050).
pub const OID_PRUDENT_TLS_EXT_HYBRID_DELEGATION_SIG: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.99999.1.1.5");

/// Wire-format length of the hybrid delegation signature:
/// `ED25519_SIG_LEN (64) + MLDSA44_SIG_LEN (2420)`.
///
/// The verifier rejects an extension of any other length (L7).
pub const HYBRID_DELEGATION_SIG_LEN: usize = 64 + 2420;

#[cfg(test)]
mod tests {
    use super::*;

    /// Pin the five OIDs as dotted-decimal strings — if a future
    /// contributor "tidies" them to a different arc this test fails.
    #[test]
    fn oid_arc_is_pinned() {
        assert_eq!(
            OID_PRUDENT_TLS_EXT_LONG_TERM_ED25519_PUB.to_string(),
            "1.3.6.1.4.1.99999.1.1.1",
        );
        assert_eq!(
            OID_PRUDENT_TLS_EXT_LONG_TERM_MLDSA44_PUB.to_string(),
            "1.3.6.1.4.1.99999.1.1.2",
        );
        assert_eq!(
            OID_PRUDENT_TLS_EXT_LONG_TERM_X25519_PUB.to_string(),
            "1.3.6.1.4.1.99999.1.1.3",
        );
        assert_eq!(
            OID_PRUDENT_TLS_EXT_LONG_TERM_MLKEM768_PUB.to_string(),
            "1.3.6.1.4.1.99999.1.1.4",
        );
        assert_eq!(
            OID_PRUDENT_TLS_EXT_HYBRID_DELEGATION_SIG.to_string(),
            "1.3.6.1.4.1.99999.1.1.5",
        );
    }

    /// All five OIDs are distinct.
    #[test]
    fn oids_are_distinct() {
        let oids = [
            OID_PRUDENT_TLS_EXT_LONG_TERM_ED25519_PUB,
            OID_PRUDENT_TLS_EXT_LONG_TERM_MLDSA44_PUB,
            OID_PRUDENT_TLS_EXT_LONG_TERM_X25519_PUB,
            OID_PRUDENT_TLS_EXT_LONG_TERM_MLKEM768_PUB,
            OID_PRUDENT_TLS_EXT_HYBRID_DELEGATION_SIG,
        ];
        for (i, a) in oids.iter().enumerate() {
            for b in &oids[i + 1..] {
                assert_ne!(a, b, "OIDs must be distinct");
            }
        }
    }

    #[test]
    fn delegation_sig_length_pin() {
        assert_eq!(HYBRID_DELEGATION_SIG_LEN, 2484);
    }
}
