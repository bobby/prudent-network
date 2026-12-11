//! Provisional Prudent X.509 OIDs. Four long-term keys and one bounded
//! COSE TLS key delegation. The five custom extensions are non-critical;
//! only Prudent's strict verifier interprets this private certificate profile.
//! PEN 99999 remains provisional; no public-WebPKI compatibility is claimed.

use der::oid::ObjectIdentifier;

/// RFC 9881 ML-DSA-44 signature/public-key identifier. Parameters absent.
pub const OID_MLDSA44: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.17");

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

/// Bounded standard COSE_Sign TLS key delegation (ADR-0108/0109).
/// This provisional OID carries no raw-signature or classical-key fallback.
pub const OID_PRUDENT_TLS_EXT_KEY_DELEGATION: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.99999.1.1.5");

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
            OID_PRUDENT_TLS_EXT_KEY_DELEGATION.to_string(),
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
            OID_PRUDENT_TLS_EXT_KEY_DELEGATION,
        ];
        for (i, a) in oids.iter().enumerate() {
            for b in &oids[i + 1..] {
                assert_ne!(a, b, "OIDs must be distinct");
            }
        }
    }

    #[test]
    fn mldsa44_oid_pin() {
        assert_eq!(OID_MLDSA44.to_string(), "2.16.840.1.101.3.4.3.17");
    }
}
