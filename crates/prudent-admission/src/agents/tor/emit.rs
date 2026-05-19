//! Tor v3 `authorized_clients/*.auth` file format
//! (Phase 1C.4 / ADR-0028).
//!
//! Per the Tor manual + the v3 onion-service authorized-clients
//! discipline, each file in `HiddenServiceDir/authorized_clients/`
//! contains one line:
//!
//! ```text
//! descriptor:x25519:<BASE32_UPPER_NO_PAD_of_32_byte_x25519_pubkey>
//! ```
//!
//! Filename is operator-chosen; Tor reads any `*.auth` in the
//! directory. This module emits one line of content, callers map
//! filenames + filesystem.

use base32::Alphabet;

/// Format used by Tor v3 for the client-auth line.
pub const TOR_AUTH_PREFIX: &str = "descriptor:x25519:";

/// File extension Tor v3 expects for auth clients.
pub const TOR_AUTH_EXT: &str = "auth";

/// Render a 32-byte x25519 public key into the
/// `descriptor:x25519:<BASE32_UPPER_NO_PAD>` line Tor expects.
///
/// Output is exactly 70 ASCII bytes:
/// - 18 bytes for `descriptor:x25519:`
/// - 52 bytes for base32-encoded 32-byte input (RFC 4648, uppercase,
///   no padding).
pub fn render_auth_line(x25519_pubkey: &[u8; 32]) -> String {
    let mut s = String::with_capacity(TOR_AUTH_PREFIX.len() + 52);
    s.push_str(TOR_AUTH_PREFIX);
    s.push_str(&base32::encode(
        Alphabet::Rfc4648 { padding: false },
        x25519_pubkey,
    ));
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_auth_line_shape() {
        let key = [0u8; 32];
        let line = render_auth_line(&key);
        assert_eq!(line.len(), 70);
        assert!(line.starts_with(TOR_AUTH_PREFIX));
        let suffix = &line[TOR_AUTH_PREFIX.len()..];
        // base32 RFC 4648 uppercase alphabet: A-Z + 2-7.
        for c in suffix.chars() {
            assert!(
                c.is_ascii_uppercase() || ('2'..='7').contains(&c),
                "non-base32 character: {c}"
            );
        }
    }

    #[test]
    fn render_auth_line_distinct_keys_distinct_lines() {
        let a = render_auth_line(&[0x11; 32]);
        let b = render_auth_line(&[0x22; 32]);
        assert_ne!(a, b);
    }

    #[test]
    fn render_auth_line_round_trip_via_base32_decode() {
        let key = [0xAB; 32];
        let line = render_auth_line(&key);
        let suffix = &line[TOR_AUTH_PREFIX.len()..];
        let decoded = base32::decode(Alphabet::Rfc4648 { padding: false }, suffix).expect("decode");
        assert_eq!(decoded, key.to_vec());
    }
}
