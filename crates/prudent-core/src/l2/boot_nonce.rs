//! Boot-nonce announcement control frame (ADR-0084 §3,
//! `PROTOCOLS.md §9.6`, control tag 0x03).
//!
//! Per-sender group traffic keys are derived as
//! `KDF(DEK_epoch, src_mac ‖ boot_nonce)`; the 8-byte boot nonce is
//! drawn once per boot (caller-supplied randomness, L26) and announced
//! in this signed frame so N senders never share a nonce space and a
//! reboot never reuses a counter under the same traffic key.
//!
//! Replay of an old announcement is a DoS-only concern (the sender
//! never reuses a nonce, so no key/nonce reuse arises), but receivers
//! still gate on `issued_at_ms` monotonicity per sender and count
//! non-monotonic replays as drops (L11) so a key-flip drop storm can't
//! be induced.

use alloc::string::ToString;
use alloc::vec::Vec;

use dcbor::{Map, CBOR};

use super::{extract_mac, L2WireError, MacAddr, BOOT_NONCE_LEN};
use crate::codec::cose::HybridEnvelope44;
use crate::codec::domain_separated_digest;
use crate::credentials::{
    extract_bytes, extract_bytes32, extract_protocol_version, extract_string_capped, extract_u64,
    insert_bytes, open_map_with_limit, MAX_TYPE_DISCRIMINATOR_LEN,
};
use crate::crypto::hybrid::HybridSignature44;

/// L25 domain-separation tag for [`BootNonceAnnouncement`] signing.
/// Pinned in the project-wide table in `codec::domain_separated`.
pub const L2_BOOT_NONCE_DOMAIN_TAG: &[u8] = b"prudent-l2-boot-nonce-v1\0";

/// Compute the 32-byte digest the sender's hybrid pair signs for a
/// [`BootNonceAnnouncement`]. Both signer and verifier call this
/// helper (L25).
pub fn boot_nonce_signing_input(canonical_payload: &[u8]) -> [u8; 32] {
    domain_separated_digest(L2_BOOT_NONCE_DOMAIN_TAG, canonical_payload)
}

/// Boot-nonce announcement (control tag 0x03).
///
/// # Wire layout (canonical dCBOR map)
///
/// | key | shape | meaning |
/// |-----|-------|---------|
/// | `v` | uint | 1 |
/// | `type` | tstr | `"l2_boot_nonce"` |
/// | `sender_thumbprint` | bstr .size 32 | sender's L15 four-pubkey thumbprint |
/// | `src_mac` | bstr .size 6 | sender's originator MAC |
/// | `boot_nonce` | bstr .size 8 | fresh per-boot nonce |
/// | `issued_at_ms` | uint .size 8 | epoch ms; receivers require per-sender monotonicity |
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BootNonceAnnouncement {
    pub sender_thumbprint: [u8; 32],
    pub src_mac: MacAddr,
    pub boot_nonce: [u8; BOOT_NONCE_LEN],
    pub issued_at_ms: u64,
}

impl BootNonceAnnouncement {
    /// Canonical dCBOR encoding — the byte sequence the
    /// L25-domain-separated signing input wraps.
    pub fn encode_payload(&self) -> Vec<u8> {
        let cbor: CBOR = self.to_map().into();
        cbor.to_cbor_data()
    }

    /// Wrap in a [`HybridEnvelope44`]; signature MUST be over
    /// [`boot_nonce_signing_input`] of the canonical payload.
    pub fn encode_to_envelope(&self, signature: HybridSignature44) -> HybridEnvelope44 {
        HybridEnvelope44 {
            payload: self.encode_payload(),
            signature,
        }
    }

    /// Decode from an envelope. Does NOT verify the signature.
    pub fn decode_from_envelope(env: &HybridEnvelope44) -> Result<Self, L2WireError> {
        Self::decode_payload(&env.payload)
    }

    /// Decode + validate the canonical payload.
    pub fn decode_payload(payload: &[u8]) -> Result<Self, L2WireError> {
        let map = open_map_with_limit(payload, super::MAX_L2_CONTROL_PAYLOAD)?;
        extract_protocol_version(&map, 1)?;

        let ty = extract_string_capped(&map, "type", MAX_TYPE_DISCRIMINATOR_LEN)?;
        if ty != "l2_boot_nonce" {
            return Err(L2WireError::WrongTypeDiscriminator {
                expected: "l2_boot_nonce",
                actual: ty,
            });
        }

        let nonce_vec = extract_bytes(&map, "boot_nonce", Some(BOOT_NONCE_LEN))?;
        let mut boot_nonce = [0u8; BOOT_NONCE_LEN];
        boot_nonce.copy_from_slice(&nonce_vec);

        Ok(Self {
            sender_thumbprint: extract_bytes32(&map, "sender_thumbprint")?,
            src_mac: extract_mac(&map, "src_mac")?,
            boot_nonce,
            issued_at_ms: extract_u64(&map, "issued_at_ms")?,
        })
    }

    fn to_map(&self) -> Map {
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("type", "l2_boot_nonce".to_string());
        insert_bytes(&mut map, "sender_thumbprint", &self.sender_thumbprint);
        insert_bytes(&mut map, "src_mac", &self.src_mac.0);
        insert_bytes(&mut map, "boot_nonce", &self.boot_nonce);
        map.insert("issued_at_ms", self.issued_at_ms);
        map
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::CredentialError;

    fn sample() -> BootNonceAnnouncement {
        BootNonceAnnouncement {
            sender_thumbprint: [0xAB; 32],
            src_mac: MacAddr([0x02, 0x00, 0x5E, 0x10, 0x00, 0x03]),
            boot_nonce: [0xB0; BOOT_NONCE_LEN],
            issued_at_ms: 1_700_000_001_000,
        }
    }

    #[test]
    fn round_trip() {
        let m = sample();
        let bytes = m.encode_payload();
        let back = BootNonceAnnouncement::decode_payload(&bytes).expect("decode");
        assert_eq!(back, m);
    }

    #[test]
    fn l25_domain_tag_is_load_bearing() {
        let payload = sample().encode_payload();
        let a = boot_nonce_signing_input(&payload);
        assert_eq!(a, boot_nonce_signing_input(&payload), "deterministic");
        assert_ne!(
            a,
            super::super::pairwise_init_signing_input(&payload),
            "boot-nonce tag must diverge from the pairwise tags on identical bytes"
        );
    }

    #[test]
    fn decode_rejects_wrong_type() {
        let mut map = sample().to_map();
        map.insert("type", "l2_group_epoch".to_string());
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err = BootNonceAnnouncement::decode_payload(&bytes).unwrap_err();
        assert!(matches!(
            err,
            L2WireError::WrongTypeDiscriminator {
                expected: "l2_boot_nonce",
                ..
            }
        ));
    }

    #[test]
    fn decode_rejects_wrong_nonce_length() {
        let mut map = sample().to_map();
        insert_bytes(&mut map, "boot_nonce", &[0u8; BOOT_NONCE_LEN + 1]);
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err = BootNonceAnnouncement::decode_payload(&bytes).unwrap_err();
        assert!(matches!(
            err,
            L2WireError::Credential(CredentialError::WrongByteLen {
                field: "boot_nonce",
                expected: BOOT_NONCE_LEN,
                ..
            })
        ));
    }

    #[test]
    fn decode_rejects_missing_field() {
        // Rebuild the map without src_mac; the decoder must fail with
        // the discriminated MissingField, never default (L11).
        let src = sample().to_map();
        let mut out = Map::new();
        for key in [
            "v",
            "type",
            "sender_thumbprint",
            "boot_nonce",
            "issued_at_ms",
        ] {
            let v = src.get::<&str, CBOR>(key).expect("field present");
            out.insert(key.to_string(), v);
        }
        let bytes: Vec<u8> = CBOR::from(out).to_cbor_data();
        let err = BootNonceAnnouncement::decode_payload(&bytes).unwrap_err();
        assert!(matches!(
            err,
            L2WireError::Credential(CredentialError::MissingField("src_mac"))
        ));
    }
}
