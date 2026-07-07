//! Group-DEK epoch envelope control frame (ADR-0084 §3,
//! `PROTOCOLS.md §9.6`, control tag 0x04).
//!
//! One envelope per recipient per epoch bump: the distributor (v1 is
//! single-distributor — only the shim agent co-located with the
//! admission issuer originates bumps) encapsulates to the recipient's
//! VC-bound static hybrid-KEM keys and wraps the 32-byte group DEK in
//! ChaCha20-Poly1305 under an HKDF-derived key (KEM-then-DEM — the
//! ADR-0027 MeshCore construction with the hybrid KEM).
//!
//! Unlike the MeshCore PSK envelope (Ed25519-only `COSE_Sign1`, valid
//! ≤ 7 days), this envelope is **hybrid-signed** (dual-verify, L4): an
//! epoch persists until the next membership change, which can exceed
//! the ≤ 24 h ceiling the house rules set for single-algorithm
//! signatures.
//!
//! Receivers accept an envelope only when it is distributor-signed and
//! `(generation, epoch)` is strictly greater than their current pair —
//! the single-distributor merge rule that makes same-epoch/different-DEK
//! collisions impossible by construction (Gate Q1).

use alloc::boxed::Box;
use alloc::string::ToString;
use alloc::vec::Vec;

use dcbor::{Map, CBOR};

use super::{extract_bytes_boxed, extract_epoch, L2WireError};
use crate::codec::cose::HybridEnvelope44;
use crate::codec::domain_separated_digest;
use crate::credentials::{
    extract_bytes, extract_bytes32, extract_protocol_version, extract_string_capped, extract_u64,
    insert_bytes, open_map_with_limit, MAX_TYPE_DISCRIMINATOR_LEN,
};
use crate::crypto::hybrid::HybridSignature44;
use crate::crypto::hybrid_kem::CIPHERTEXT_LEN;

/// L25 domain-separation tag for [`GroupEpochEnvelope`] signing.
/// Pinned in the project-wide table in `codec::domain_separated`.
pub const L2_GROUP_EPOCH_DOMAIN_TAG: &[u8] = b"prudent-l2-group-epoch-v1\0";

/// ChaCha20-Poly1305 ciphertext + tag over the 32-byte DEK:
/// 32 + 16 = 48 bytes, exact (mirrors the MeshCore envelope cap).
pub const DEK_AEAD_CIPHERTEXT_LEN: usize = 48;

/// ChaCha20-Poly1305 nonce length (RFC 8439).
pub const DEK_AEAD_NONCE_LEN: usize = 12;

/// Compute the 32-byte digest the distributor's hybrid pair signs for
/// a [`GroupEpochEnvelope`]. Both signer and verifier call this
/// helper (L25).
pub fn group_epoch_signing_input(canonical_payload: &[u8]) -> [u8; 32] {
    domain_separated_digest(L2_GROUP_EPOCH_DOMAIN_TAG, canonical_payload)
}

/// Per-recipient group-DEK epoch envelope (control tag 0x04).
///
/// # Wire layout (canonical dCBOR map)
///
/// | key | shape | meaning |
/// |-----|-------|---------|
/// | `v` | uint | 1 |
/// | `type` | tstr | `"l2_group_epoch"` |
/// | `generation` | uint .size 8 | admission-state generation that caused this bump |
/// | `epoch` | uint (≤ u16::MAX) | the new epoch number |
/// | `distributor_thumbprint` | bstr .size 32 | the single distributor's L15 thumbprint |
/// | `recipient_thumbprint` | bstr .size 32 | recipient's L15 thumbprint |
/// | `kem_ciphertext` | bstr .size 1120 | hybrid-KEM encapsulation to recipient's static keys |
/// | `aead_ciphertext` | bstr .size 48 | ChaCha20-Poly1305 wrapped DEK (32 B + 16 B tag) |
/// | `aead_nonce` | bstr .size 12 | ChaCha20-Poly1305 nonce |
/// | `issued_at_ms` | uint .size 8 | epoch ms |
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GroupEpochEnvelope {
    pub generation: u64,
    /// u16 by contract (`PROTOCOLS.md §9.6`); carried as `uint` on the
    /// wire and range-checked at decode. Wrap (u16 exhaustion) is a
    /// full re-establishment event, never modular comparison.
    pub epoch: u16,
    pub distributor_thumbprint: [u8; 32],
    pub recipient_thumbprint: [u8; 32],
    /// Hybrid-KEM encapsulation (`x25519_eph_pk(32) ‖ mlkem_ct(1088)`).
    pub kem_ciphertext: Box<[u8; CIPHERTEXT_LEN]>,
    /// ChaCha20-Poly1305 ciphertext: 32-byte DEK + 16-byte tag.
    pub aead_ciphertext: [u8; DEK_AEAD_CIPHERTEXT_LEN],
    pub aead_nonce: [u8; DEK_AEAD_NONCE_LEN],
    pub issued_at_ms: u64,
}

impl GroupEpochEnvelope {
    /// Canonical dCBOR encoding — the byte sequence the
    /// L25-domain-separated signing input wraps.
    pub fn encode_payload(&self) -> Vec<u8> {
        let cbor: CBOR = self.to_map().into();
        cbor.to_cbor_data()
    }

    /// Wrap in a [`HybridEnvelope44`]; signature MUST be over
    /// [`group_epoch_signing_input`] of the canonical payload.
    pub fn encode_to_envelope(&self, signature: HybridSignature44) -> HybridEnvelope44 {
        HybridEnvelope44 {
            payload: self.encode_payload(),
            signature,
        }
    }

    /// Decode from an envelope. Does NOT verify the signature —
    /// callers MUST separately recompute [`group_epoch_signing_input`]
    /// over `env.payload` and `verify_hybrid_44` against the
    /// distributor's member keys.
    pub fn decode_from_envelope(env: &HybridEnvelope44) -> Result<Self, L2WireError> {
        Self::decode_payload(&env.payload)
    }

    /// Decode + validate the canonical payload.
    pub fn decode_payload(payload: &[u8]) -> Result<Self, L2WireError> {
        let map = open_map_with_limit(payload, super::MAX_L2_CONTROL_PAYLOAD)?;
        extract_protocol_version(&map, 1)?;

        let ty = extract_string_capped(&map, "type", MAX_TYPE_DISCRIMINATOR_LEN)?;
        if ty != "l2_group_epoch" {
            return Err(L2WireError::WrongTypeDiscriminator {
                expected: "l2_group_epoch",
                actual: ty,
            });
        }

        let aead_vec = extract_bytes(&map, "aead_ciphertext", Some(DEK_AEAD_CIPHERTEXT_LEN))?;
        let mut aead_ciphertext = [0u8; DEK_AEAD_CIPHERTEXT_LEN];
        aead_ciphertext.copy_from_slice(&aead_vec);
        let nonce_vec = extract_bytes(&map, "aead_nonce", Some(DEK_AEAD_NONCE_LEN))?;
        let mut aead_nonce = [0u8; DEK_AEAD_NONCE_LEN];
        aead_nonce.copy_from_slice(&nonce_vec);

        Ok(Self {
            generation: extract_u64(&map, "generation")?,
            epoch: extract_epoch(&map, "epoch")?,
            distributor_thumbprint: extract_bytes32(&map, "distributor_thumbprint")?,
            recipient_thumbprint: extract_bytes32(&map, "recipient_thumbprint")?,
            kem_ciphertext: extract_bytes_boxed::<CIPHERTEXT_LEN>(&map, "kem_ciphertext")?,
            aead_ciphertext,
            aead_nonce,
            issued_at_ms: extract_u64(&map, "issued_at_ms")?,
        })
    }

    fn to_map(&self) -> Map {
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("type", "l2_group_epoch".to_string());
        map.insert("generation", self.generation);
        map.insert("epoch", u64::from(self.epoch));
        insert_bytes(
            &mut map,
            "distributor_thumbprint",
            &self.distributor_thumbprint,
        );
        insert_bytes(&mut map, "recipient_thumbprint", &self.recipient_thumbprint);
        insert_bytes(&mut map, "kem_ciphertext", self.kem_ciphertext.as_slice());
        insert_bytes(&mut map, "aead_ciphertext", &self.aead_ciphertext);
        insert_bytes(&mut map, "aead_nonce", &self.aead_nonce);
        map.insert("issued_at_ms", self.issued_at_ms);
        map
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::CredentialError;

    fn sample() -> GroupEpochEnvelope {
        GroupEpochEnvelope {
            generation: 7,
            epoch: 3,
            distributor_thumbprint: [0xD1; 32],
            recipient_thumbprint: [0xAA; 32],
            kem_ciphertext: alloc::boxed::Box::new([0xC3; CIPHERTEXT_LEN]),
            aead_ciphertext: [0xDD; DEK_AEAD_CIPHERTEXT_LEN],
            aead_nonce: [0xEE; DEK_AEAD_NONCE_LEN],
            issued_at_ms: 1_700_000_002_000,
        }
    }

    #[test]
    fn round_trip() {
        let m = sample();
        let bytes = m.encode_payload();
        let back = GroupEpochEnvelope::decode_payload(&bytes).expect("decode");
        assert_eq!(back, m);
    }

    #[test]
    fn round_trip_at_epoch_max() {
        let mut m = sample();
        m.epoch = u16::MAX;
        let bytes = m.encode_payload();
        let back = GroupEpochEnvelope::decode_payload(&bytes).expect("decode");
        assert_eq!(back.epoch, u16::MAX);
    }

    #[test]
    fn l25_domain_tag_is_load_bearing() {
        let payload = sample().encode_payload();
        let a = group_epoch_signing_input(&payload);
        assert_eq!(a, group_epoch_signing_input(&payload), "deterministic");
        assert_ne!(
            a,
            super::super::boot_nonce_signing_input(&payload),
            "epoch tag must diverge from the other l2 tags on identical bytes"
        );
    }

    #[test]
    fn signing_input_distinct_from_meshcore_for_same_payload() {
        // The MeshCore PSK envelope is the closest sibling artifact
        // (same KEM-then-DEM shape, same 48-byte AEAD field). Its tag
        // MUST diverge — a Site that runs both a LoRa group and an L2
        // site shares the same signing keys (L15).
        let payload = sample().encode_payload();
        assert_ne!(
            group_epoch_signing_input(&payload),
            crate::credentials::psk_envelope_signing_input(&payload),
        );
    }

    #[test]
    fn decode_rejects_epoch_out_of_range() {
        let mut map = sample().to_map();
        map.insert("epoch", 70_000u64);
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err = GroupEpochEnvelope::decode_payload(&bytes).unwrap_err();
        assert!(matches!(
            err,
            L2WireError::EpochOutOfRange { actual: 70_000 }
        ));
    }

    #[test]
    fn decode_rejects_wrong_type() {
        let mut map = sample().to_map();
        map.insert("type", "meshcore_psk_distribution".to_string());
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err = GroupEpochEnvelope::decode_payload(&bytes).unwrap_err();
        assert!(matches!(
            err,
            L2WireError::WrongTypeDiscriminator {
                expected: "l2_group_epoch",
                ..
            }
        ));
    }

    #[test]
    fn decode_rejects_wrong_kem_ct_length() {
        let mut map = sample().to_map();
        insert_bytes(&mut map, "kem_ciphertext", &[0u8; CIPHERTEXT_LEN - 1]);
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err = GroupEpochEnvelope::decode_payload(&bytes).unwrap_err();
        assert!(matches!(
            err,
            L2WireError::Credential(CredentialError::WrongByteLen {
                field: "kem_ciphertext",
                expected: CIPHERTEXT_LEN,
                ..
            })
        ));
    }

    #[test]
    fn decode_rejects_wrong_nonce_length() {
        let mut map = sample().to_map();
        insert_bytes(&mut map, "aead_nonce", &[0u8; DEK_AEAD_NONCE_LEN + 1]);
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err = GroupEpochEnvelope::decode_payload(&bytes).unwrap_err();
        assert!(matches!(
            err,
            L2WireError::Credential(CredentialError::WrongByteLen {
                field: "aead_nonce",
                expected: DEK_AEAD_NONCE_LEN,
                ..
            })
        ));
    }

    #[test]
    fn decode_rejects_wrong_version() {
        let mut map = sample().to_map();
        map.insert("v", 2u64);
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err = GroupEpochEnvelope::decode_payload(&bytes).unwrap_err();
        assert!(matches!(
            err,
            L2WireError::Credential(CredentialError::WrongProtocolVersion {
                expected: 1,
                actual: 2
            })
        ));
    }
}
