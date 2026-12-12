//! Pairwise session establishment control frames (ADR-0084 §3,
//! `PROTOCOLS.md §9.5`): the two-message signed hybrid-KEM exchange
//! that yields per-direction unicast session keys.
//!
//! Message 1 ([`PairwiseInit`], tag 0x01) carries a fresh ephemeral
//! hybrid-KEM public key. Message 2 ([`PairwiseResp`], tag 0x02)
//! carries two encapsulations: one to the initiator's ephemeral key,
//! one to the initiator's VC-bound static KEM keys — both feed the
//! session-key HKDF alongside the exchange transcript (the key
//! schedule lives in `prudent-admission::agents::l2_shim`; this module
//! is the wire contract only).
//!
//! Both messages ride a hybrid-signed
//! [`HybridEnvelope44`](crate::codec::cose::HybridEnvelope44) signed by
//! the sender's member Ed25519 + ML-DSA-44 keys over the
//! RFC COSE signing structure and operation-selected purpose (ADR-0090).

use alloc::boxed::Box;
use alloc::string::ToString;
use alloc::vec::Vec;

use dcbor::{Map, CBOR};

use super::{extract_bytes_boxed, extract_mac, L2WireError, MacAddr};
use crate::codec::{cose::HybridEnvelope44, CoseContext, CosePurpose};
use crate::credentials::{
    extract_bytes16, extract_bytes32, extract_protocol_version, extract_string_capped, extract_u64,
    insert_bytes, open_map_with_limit, MAX_TYPE_DISCRIMINATOR_LEN,
};
use crate::crypto::hybrid::HybridSignature44;
use crate::crypto::hybrid_kem::{CIPHERTEXT_LEN, PUBLIC_KEY_LEN};

/// Pairwise exchange message 1 (control tag 0x01).
///
/// # Wire layout (canonical dCBOR map)
///
/// | key | shape | meaning |
/// |-----|-------|---------|
/// | `v` | uint | 1 |
/// | `type` | tstr | `"l2_pairwise_init"` |
/// | `init_id` | bstr .size 16 | fresh exchange identifier (caller-supplied randomness, L26) |
/// | `initiator_thumbprint` | bstr .size 32 | initiator's L15 four-pubkey thumbprint |
/// | `responder_thumbprint` | bstr .size 32 | intended responder's thumbprint (binds the exchange to one peer) |
/// | `initiator_mac` | bstr .size 6 | initiator's originator MAC (directory-bound, secondary to thumbprint) |
/// | `eph_kem_pub` | bstr .size 1216 | fresh ephemeral hybrid-KEM public key |
/// | `issued_at_ms` | uint .size 8 | epoch ms |
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairwiseInit {
    pub init_id: [u8; 16],
    pub initiator_thumbprint: [u8; 32],
    pub responder_thumbprint: [u8; 32],
    pub initiator_mac: MacAddr,
    /// Ephemeral hybrid X25519+ML-KEM-768 public key
    /// (`x25519_pk(32) ‖ mlkem_ek(1184)`), exactly 1216 bytes.
    pub eph_kem_pub: Box<[u8; PUBLIC_KEY_LEN]>,
    pub issued_at_ms: u64,
}

impl PairwiseInit {
    /// Select this control artifact's COSE purpose and configured L2 group.
    pub const fn signing_context(group_id: &[u8; 16]) -> CoseContext<'_> {
        CoseContext::for_l2_group(CosePurpose::L2PairwiseInit, group_id)
    }

    /// Canonical payload authenticated by the RFC COSE signing structure.
    pub fn encode_payload(&self) -> Vec<u8> {
        let cbor: CBOR = self.to_map().into();
        cbor.to_cbor_data()
    }

    /// Wrap an existing COSE signature; this helper does not sign or verify.
    pub fn encode_to_envelope(&self, signature: HybridSignature44) -> HybridEnvelope44 {
        HybridEnvelope44 {
            payload: self.encode_payload(),
            signature,
        }
    }

    /// Decode the typed payload only; verify with the operation-selected
    /// this type's configured-group signing context before authorizing.
    pub fn decode_from_envelope(env: &HybridEnvelope44) -> Result<Self, L2WireError> {
        Self::decode_payload(&env.payload)
    }

    /// Decode + validate the canonical payload (L7 caps, exact-length
    /// byte fields, type discriminator).
    pub fn decode_payload(payload: &[u8]) -> Result<Self, L2WireError> {
        let map = open_map_with_limit(payload, super::MAX_L2_CONTROL_PAYLOAD)?;
        extract_protocol_version(&map, 1)?;

        let ty = extract_string_capped(&map, "type", MAX_TYPE_DISCRIMINATOR_LEN)?;
        if ty != "l2_pairwise_init" {
            return Err(L2WireError::WrongTypeDiscriminator {
                expected: "l2_pairwise_init",
                actual: ty,
            });
        }

        Ok(Self {
            init_id: extract_bytes16(&map, "init_id")?,
            initiator_thumbprint: extract_bytes32(&map, "initiator_thumbprint")?,
            responder_thumbprint: extract_bytes32(&map, "responder_thumbprint")?,
            initiator_mac: extract_mac(&map, "initiator_mac")?,
            eph_kem_pub: extract_bytes_boxed::<PUBLIC_KEY_LEN>(&map, "eph_kem_pub")?,
            issued_at_ms: extract_u64(&map, "issued_at_ms")?,
        })
    }

    fn to_map(&self) -> Map {
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("type", "l2_pairwise_init".to_string());
        insert_bytes(&mut map, "init_id", &self.init_id);
        insert_bytes(&mut map, "initiator_thumbprint", &self.initiator_thumbprint);
        insert_bytes(&mut map, "responder_thumbprint", &self.responder_thumbprint);
        insert_bytes(&mut map, "initiator_mac", &self.initiator_mac.0);
        insert_bytes(&mut map, "eph_kem_pub", self.eph_kem_pub.as_slice());
        map.insert("issued_at_ms", self.issued_at_ms);
        map
    }
}

/// Pairwise exchange message 2 (control tag 0x02).
///
/// # Wire layout (canonical dCBOR map)
///
/// | key | shape | meaning |
/// |-----|-------|---------|
/// | `v` | uint | 1 |
/// | `type` | tstr | `"l2_pairwise_resp"` |
/// | `init_id` | bstr .size 16 | echoes the [`PairwiseInit`] exchange id |
/// | `kem_ct_eph` | bstr .size 1120 | encapsulation to the init's ephemeral key |
/// | `kem_ct_static` | bstr .size 1120 | encapsulation to the initiator's VC-bound static KEM keys |
/// | `responder_mac` | bstr .size 6 | responder's originator MAC |
/// | `issued_at_ms` | uint .size 8 | epoch ms |
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairwiseResp {
    pub init_id: [u8; 16],
    /// Hybrid-KEM encapsulation (`x25519_eph_pk(32) ‖ mlkem_ct(1088)`)
    /// to the initiator's **ephemeral** key from the init message.
    pub kem_ct_eph: Box<[u8; CIPHERTEXT_LEN]>,
    /// Hybrid-KEM encapsulation to the initiator's **static** VC-bound
    /// KEM keys (x25519 + mlkem halves of the L15 keyset).
    pub kem_ct_static: Box<[u8; CIPHERTEXT_LEN]>,
    pub responder_mac: MacAddr,
    pub issued_at_ms: u64,
}

impl PairwiseResp {
    /// Select this control artifact's COSE purpose and configured L2 group.
    pub const fn signing_context(group_id: &[u8; 16]) -> CoseContext<'_> {
        CoseContext::for_l2_group(CosePurpose::L2PairwiseResponse, group_id)
    }

    /// Canonical payload authenticated by the RFC COSE signing structure.
    pub fn encode_payload(&self) -> Vec<u8> {
        let cbor: CBOR = self.to_map().into();
        cbor.to_cbor_data()
    }

    /// Wrap an existing COSE signature; this helper does not sign or verify.
    pub fn encode_to_envelope(&self, signature: HybridSignature44) -> HybridEnvelope44 {
        HybridEnvelope44 {
            payload: self.encode_payload(),
            signature,
        }
    }

    /// Decode the typed payload only; verify with the operation-selected
    /// this type's configured-group signing context before authorizing.
    pub fn decode_from_envelope(env: &HybridEnvelope44) -> Result<Self, L2WireError> {
        Self::decode_payload(&env.payload)
    }

    /// Decode + validate the canonical payload.
    pub fn decode_payload(payload: &[u8]) -> Result<Self, L2WireError> {
        let map = open_map_with_limit(payload, super::MAX_L2_CONTROL_PAYLOAD)?;
        extract_protocol_version(&map, 1)?;

        let ty = extract_string_capped(&map, "type", MAX_TYPE_DISCRIMINATOR_LEN)?;
        if ty != "l2_pairwise_resp" {
            return Err(L2WireError::WrongTypeDiscriminator {
                expected: "l2_pairwise_resp",
                actual: ty,
            });
        }

        Ok(Self {
            init_id: extract_bytes16(&map, "init_id")?,
            kem_ct_eph: extract_bytes_boxed::<CIPHERTEXT_LEN>(&map, "kem_ct_eph")?,
            kem_ct_static: extract_bytes_boxed::<CIPHERTEXT_LEN>(&map, "kem_ct_static")?,
            responder_mac: extract_mac(&map, "responder_mac")?,
            issued_at_ms: extract_u64(&map, "issued_at_ms")?,
        })
    }

    fn to_map(&self) -> Map {
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("type", "l2_pairwise_resp".to_string());
        insert_bytes(&mut map, "init_id", &self.init_id);
        insert_bytes(&mut map, "kem_ct_eph", self.kem_ct_eph.as_slice());
        insert_bytes(&mut map, "kem_ct_static", self.kem_ct_static.as_slice());
        insert_bytes(&mut map, "responder_mac", &self.responder_mac.0);
        map.insert("issued_at_ms", self.issued_at_ms);
        map
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::CredentialError;

    fn sample_init() -> PairwiseInit {
        PairwiseInit {
            init_id: [0x1D; 16],
            initiator_thumbprint: [0xAA; 32],
            responder_thumbprint: [0xBB; 32],
            initiator_mac: MacAddr([0x02, 0x00, 0x5E, 0x10, 0x00, 0x01]),
            eph_kem_pub: alloc::boxed::Box::new([0xEE; PUBLIC_KEY_LEN]),
            issued_at_ms: 1_700_000_000_000,
        }
    }

    fn sample_resp() -> PairwiseResp {
        PairwiseResp {
            init_id: [0x1D; 16],
            kem_ct_eph: alloc::boxed::Box::new([0xC1; CIPHERTEXT_LEN]),
            kem_ct_static: alloc::boxed::Box::new([0xC2; CIPHERTEXT_LEN]),
            responder_mac: MacAddr([0x02, 0x00, 0x5E, 0x10, 0x00, 0x02]),
            issued_at_ms: 1_700_000_000_500,
        }
    }

    #[test]
    fn init_round_trip() {
        let m = sample_init();
        let bytes = m.encode_payload();
        let back = PairwiseInit::decode_payload(&bytes).expect("decode");
        assert_eq!(back, m);
    }

    #[test]
    fn resp_round_trip() {
        let m = sample_resp();
        let bytes = m.encode_payload();
        let back = PairwiseResp::decode_payload(&bytes).expect("decode");
        assert_eq!(back, m);
    }

    #[test]
    fn init_decode_rejects_wrong_type() {
        let mut map = sample_init().to_map();
        map.insert("type", "l2_pairwise_resp".to_string());
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err = PairwiseInit::decode_payload(&bytes).unwrap_err();
        assert!(matches!(
            err,
            L2WireError::WrongTypeDiscriminator {
                expected: "l2_pairwise_init",
                ..
            }
        ));
    }

    #[test]
    fn init_decode_rejects_wrong_eph_pub_length() {
        let mut map = sample_init().to_map();
        insert_bytes(&mut map, "eph_kem_pub", &[0u8; PUBLIC_KEY_LEN - 1]);
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err = PairwiseInit::decode_payload(&bytes).unwrap_err();
        assert!(matches!(
            err,
            L2WireError::Credential(CredentialError::WrongByteLen {
                field: "eph_kem_pub",
                expected: PUBLIC_KEY_LEN,
                ..
            })
        ));
    }

    #[test]
    fn resp_decode_rejects_wrong_ct_length() {
        let mut map = sample_resp().to_map();
        insert_bytes(&mut map, "kem_ct_static", &[0u8; CIPHERTEXT_LEN + 1]);
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err = PairwiseResp::decode_payload(&bytes).unwrap_err();
        assert!(matches!(
            err,
            L2WireError::Credential(CredentialError::WrongByteLen {
                field: "kem_ct_static",
                expected: CIPHERTEXT_LEN,
                ..
            })
        ));
    }

    #[test]
    fn init_decode_rejects_wrong_mac_length() {
        let mut map = sample_init().to_map();
        insert_bytes(&mut map, "initiator_mac", &[0u8; 7]);
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err = PairwiseInit::decode_payload(&bytes).unwrap_err();
        assert!(matches!(
            err,
            L2WireError::Credential(CredentialError::WrongByteLen {
                field: "initiator_mac",
                expected: super::super::MAC_LEN,
                ..
            })
        ));
    }

    #[test]
    fn envelope_wrap_carries_canonical_payload() {
        let m = sample_init();
        let payload = m.encode_payload();
        let sig = HybridSignature44::new([0x77; 64], alloc::vec![0x88; 2420]).expect("sig shape");
        let wrapped = m.encode_to_envelope(sig);
        assert_eq!(wrapped.payload, payload);
        let back = PairwiseInit::decode_from_envelope(&wrapped).expect("decode");
        assert_eq!(back, m);
    }
}
