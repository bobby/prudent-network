//! `PinSketch` wire type for the §6.1 primary reconciliation path
//! (Phase 2D.1).
//!
//! Carries a serialized `minisketch` set-reconciliation sketch
//! between peers. When differences exceed the sketch capacity, the
//! receiver signals failure via
//! [`super::pinsketch_failure::PinSketchFailure`], triggering the
//! §6.2 Negentropy fallback per ADR-0055.
//!
//! # Wire format
//!
//! ```cddl
//! pinsketch = {
//!   ? "v": uint .eq 1,
//!     "type": "pinsketch",
//!     "bits": uint .le 10,          ; capacity = 2^bits
//!     "sketch": bstr .size (1..1280), ; max 1280 bytes at bits=10
//! }
//! ```
//!
//! # L7 caps
//!
//! - Body-level: [`MAX_PINSKETCH_PAYLOAD`] = 2048 (generous headroom
//!   above the max sketch payload of 1280 + framing).
//! - Field-level: `bits` clamped to [0, [`MAX_PINSKETCH_BITS`] = 10];
//!   `sketch` capped at [`MAX_PINSKETCH_SKETCH_BYTES`] = 1280.
//! - These are decode-time caps per L7 — the decoder rejects before
//!   the bytes touch the algorithm layer.

use alloc::string::ToString;
use alloc::vec::Vec;

use dcbor::Map;
use dcbor::CBOR;

use crate::credentials::{
    extract_bytes_capped, extract_protocol_version, extract_string_capped, extract_u64,
    insert_bytes, open_map_with_limit, CredentialError, MAX_TYPE_DISCRIMINATOR_LEN,
};

/// L7 cap on the full `PinSketch` CBOR payload (2 KiB).
pub const MAX_PINSKETCH_PAYLOAD: usize = 2048;

/// Hard cap on sketch capacity bits per `CLAUDE.md` Key Constants:
/// 2^10 = 1,024 elements.
pub const MAX_PINSKETCH_BITS: u8 = 10;

/// Maximum serialized sketch bytes at bits = 10:
/// `10 * 1024 / 8 = 1280`.
pub const MAX_PINSKETCH_SKETCH_BYTES: usize = 1280;

/// Wire-tag value for the `type` discriminator field.
pub const PINSKETCH_TYPE_TAG: &str = "pinsketch";

/// `PinSketch` wire type per `MESH_ROUTING.md §6.1`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PinSketch {
    /// Sketch capacity expressed as bits — capacity = 2^bits elements.
    /// Range [0, 10] on the wire, clamped at decode.
    pub bits: u8,
    /// Serialized sketch bytes from `minisketch::Minisketch::serialize`.
    pub sketch_bytes: Vec<u8>,
}

impl PinSketch {
    /// Encode to canonical dCBOR payload bytes.
    pub fn encode_payload(&self) -> Vec<u8> {
        let cbor: CBOR = self.to_map().into();
        cbor.to_cbor_data()
    }

    /// Decode from canonical dCBOR payload bytes (L7-capped + L11-discriminated).
    pub fn decode_payload(payload: &[u8]) -> Result<Self, PinSketchDecodeError> {
        let map = open_map_with_limit(payload, MAX_PINSKETCH_PAYLOAD)
            .map_err(PinSketchDecodeError::Credential)?;
        extract_protocol_version(&map, 1).map_err(PinSketchDecodeError::Credential)?;

        let ty = extract_string_capped(&map, "type", MAX_TYPE_DISCRIMINATOR_LEN)
            .map_err(PinSketchDecodeError::Credential)?;
        if ty != PINSKETCH_TYPE_TAG {
            return Err(PinSketchDecodeError::WrongTypeDiscriminator { actual: ty });
        }

        let bits_u64 = extract_u64(&map, "bits").map_err(PinSketchDecodeError::Credential)?;
        if bits_u64 > MAX_PINSKETCH_BITS as u64 {
            return Err(PinSketchDecodeError::BitsOutOfRange { value: bits_u64 });
        }
        let bits = bits_u64 as u8;

        let sketch_bytes = extract_bytes_capped(&map, "sketch", MAX_PINSKETCH_SKETCH_BYTES)
            .map_err(PinSketchDecodeError::Credential)?;

        Ok(Self { bits, sketch_bytes })
    }

    fn to_map(&self) -> Map {
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("type", PINSKETCH_TYPE_TAG.to_string());
        map.insert("bits", self.bits as u64);
        insert_bytes(&mut map, "sketch", &self.sketch_bytes);
        map
    }
}

/// Decode-side errors for [`PinSketch::decode_payload`] (L11).
#[derive(Debug, thiserror::Error)]
pub enum PinSketchDecodeError {
    /// Wrapped CBOR / dCBOR parse failure.
    #[error("pinsketch cbor decode: {0}")]
    Credential(#[from] CredentialError),

    /// `type` field did not match the expected discriminator.
    #[error("pinsketch type mismatch: expected {expected:?}, got {actual:?}",
            expected = PINSKETCH_TYPE_TAG)]
    WrongTypeDiscriminator { actual: alloc::string::String },

    /// `bits` field exceeds the hard cap of [`MAX_PINSKETCH_BITS`].
    #[error("pinsketch bits {value} exceeds hard cap {max}", max = MAX_PINSKETCH_BITS)]
    BitsOutOfRange { value: u64 },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_round_trip() {
        let ps = PinSketch {
            bits: 7,
            sketch_bytes: vec![0x42; 112],
        };
        let encoded = ps.encode_payload();
        let decoded = PinSketch::decode_payload(&encoded).unwrap();
        assert_eq!(decoded, ps);
    }

    #[test]
    fn encode_decode_round_trip_empty_sketch() {
        // bits=0 → 0 bytes serialized. Valid on the wire even though
        // the reconciler rejects it at the algorithm level (capacity
        // too small).
        let ps = PinSketch {
            bits: 0,
            sketch_bytes: vec![],
        };
        let encoded = ps.encode_payload();
        let decoded = PinSketch::decode_payload(&encoded).unwrap();
        assert_eq!(decoded, ps);
    }

    #[test]
    fn encode_decode_round_trip_max_capacity() {
        // bits=10 → 1280 bytes.
        let ps = PinSketch {
            bits: 10,
            sketch_bytes: vec![0xFF; MAX_PINSKETCH_SKETCH_BYTES],
        };
        let encoded = ps.encode_payload();
        let decoded = PinSketch::decode_payload(&encoded).unwrap();
        assert_eq!(decoded, ps);
    }

    #[test]
    fn decode_rejects_oversize_payload() {
        let huge = vec![0u8; MAX_PINSKETCH_PAYLOAD + 1];
        let result = PinSketch::decode_payload(&huge);
        assert!(result.is_err());
    }

    #[test]
    fn decode_rejects_bits_out_of_range() {
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("type", PINSKETCH_TYPE_TAG.to_string());
        map.insert("bits", 11u64); // above MAX_PINSKETCH_BITS
        insert_bytes(&mut map, "sketch", &[0u8; 16]);
        let cbor: CBOR = map.into();
        let encoded = cbor.to_cbor_data();
        match PinSketch::decode_payload(&encoded) {
            Err(PinSketchDecodeError::BitsOutOfRange { value: 11 }) => {}
            other => panic!("expected BitsOutOfRange(11), got {other:?}"),
        }
    }

    #[test]
    fn decode_rejects_sketch_too_large() {
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("type", PINSKETCH_TYPE_TAG.to_string());
        map.insert("bits", 7u64);
        insert_bytes(
            &mut map,
            "sketch",
            &vec![0u8; MAX_PINSKETCH_SKETCH_BYTES + 1],
        );
        let cbor: CBOR = map.into();
        let encoded = cbor.to_cbor_data();
        let result = PinSketch::decode_payload(&encoded);
        assert!(result.is_err());
    }

    #[test]
    fn decode_rejects_wrong_type_discriminator() {
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("type", "not_pinsketch".to_string());
        map.insert("bits", 7u64);
        insert_bytes(&mut map, "sketch", &[0u8; 112]);
        let cbor: CBOR = map.into();
        let encoded = cbor.to_cbor_data();
        match PinSketch::decode_payload(&encoded) {
            Err(PinSketchDecodeError::WrongTypeDiscriminator { actual }) => {
                assert_eq!(actual, "not_pinsketch");
            }
            other => panic!("expected WrongTypeDiscriminator, got {other:?}"),
        }
    }
}
