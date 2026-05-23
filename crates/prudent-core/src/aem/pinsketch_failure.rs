//! `PinSketchFailure` wire type (Phase 2D.0, ADR-0055).
//!
//! When a peer receives a PinSketch sketch (`MESH_ROUTING.md §6.1`)
//! and fails to decode it (capacity exceeded, malformed bytes, or
//! above-cap size), it replies with this artifact rather than
//! silently dropping. The signal triggers both peers to transition
//! to Negentropy fallback (`MESH_ROUTING.md §6.2`) for the
//! remainder of the reconciliation cycle.
//!
//! Authentication: the v1 wire format does NOT carry an independent
//! signature — `PinSketchFailure` rides the inter-peer TLS channel
//! (ADR-0049 hybrid TLS 1.3) and inherits the per-connection
//! authentication. A signing-input helper
//! ([`super::pinsketch_failure_signing_input`]) is provided as
//! preparatory infrastructure for a future protocol revision that
//! supports relayed delivery (signal traverses a third node).

use alloc::string::ToString;
use alloc::vec::Vec;

use dcbor::{Map, CBOR};

use crate::credentials::{
    extract_bytes16, extract_protocol_version, extract_string_capped, extract_u64, insert_bytes,
    open_map_with_limit, CredentialError, MAX_TYPE_DISCRIMINATOR_LEN,
};

/// Per-artifact L7 cap on the [`PinSketchFailure`] CBOR payload.
/// Generous bound — the artifact is small (~30 bytes) but the cap
/// matches the routing-module convention of giving each wire type
/// breathing room for future extension.
pub const MAX_PINSKETCH_FAILURE_PAYLOAD: usize = 1024;

/// Wire-tag value for the `type` discriminator field.
pub const PINSKETCH_FAILURE_TYPE_TAG: &str = "pinsketch_failure";

/// Reason discriminators that the v1 wire format defines. New
/// reasons MUST be appended at the end with new discriminator
/// values; the receiver rejects unknown values with an L11-visible
/// counter bump.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum PinSketchFailureReason {
    /// Decoder ran out of capacity before convergence.
    CapacityExceeded = 1,
    /// Sketch bytes failed parse (malformed wire).
    DecodeError = 2,
    /// Sketch size above [`MAX_PINSKETCH_FAILURE_PAYLOAD`] or the
    /// PinSketch hard-cap (1,024 elements).
    InvalidSketchSize = 3,
}

impl PinSketchFailureReason {
    /// Numeric wire value.
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    /// Reconstruct from a numeric wire value. Returns `None` for
    /// unknown discriminators (the v1 wire format defines exactly
    /// three).
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::CapacityExceeded),
            2 => Some(Self::DecodeError),
            3 => Some(Self::InvalidSketchSize),
            _ => None,
        }
    }
}

/// `PinSketchFailure` wire type per `MESH_ROUTING.md §6.2`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PinSketchFailure {
    pub reason: PinSketchFailureReason,
    /// 16-byte opaque cycle identifier — ties the failure signal
    /// back to the originating PinSketch round.
    pub cycle_id: [u8; 16],
}

impl PinSketchFailure {
    /// Encode to canonical dCBOR payload bytes.
    pub fn encode_payload(&self) -> Vec<u8> {
        let cbor: CBOR = self.to_map().into();
        cbor.to_cbor_data()
    }

    /// Decode from canonical dCBOR payload bytes (L7-capped + L11-discriminated).
    pub fn decode_payload(payload: &[u8]) -> Result<Self, PinSketchFailureDecodeError> {
        let map = open_map_with_limit(payload, MAX_PINSKETCH_FAILURE_PAYLOAD)
            .map_err(PinSketchFailureDecodeError::Credential)?;
        extract_protocol_version(&map, 1).map_err(PinSketchFailureDecodeError::Credential)?;

        let ty = extract_string_capped(&map, "type", MAX_TYPE_DISCRIMINATOR_LEN)
            .map_err(PinSketchFailureDecodeError::Credential)?;
        if ty != PINSKETCH_FAILURE_TYPE_TAG {
            return Err(PinSketchFailureDecodeError::WrongTypeDiscriminator { actual: ty });
        }

        let reason_u64 =
            extract_u64(&map, "reason").map_err(PinSketchFailureDecodeError::Credential)?;
        let reason_u8: u8 = reason_u64
            .try_into()
            .map_err(|_| PinSketchFailureDecodeError::UnknownReason { value: reason_u64 })?;
        let reason = PinSketchFailureReason::from_u8(reason_u8)
            .ok_or(PinSketchFailureDecodeError::UnknownReason { value: reason_u64 })?;

        let cycle_id =
            extract_bytes16(&map, "cycle_id").map_err(PinSketchFailureDecodeError::Credential)?;

        Ok(Self { reason, cycle_id })
    }

    fn to_map(self) -> Map {
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("type", PINSKETCH_FAILURE_TYPE_TAG.to_string());
        map.insert("reason", self.reason.as_u8() as u64);
        insert_bytes(&mut map, "cycle_id", &self.cycle_id);
        map
    }
}

/// Decode-side errors for [`PinSketchFailure::decode_payload`] (L11).
#[derive(Debug, thiserror::Error)]
pub enum PinSketchFailureDecodeError {
    /// Wrapped CBOR / dCBOR parse failure.
    #[error("pinsketch-failure cbor decode: {0}")]
    Credential(#[from] CredentialError),

    /// `type` field did not match the expected discriminator.
    #[error("pinsketch-failure type mismatch: expected {expected:?}, got {actual:?}",
            expected = PINSKETCH_FAILURE_TYPE_TAG)]
    WrongTypeDiscriminator { actual: alloc::string::String },

    /// `reason` field carried a discriminator the v1 wire format
    /// does not define. Future-protocol revisions add new
    /// discriminators; an unknown value either signals a downgrade
    /// (the peer is speaking a future protocol) or wire corruption.
    #[error("pinsketch-failure unknown reason discriminator: {value}")]
    UnknownReason { value: u64 },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reason_round_trip_for_every_variant() {
        for reason in [
            PinSketchFailureReason::CapacityExceeded,
            PinSketchFailureReason::DecodeError,
            PinSketchFailureReason::InvalidSketchSize,
        ] {
            assert_eq!(
                PinSketchFailureReason::from_u8(reason.as_u8()),
                Some(reason)
            );
        }
    }

    #[test]
    fn unknown_reason_discriminator_returns_none() {
        assert_eq!(PinSketchFailureReason::from_u8(0), None);
        assert_eq!(PinSketchFailureReason::from_u8(4), None);
        assert_eq!(PinSketchFailureReason::from_u8(255), None);
    }

    #[test]
    fn encode_decode_round_trip_capacity_exceeded() {
        let fail = PinSketchFailure {
            reason: PinSketchFailureReason::CapacityExceeded,
            cycle_id: [0x42u8; 16],
        };
        let encoded = fail.encode_payload();
        let decoded = PinSketchFailure::decode_payload(&encoded).unwrap();
        assert_eq!(decoded, fail);
    }

    #[test]
    fn encode_decode_round_trip_every_reason() {
        for reason in [
            PinSketchFailureReason::CapacityExceeded,
            PinSketchFailureReason::DecodeError,
            PinSketchFailureReason::InvalidSketchSize,
        ] {
            let fail = PinSketchFailure {
                reason,
                cycle_id: [0xAB; 16],
            };
            let encoded = fail.encode_payload();
            let decoded = PinSketchFailure::decode_payload(&encoded).unwrap();
            assert_eq!(decoded, fail);
        }
    }

    #[test]
    fn decode_rejects_oversize_payload() {
        let huge = vec![0u8; MAX_PINSKETCH_FAILURE_PAYLOAD + 1];
        let result = PinSketchFailure::decode_payload(&huge);
        // The wrapping error is a Credential variant carrying the
        // size-cap message; we just confirm the call returned Err.
        assert!(result.is_err());
    }

    #[test]
    fn decode_rejects_unknown_reason_discriminator() {
        // Hand-roll a CBOR payload with reason = 99 (unknown).
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("type", PINSKETCH_FAILURE_TYPE_TAG.to_string());
        map.insert("reason", 99u64);
        insert_bytes(&mut map, "cycle_id", &[0u8; 16]);
        let cbor: CBOR = map.into();
        let encoded = cbor.to_cbor_data();
        match PinSketchFailure::decode_payload(&encoded) {
            Err(PinSketchFailureDecodeError::UnknownReason { value: 99 }) => {}
            other => panic!("expected UnknownReason(99), got {other:?}"),
        }
    }

    #[test]
    fn decode_rejects_wrong_type_discriminator() {
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("type", "not_pinsketch_failure".to_string());
        map.insert("reason", 1u64);
        insert_bytes(&mut map, "cycle_id", &[0u8; 16]);
        let cbor: CBOR = map.into();
        let encoded = cbor.to_cbor_data();
        match PinSketchFailure::decode_payload(&encoded) {
            Err(PinSketchFailureDecodeError::WrongTypeDiscriminator { actual }) => {
                assert_eq!(actual, "not_pinsketch_failure");
            }
            other => panic!("expected WrongTypeDiscriminator, got {other:?}"),
        }
    }

    /// L25 cross-check: encode a `PinSketchFailure`, then compute the
    /// signing-input digest over `(reason, cycle_id)`. The signing
    /// input is independent of the canonical CBOR bytes (it's the
    /// fixed-width pair), so the wire-format encoding can evolve
    /// without re-pinning the signing-input external witness.
    #[test]
    fn signing_input_independent_of_wire_encoding() {
        use super::super::pinsketch_failure_signing_input;
        let fail = PinSketchFailure {
            reason: PinSketchFailureReason::CapacityExceeded,
            cycle_id: [0u8; 16],
        };
        let digest = pinsketch_failure_signing_input(fail.reason.as_u8(), &fail.cycle_id);
        // Matches the external-witness pin in `super::signing_input`.
        let expected: [u8; 32] = [
            0x18, 0x9f, 0x1e, 0x01, 0x76, 0x1d, 0x43, 0x50, 0xa4, 0xe6, 0x40, 0xee, 0xfa, 0x03,
            0x5d, 0x34, 0x7c, 0x1b, 0x4d, 0xd2, 0x09, 0x13, 0xb6, 0x39, 0x16, 0x2d, 0xba, 0x45,
            0xa0, 0xb2, 0x5b, 0xe5,
        ];
        assert_eq!(digest, expected);
    }
}
