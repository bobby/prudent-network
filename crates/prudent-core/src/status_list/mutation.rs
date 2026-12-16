//! Status mutation feed (`ADMISSION.md §3.5`).
//!
//! Monotonically-sequenced revocation events. Verifiers MAY subscribe
//! to the feed for low-latency revocation propagation; absence falls
//! back to periodic polling of the active bucket. Each mutation is
//! privately committed to Rekor so authorized subscribers can audit the signed events.

use alloc::vec::Vec;

use dcbor::{CBORCase, Map, CBOR};
use thiserror::Error;

use crate::codec::cbor::CodecError;
use crate::credentials::CredentialError;

/// Per-artifact L7 cap on a [`StatusMutation`] CBOR payload (after
/// envelope unwrap). Mutations carry 5 small fields (3× u64 + 2× u32
/// + bool); 1 KiB is generous framing headroom.
pub const MAX_MUTATION_PAYLOAD: usize = 1024;

/// Errors specific to status mutation decoding.
#[derive(Debug, Error)]
pub enum StatusMutationError {
    #[error("credential layer rejected nested field: {0}")]
    Credential(#[from] CredentialError),
    #[error("CBOR layer rejected mutation bytes: {0}")]
    Cbor(#[from] CodecError),
}

/// A single revocation event per `ADMISSION.md §3.5`. Wrapped in
/// `Ed25519Envelope`; signed by the issuing Site root.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StatusMutation {
    /// Monotonically increasing sequence within the Site and catalogue.
    /// Verifiers use this to detect gaps + replays.
    pub seq: u64,
    /// Bucket affected.
    pub bucket: u32,
    /// Bit index within the bucket.
    pub index: u32,
    /// `true` = revoked. Per §3.3 bits flip 0→1 only, never 1→0.
    pub new_value: bool,
    /// Mutation time (epoch ms).
    pub timestamp: u64,
}

impl StatusMutation {
    pub fn encode_payload(&self) -> Vec<u8> {
        let cbor: CBOR = self.to_map().into();
        cbor.to_cbor_data()
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, StatusMutationError> {
        let map = crate::credentials::open_map_with_limit(payload, MAX_MUTATION_PAYLOAD)?;
        crate::credentials::extract_protocol_version(&map, 1)?;

        let seq = crate::credentials::extract_u64(&map, "seq")?;
        let bucket: u32 = crate::credentials::extract_u64(&map, "bucket")?
            .try_into()
            .map_err(|_| CredentialError::WrongField {
                field: "bucket",
                reason: "exceeds u32 range",
            })?;
        let index: u32 = crate::credentials::extract_u64(&map, "index")?
            .try_into()
            .map_err(|_| CredentialError::WrongField {
                field: "index",
                reason: "exceeds u32 range",
            })?;
        let new_value = extract_bool(&map, "new_value")?;
        let timestamp = crate::credentials::extract_u64(&map, "timestamp")?;

        Ok(Self {
            seq,
            bucket,
            index,
            new_value,
            timestamp,
        })
    }

    fn to_map(&self) -> Map {
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("seq", self.seq);
        map.insert("bucket", self.bucket as u64);
        map.insert("index", self.index as u64);
        map.insert("new_value", self.new_value);
        map.insert("timestamp", self.timestamp);
        map
    }
}

fn extract_bool(map: &Map, key: &'static str) -> Result<bool, CredentialError> {
    let val: CBOR = map
        .get::<&str, CBOR>(key)
        .ok_or(CredentialError::MissingField(key))?;
    match val.into_case() {
        CBORCase::Simple(dcbor::Simple::True) => Ok(true),
        CBORCase::Simple(dcbor::Simple::False) => Ok(false),
        _ => Err(CredentialError::WrongField {
            field: key,
            reason: "expected boolean",
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_mutation() -> StatusMutation {
        StatusMutation {
            seq: 42,
            bucket: 0,
            index: 1234,
            new_value: true,
            timestamp: 1_700_000_000_000,
        }
    }

    #[test]
    fn round_trip() {
        let m = sample_mutation();
        let bytes = m.encode_payload();
        let decoded = StatusMutation::decode_payload(&bytes).expect("decode");
        assert_eq!(decoded, m);
    }

    #[test]
    fn round_trip_preserves_seq_field() {
        // Encode a sequence of mutations and confirm each `seq` field
        // round-trips through encode/decode. This is purely a wire-
        // format byte-stability check; the verifier (1A.5) is
        // responsible for the actual monotonicity / gap-detection
        // semantic — see `gap_in_seq_is_visible_to_caller` for the
        // shape the verifier consumes.
        let muts: Vec<StatusMutation> = (0..5)
            .map(|i| StatusMutation {
                seq: i,
                ..sample_mutation()
            })
            .collect();
        let decoded: Vec<StatusMutation> = muts
            .iter()
            .map(|m| StatusMutation::decode_payload(&m.encode_payload()).unwrap())
            .collect();
        for (i, m) in decoded.iter().enumerate() {
            assert_eq!(m.seq, i as u64);
        }
    }

    #[test]
    fn gap_in_seq_is_visible_to_caller() {
        // Construct a sequence with a deliberate gap. The decoder
        // surfaces the raw `seq` fields verbatim; the caller (1A.5
        // verifier) is responsible for the windowed gap check.
        // Locking the wire-level shape here so the verifier has a
        // stable contract to consume.
        let m0 = StatusMutation {
            seq: 5,
            ..sample_mutation()
        };
        let m1 = StatusMutation {
            seq: 7, // gap: should have been 6
            ..sample_mutation()
        };
        let d0 = StatusMutation::decode_payload(&m0.encode_payload()).unwrap();
        let d1 = StatusMutation::decode_payload(&m1.encode_payload()).unwrap();
        assert_eq!(d0.seq, 5);
        assert_eq!(d1.seq, 7);
        assert_ne!(
            d1.seq,
            d0.seq + 1,
            "gap must be visible — verifier reject path depends on it"
        );
    }
}
