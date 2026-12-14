//! [`DisasterBatch`] — retroactive Rekor submission envelope wrapping
//! a Disaster Mode log per `ADMISSION.md §8.4`.

use alloc::string::ToString;
use alloc::vec::Vec;

use dcbor::{ByteString, CBORCase, Map, CBOR};

use super::log_entry::DisasterLogEntry;
use super::{
    DisasterError, MAX_DISASTER_BATCH_PAYLOAD, MAX_DISASTER_LOG_ENTRY_PAYLOAD,
    MAX_LOG_ENTRIES_PER_BATCH,
};
use crate::codec::cose::HybridEnvelope44;
use crate::credentials::{
    extract_bytes, extract_protocol_version, extract_string_capped, extract_u64, insert_bytes,
    open_map_with_limit, CredentialError, DidUri, MAX_DID_URI_LEN, MAX_TYPE_DISCRIMINATOR_LEN,
};

/// Complete original signed disaster-log artifact. Decoding validates shape,
/// not authority; verify its signature/chain under authenticated Site keys.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DisasterLogRecord {
    bytes: Vec<u8>,
    entry: DisasterLogEntry,
    envelope: crate::codec::cose_sign1::Ed25519Envelope,
}
impl DisasterLogRecord {
    pub fn decode(bytes: &[u8]) -> Result<Self, DisasterError> {
        if bytes.len() > MAX_DISASTER_LOG_ENTRY_PAYLOAD + 256 {
            return Err(CredentialError::BytesTooLong {
                field: "signed log entry",
                max: MAX_DISASTER_LOG_ENTRY_PAYLOAD + 256,
                actual: bytes.len(),
            }
            .into());
        }
        let envelope = crate::codec::cose_sign1::Ed25519Envelope::decode(bytes)?;
        let entry = DisasterLogEntry::decode_from_envelope(&envelope)?;
        if entry.encode_payload() != envelope.payload {
            return Err(CredentialError::WrongField {
                field: "log entry",
                reason: "noncanonical or unexpected entry fields",
            }
            .into());
        }
        Ok(Self {
            bytes: bytes.to_vec(),
            entry,
            envelope,
        })
    }
    pub fn from_envelope(
        envelope: &crate::codec::cose_sign1::Ed25519Envelope,
    ) -> Result<Self, DisasterError> {
        if envelope.payload.len() > MAX_DISASTER_LOG_ENTRY_PAYLOAD {
            return Err(CredentialError::BytesTooLong {
                field: "log entry payload",
                max: MAX_DISASTER_LOG_ENTRY_PAYLOAD,
                actual: envelope.payload.len(),
            }
            .into());
        }
        Self::decode(&envelope.encode()?)
    }
    pub fn entry(&self) -> &DisasterLogEntry {
        &self.entry
    }
    pub fn envelope(&self) -> &crate::codec::cose_sign1::Ed25519Envelope {
        &self.envelope
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Wrapper for retroactive Rekor submission per `ADMISSION.md §8.4`.
/// Site-root hybrid-signed; submitted as
/// `urn:admission:disaster_batch:v1` once connectivity recovers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DisasterBatch {
    pub site_did: DidUri,
    pub round_id: [u8; 8],
    pub round_opened_at: u64,
    pub round_closed_at: u64,
    /// The full disaster log for this round. Length capped at
    /// [`MAX_LOG_ENTRIES_PER_BATCH`].
    pub log_entries: Vec<DisasterLogRecord>,
    /// SHA-256 of the canonical encoding of the last entry. Lets a
    /// verifier validate the head without re-hashing the whole chain
    /// (it still does, but the head_hash is a quick sanity check).
    pub log_head_hash: [u8; 32],
}

impl DisasterBatch {
    pub fn encode_payload(&self) -> Result<Vec<u8>, DisasterError> {
        if self.log_entries.len() > MAX_LOG_ENTRIES_PER_BATCH {
            return Err(DisasterError::LogChainTooLong {
                count: self.log_entries.len(),
                max: MAX_LOG_ENTRIES_PER_BATCH,
            });
        }
        if self.log_entries.len() < 2 {
            return Err(CredentialError::WrongField {
                field: "log_entries",
                reason: "a batch requires an open and close record",
            }
            .into());
        }
        let cbor: CBOR = self.to_map().into();
        let bytes = cbor.to_cbor_data();
        if bytes.len() > MAX_DISASTER_BATCH_PAYLOAD {
            return Err(CredentialError::BytesTooLong {
                field: "disaster batch",
                max: MAX_DISASTER_BATCH_PAYLOAD,
                actual: bytes.len(),
            }
            .into());
        }
        Ok(bytes)
    }

    pub fn decode_from_envelope(env: &HybridEnvelope44) -> Result<Self, DisasterError> {
        Self::decode_payload(&env.payload)
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, DisasterError> {
        let map = open_map_with_limit(payload, MAX_DISASTER_BATCH_PAYLOAD)?;
        if map.len() != 8 {
            return Err(CredentialError::WrongField {
                field: "disaster batch",
                reason: "unexpected batch fields",
            }
            .into());
        }
        extract_protocol_version(&map, 1)?;

        let ty = extract_string_capped(&map, "type", MAX_TYPE_DISCRIMINATOR_LEN)?;
        if ty != "disaster_batch" {
            return Err(CredentialError::WrongField {
                field: "type",
                reason: "expected `disaster_batch`",
            }
            .into());
        }

        let site_did = DidUri::new(extract_string_capped(&map, "site_did", MAX_DID_URI_LEN)?)?;

        let round_id_vec = extract_bytes(&map, "round_id", Some(8))?;
        let mut round_id = [0u8; 8];
        round_id.copy_from_slice(&round_id_vec);

        let round_opened_at = extract_u64(&map, "round_opened_at")?;
        let round_closed_at = extract_u64(&map, "round_closed_at")?;

        let entries_cbor = map
            .get::<&str, CBOR>("log_entries")
            .ok_or(CredentialError::MissingField("log_entries"))?;
        let arr = match entries_cbor.into_case() {
            CBORCase::Array(a) => a,
            _ => {
                return Err(CredentialError::WrongField {
                    field: "log_entries",
                    reason: "expected CBOR array",
                }
                .into())
            }
        };
        if arr.len() > MAX_LOG_ENTRIES_PER_BATCH {
            return Err(CredentialError::WrongField {
                field: "log_entries",
                reason: "log_entries exceeds MAX_LOG_ENTRIES_PER_BATCH",
            }
            .into());
        }

        if arr.len() < 2 {
            return Err(CredentialError::WrongField {
                field: "log_entries",
                reason: "a batch requires an open and close record",
            }
            .into());
        }

        let mut log_entries: Vec<DisasterLogRecord> = Vec::with_capacity(arr.len());
        for entry_cbor in arr {
            let entry_bytes_bs: ByteString = match entry_cbor.into_case() {
                CBORCase::ByteString(b) => b,
                _ => {
                    return Err(CredentialError::WrongField {
                        field: "log_entries",
                        reason: "expected each entry to be a byte string of canonical CBOR",
                    }
                    .into())
                }
            };
            let entry_bytes = entry_bytes_bs.data();
            if entry_bytes.len() > MAX_DISASTER_LOG_ENTRY_PAYLOAD + 256 {
                return Err(CredentialError::BytesTooLong {
                    field: "log_entries[]",
                    max: MAX_DISASTER_LOG_ENTRY_PAYLOAD + 256,
                    actual: entry_bytes.len(),
                }
                .into());
            }
            let entry = DisasterLogRecord::decode(entry_bytes)?;
            log_entries.push(entry);
        }

        let head_hash_vec = extract_bytes(&map, "log_head_hash", Some(32))?;
        let mut log_head_hash = [0u8; 32];
        log_head_hash.copy_from_slice(&head_hash_vec);

        Ok(Self {
            site_did,
            round_id,
            round_opened_at,
            round_closed_at,
            log_entries,
            log_head_hash,
        })
    }

    fn to_map(&self) -> Map {
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("type", "disaster_batch".to_string());
        map.insert("site_did", self.site_did.as_str().to_string());
        insert_bytes(&mut map, "round_id", &self.round_id);
        map.insert("round_opened_at", self.round_opened_at);
        map.insert("round_closed_at", self.round_closed_at);

        // Each entry is encoded as a byte string of its canonical
        // CBOR encoding, NOT as a nested map. This keeps the
        // canonical hash chain working: a verifier reading a batch
        // can hash each entry's bytes directly without re-encoding.
        let entry_byte_strings: Vec<ByteString> = self
            .log_entries
            .iter()
            .map(|e| ByteString::from(e.as_bytes()))
            .collect();
        map.insert("log_entries", entry_byte_strings);

        insert_bytes(&mut map, "log_head_hash", &self.log_head_hash);
        map
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disaster::log_entry::{DisasterLogEntry, EntryType};

    fn sample_entry(seq: u64, prev_hash: [u8; 32]) -> DisasterLogEntry {
        DisasterLogEntry {
            seq,
            prev_hash,
            round_id: [0xBB; 8],
            timestamp: 1_700_000_000_000 + seq * 1000,
            roughtime_proof: vec![0xCC; 64],
            entry_type: if seq == 0 {
                EntryType::RoundOpen
            } else {
                EntryType::RoundClose
            },
            payload: vec![],
        }
    }

    fn sample_batch() -> DisasterBatch {
        let e0 = sample_entry(0, DisasterLogEntry::genesis_prev_hash());
        let e0_hash = e0.canonical_hash();
        let e1 = sample_entry(1, e0_hash);
        let head_hash = e1.canonical_hash();
        DisasterBatch {
            site_did: DidUri::new("did:web:site.example").unwrap(),
            round_id: [0xBB; 8],
            round_opened_at: 1_700_000_000_000,
            round_closed_at: 1_700_000_001_000,
            log_entries: [e0, e1]
                .iter()
                .map(|entry| {
                    let env = crate::codec::cose_sign1::Ed25519Envelope::sign(
                        entry.encode_payload(),
                        crate::codec::CosePurpose::DisasterLogEntry,
                        &ed25519_dalek::SigningKey::from_bytes(&[0x77; 32]),
                    )
                    .expect("sign fixture");
                    DisasterLogRecord::from_envelope(&env).expect("record")
                })
                .collect(),
            log_head_hash: head_hash,
        }
    }

    #[test]
    fn round_trip() {
        let batch = sample_batch();
        let bytes = batch.encode_payload().expect("bounded fixture");
        let decoded = DisasterBatch::decode_payload(&bytes).expect("decode");
        assert_eq!(decoded, batch);
    }
}
