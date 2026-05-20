//! [`DisasterBatch`] — retroactive Rekor submission envelope wrapping
//! a Disaster Mode log per `ADMISSION.md §8.4`.

use alloc::string::ToString;
use alloc::vec::Vec;

use dcbor::{ByteString, CBORCase, Map, CBOR};
use sha2::{Digest, Sha256};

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
use crate::crypto::hybrid::{HybridSigError, HybridSignature44};
use crate::crypto::primitives::ED25519_SIG_LEN;

/// L25 domain-separation tag for [`DisasterBatch`] signing (ADR-0038,
/// closing ADR-0033 §"Open issues" item 2). The Site root hybrid pair
/// signs many Prudent artifacts; DisasterBatch's signing input MUST
/// carry an explicit `prudent-disaster-batch-v1` tag.
pub const DISASTER_BATCH_DOMAIN_TAG: &[u8] = b"prudent-disaster-batch-v1\0";

/// Compute the canonical 32-byte SHA-256 digest the Site root hybrid
/// pair signs for a [`DisasterBatch`] per ADR-0038.
///
/// The hash input is
/// `DISASTER_BATCH_DOMAIN_TAG ‖ len_be(canonical_payload) ‖
/// canonical_payload`.
pub fn disaster_batch_signing_input(canonical_payload: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DISASTER_BATCH_DOMAIN_TAG);
    h.update((canonical_payload.len() as u32).to_be_bytes());
    h.update(canonical_payload);
    let out = h.finalize();
    let mut a = [0u8; 32];
    a.copy_from_slice(&out);
    a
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
    pub log_entries: Vec<DisasterLogEntry>,
    /// SHA-256 of the canonical encoding of the last entry. Lets a
    /// verifier validate the head without re-hashing the whole chain
    /// (it still does, but the head_hash is a quick sanity check).
    pub log_head_hash: [u8; 32],
}

impl DisasterBatch {
    pub fn encode_payload(&self) -> Vec<u8> {
        let cbor: CBOR = self.to_map().into();
        cbor.to_cbor_data()
    }

    pub fn encode_to_envelope(
        &self,
        ed25519_sig: [u8; ED25519_SIG_LEN],
        mldsa_sig: Vec<u8>,
    ) -> Result<HybridEnvelope44, HybridSigError> {
        let signature = HybridSignature44::new(ed25519_sig, mldsa_sig)?;
        Ok(HybridEnvelope44 {
            payload: self.encode_payload(),
            signature,
        })
    }

    pub fn decode_from_envelope(env: &HybridEnvelope44) -> Result<Self, DisasterError> {
        Self::decode_payload(&env.payload)
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, DisasterError> {
        let map = open_map_with_limit(payload, MAX_DISASTER_BATCH_PAYLOAD)?;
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

        let mut log_entries: Vec<DisasterLogEntry> = Vec::with_capacity(arr.len());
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
            if entry_bytes.len() > MAX_DISASTER_LOG_ENTRY_PAYLOAD {
                return Err(CredentialError::BytesTooLong {
                    field: "log_entries[]",
                    max: MAX_DISASTER_LOG_ENTRY_PAYLOAD,
                    actual: entry_bytes.len(),
                }
                .into());
            }
            let entry = DisasterLogEntry::decode_payload(entry_bytes)?;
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
            .map(|e| ByteString::from(e.encode_payload().as_slice()))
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
            log_entries: vec![e0, e1],
            log_head_hash: head_hash,
        }
    }

    #[test]
    fn round_trip() {
        let batch = sample_batch();
        let bytes = batch.encode_payload();
        let decoded = DisasterBatch::decode_payload(&bytes).expect("decode");
        assert_eq!(decoded, batch);
    }

    #[test]
    fn l25_domain_tag_is_load_bearing() {
        // Locks ADR-0038 at the helper layer for DisasterBatch.
        // Bare-payload hybrid sig must NOT verify against
        // `disaster_batch_signing_input(&payload)` and vice versa.
        use crate::crypto::hybrid::{sign_hybrid_44, verify_hybrid_44};
        use crate::identity::derive_keyset_from_seed;
        let (ks, sks) = derive_keyset_from_seed([0x66; 32]);
        let payload = sample_batch().encode_payload();
        let digest = disaster_batch_signing_input(&payload);
        let bare_sig = sign_hybrid_44(&sks.ed25519, &sks.mldsa, &payload);
        let domain_sig = sign_hybrid_44(&sks.ed25519, &sks.mldsa, &digest);
        assert!(verify_hybrid_44(&ks.ed25519, &ks.mldsa, &digest, &bare_sig).is_err());
        assert!(verify_hybrid_44(&ks.ed25519, &ks.mldsa, &payload, &domain_sig).is_err());
        verify_hybrid_44(&ks.ed25519, &ks.mldsa, &digest, &domain_sig)
            .expect("matched domain-tagged pair verifies");
    }
}
