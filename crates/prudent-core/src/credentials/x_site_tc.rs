//! Cross-Site Trust Credential (`ADMISSION.md §5.1`).
//!
//! Site A says "I recognise Site B for capabilities {x, y, z}", signed
//! by A's root, logged to the federation transparency log. The
//! verifier walks chains of these credentials at Phase 1A.5 to resolve
//! cross-Site trust paths per §5.2.

use alloc::string::ToString;
use alloc::vec::Vec;

use dcbor::{CBORCase, Map, CBOR};

use super::member_vc::{decode_inclusion_proof, decode_keyset, decode_status_list_ref};
use super::{
    extract_bytes16, extract_protocol_version, extract_scope_set, extract_string, extract_u64,
    insert_bytes, scope_set_strings, CredentialError, DidUri, InclusionProof, StatusListRef,
};
use crate::capability::ScopeSet;
use crate::codec::cose::HybridEnvelope44;
use crate::crypto::hybrid::HybridSignature44;
use crate::identity::KeySetBytes;

/// Cross-Site Trust Credential per `ADMISSION.md §5.1`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct XSiteTC {
    /// UUIDv7 identifying this credential.
    pub tc_id: [u8; 16],
    /// Issuing Site.
    pub issuer: DidUri,
    /// Recognised Site.
    pub subject: DidUri,
    /// The subject Site's current root signing keys (snapshot at
    /// issuance).
    pub subject_root_pubkeys: KeySetBytes,
    /// Subset of capabilities the issuer recognises from the subject.
    ///
    /// **L8.** Verifier enforces `recognised_capabilities` ⊆ issuer's
    /// own capabilities at each chain hop. Use
    /// [`ScopeSet::is_subset_of`](crate::capability::ScopeSet::is_subset_of).
    pub recognised_capabilities: ScopeSet,
    /// Validity window (typically 1–2 years per §5.1).
    pub valid_from: u64,
    pub valid_until: u64,
    /// Pointer to the issuer's TC-status list bucket.
    pub status_list_ref: StatusListRef,
    /// Rekor v2 inclusion proof.
    pub transparency_proof: InclusionProof,
}

impl XSiteTC {
    pub fn encode_payload(&self) -> Vec<u8> {
        let map = self.to_map();
        let cbor: CBOR = map.into();
        cbor.to_cbor_data()
    }

    pub fn encode_to_envelope(&self, signature: HybridSignature44) -> HybridEnvelope44 {
        HybridEnvelope44 {
            payload: self.encode_payload(),
            signature,
        }
    }

    pub fn decode_from_envelope(env: &HybridEnvelope44) -> Result<Self, CredentialError> {
        Self::decode_payload(&env.payload)
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, CredentialError> {
        let map = super::open_map(payload)?;
        extract_protocol_version(&map, 1)?;

        let tc_id = extract_bytes16(&map, "tc_id")?;
        let issuer = DidUri::new(extract_string(&map, "issuer")?)?;
        let subject = DidUri::new(extract_string(&map, "subject")?)?;
        let subject_root_pubkeys = decode_keyset_at(&map, "subject_root_pubkeys")?;
        let recognised_capabilities = extract_scope_set(&map, "recognised_capabilities")?;
        let valid_from = extract_u64(&map, "valid_from")?;
        let valid_until = extract_u64(&map, "valid_until")?;
        let status_list_ref = decode_status_list_ref(&map)?;
        let transparency_proof = decode_inclusion_proof(&map)?;

        Ok(Self {
            tc_id,
            issuer,
            subject,
            subject_root_pubkeys,
            recognised_capabilities,
            valid_from,
            valid_until,
            status_list_ref,
            transparency_proof,
        })
    }

    fn to_map(&self) -> Map {
        let mut map = Map::new();
        map.insert("v", 1u64);
        insert_bytes(&mut map, "tc_id", &self.tc_id);
        map.insert("issuer", self.issuer.as_str().to_string());
        map.insert("subject", self.subject.as_str().to_string());

        let mut keys_map = Map::new();
        insert_bytes(&mut keys_map, "ed25519", &self.subject_root_pubkeys.ed25519);
        insert_bytes(&mut keys_map, "mldsa", &self.subject_root_pubkeys.mldsa);
        insert_bytes(&mut keys_map, "x25519", &self.subject_root_pubkeys.x25519);
        insert_bytes(&mut keys_map, "mlkem", &self.subject_root_pubkeys.mlkem);
        map.insert("subject_root_pubkeys", keys_map);

        map.insert(
            "recognised_capabilities",
            scope_set_strings(&self.recognised_capabilities),
        );
        map.insert("valid_from", self.valid_from);
        map.insert("valid_until", self.valid_until);

        let mut slr_map = Map::new();
        slr_map.insert("bucket_url", self.status_list_ref.bucket_url.clone());
        slr_map.insert("bucket_index", self.status_list_ref.bucket_index as u64);
        map.insert("status_list_ref", slr_map);

        let mut tp_map = Map::new();
        insert_bytes(&mut tp_map, "log_id", &self.transparency_proof.log_id);
        tp_map.insert("log_index", self.transparency_proof.log_index);
        let path_bytes: Vec<dcbor::ByteString> = self
            .transparency_proof
            .merkle_path
            .iter()
            .map(|h| dcbor::ByteString::from(h.as_slice()))
            .collect();
        tp_map.insert("merkle_path", path_bytes);
        let mut sth_map = Map::new();
        sth_map.insert("tree_size", self.transparency_proof.sth_ref.tree_size);
        insert_bytes(
            &mut sth_map,
            "root_hash",
            &self.transparency_proof.sth_ref.root_hash,
        );
        sth_map.insert("timestamp", self.transparency_proof.sth_ref.timestamp);
        insert_bytes(&mut sth_map, "sig", &self.transparency_proof.sth_ref.sig);
        tp_map.insert("sth_ref", sth_map);
        map.insert("transparency_proof", tp_map);

        map
    }
}

/// Decode a `KeySetBytes` from a nested map under `key`. Mirrors
/// `member_vc::decode_keyset` but allows the caller to specify the
/// key (the X-Site TC uses `"subject_root_pubkeys"` instead of
/// `"subject_keys"`).
fn decode_keyset_at(map: &Map, key: &'static str) -> Result<KeySetBytes, CredentialError> {
    let keys_cbor = map
        .get::<&str, CBOR>(key)
        .ok_or(CredentialError::MissingField(key))?;
    let keys_map = match keys_cbor.into_case() {
        CBORCase::Map(m) => m,
        _ => return Err(CredentialError::NotAMap("keyset field not a map")),
    };
    // Reuse the inner-fields portion of `decode_keyset` by manually
    // walking the four pubkey fields.
    use super::extract_bytes;
    use crate::identity::{MLDSA44_PUBKEY_LEN, MLKEM768_PUBKEY_LEN};
    let ed25519 = super::extract_bytes32(&keys_map, "ed25519")?;
    let x25519 = super::extract_bytes32(&keys_map, "x25519")?;
    let mldsa = extract_bytes(&keys_map, "mldsa", Some(MLDSA44_PUBKEY_LEN))?;
    let mlkem = extract_bytes(&keys_map, "mlkem", Some(MLKEM768_PUBKEY_LEN))?;
    let _ = decode_keyset; // suppress unused-import lint when key matches default
    Ok(KeySetBytes {
        ed25519,
        mldsa,
        x25519,
        mlkem,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::{InclusionProof, SthRef};
    use crate::identity::derive_keyset_from_seed;

    fn sample_tc() -> XSiteTC {
        let (ks, _sks) = derive_keyset_from_seed([0x77; 32]);
        let bytes = KeySetBytes::from(&ks);
        XSiteTC {
            tc_id: [0xBB; 16],
            issuer: DidUri::new("did:web:a.example").unwrap(),
            subject: DidUri::new("did:web:b.example").unwrap(),
            subject_root_pubkeys: bytes,
            recognised_capabilities: ScopeSet::from_strings(["mesh.peer", "service.host"]).unwrap(),
            valid_from: 1_700_000_000_000,
            valid_until: 1_700_000_000_000 + 2 * 365 * 24 * 60 * 60 * 1000,
            status_list_ref: StatusListRef::new("https://a.example/tc-status/0.cbor", 7).unwrap(),
            transparency_proof: InclusionProof {
                log_id: [0xCC; 32],
                log_index: 9876,
                merkle_path: vec![[0xDD; 32]],
                sth_ref: SthRef {
                    tree_size: 50_000,
                    root_hash: [0xEE; 32],
                    timestamp: 1_700_000_100_000,
                    sig: vec![0xFF; 64],
                },
            },
        }
    }

    #[test]
    fn round_trip() {
        let tc = sample_tc();
        let bytes = tc.encode_payload();
        let decoded = XSiteTC::decode_payload(&bytes).expect("decode");
        assert_eq!(decoded, tc);
    }
}
