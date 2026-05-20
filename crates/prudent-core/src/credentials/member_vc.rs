//! Member Verifiable Credential (`ADMISSION.md §3.2`).
//!
//! Issued by a Site to a member; wrapped in [`HybridEnvelope44`]
//! (Ed25519 + ML-DSA-44 hybrid signature per `PROTOCOLS §3.1`).
//! 1-year typical validity.

use alloc::format;
use alloc::string::ToString;
use alloc::vec::Vec;

use dcbor::{ByteString, CBORCase, Map, CBOR};
use sha2::{Digest, Sha256};

use super::{
    extract_bytes, extract_bytes16, extract_bytes32, extract_bytes_capped,
    extract_protocol_version, extract_scope_set, extract_string_capped, extract_u64, insert_bytes,
    scope_set_strings, CredentialError, DidUri, InclusionProof, StatusListRef, SthRef,
    MAX_BUCKET_URL_LEN, MAX_DID_URI_LEN, MAX_MERKLE_PATH_LEN, MAX_STH_SIG_LEN,
};
use crate::capability::ScopeSet;
use crate::codec::cose::HybridEnvelope44;
use crate::crypto::hybrid::HybridSignature44;
use crate::identity::{KeySetBytes, PubkeyThumbprint, MLDSA44_PUBKEY_LEN, MLKEM768_PUBKEY_LEN};

/// Member Verifiable Credential per `ADMISSION.md §3.2`.
///
/// Carries the member's four-pubkey identity, the capabilities the
/// issuing Site grants them, validity window, status-list pointer,
/// and a Rekor inclusion proof.
///
/// The whole credential is wrapped in a [`HybridEnvelope44`] (the
/// `COSE_Sign` two-entry hybrid signature) at issuance — see
/// [`Self::encode_to_envelope`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemberVC {
    /// UUIDv7 identifying this credential.
    pub vc_id: [u8; 16],
    /// Issuing Site's DID.
    pub issuer: DidUri,
    /// SHA-256 over the four-pubkey concatenation per `PROTOCOLS §4.1`.
    /// This is the L15 cross-protocol identity anchor — the same value
    /// derives the mesh-routing IPv6 IID.
    pub subject_pubkey_thumbprint: PubkeyThumbprint,
    /// The member's four public keys (signing + KEM, classical + PQ).
    pub subject_keys: KeySetBytes,
    /// Capability scopes granted by the issuing Site.
    pub capabilities: ScopeSet,
    /// Issuance time (epoch ms).
    pub valid_from: u64,
    /// Expiry (typically `valid_from + 1 year`).
    pub valid_until: u64,
    /// Pointer to the issuing Site's status-list bucket.
    pub status_list_ref: StatusListRef,
    /// Rekor v2 inclusion proof.
    pub transparency_proof: InclusionProof,
}

impl MemberVC {
    /// Serialize the credential's claim map to canonical dCBOR bytes.
    /// Use with [`HybridSignature44`] + [`HybridEnvelope44`] to produce
    /// a signed envelope.
    pub fn encode_payload(&self) -> Vec<u8> {
        let map = self.to_map();
        let cbor: CBOR = map.into();
        cbor.to_cbor_data()
    }

    /// Convenience: encode + wrap in a [`HybridEnvelope44`] given the
    /// hybrid signature over the payload.
    pub fn encode_to_envelope(&self, signature: HybridSignature44) -> HybridEnvelope44 {
        HybridEnvelope44 {
            payload: self.encode_payload(),
            signature,
        }
    }

    /// Decode from a [`HybridEnvelope44`]'s payload bytes.
    ///
    /// Does NOT cryptographically verify the envelope's signature —
    /// the verifier does that step separately by computing
    /// [`member_vc_signing_input`] over `envelope.payload` and calling
    /// [`crate::crypto::hybrid::verify_hybrid_44`]. This function
    /// extracts the typed credential fields from the payload only.
    pub fn decode_from_envelope(env: &HybridEnvelope44) -> Result<Self, CredentialError> {
        Self::decode_payload(&env.payload)
    }

    /// Decode from raw payload bytes (a canonical dCBOR map).
    pub fn decode_payload(payload: &[u8]) -> Result<Self, CredentialError> {
        let map = super::open_map(payload)?;
        extract_protocol_version(&map, 1)?;

        let vc_id = extract_bytes16(&map, "vc_id")?;
        let issuer = DidUri::new(extract_string_capped(&map, "issuer", MAX_DID_URI_LEN)?)?;
        let subject_pubkey_thumbprint =
            PubkeyThumbprint(extract_bytes32(&map, "subject_pubkey_thumbprint")?);
        let subject_keys = decode_keyset(&map, "subject_keys")?;

        // L15: subject_pubkey_thumbprint MUST be SHA-256 over the four
        // concatenated subject pubkeys per PROTOCOLS §4.1. The same
        // value derives the mesh-routing IPv6 IID; any drift here
        // breaks cross-protocol verifier identity binding.
        let computed_thumbprint =
            subject_keys
                .thumbprint()
                .map_err(|_| CredentialError::WrongField {
                    field: "subject_keys",
                    reason: "pubkey length invariant violated",
                })?;
        if computed_thumbprint != subject_pubkey_thumbprint {
            return Err(CredentialError::L15ThumbprintMismatch);
        }

        let capabilities = extract_scope_set(&map, "capabilities")?;
        let valid_from = extract_u64(&map, "valid_from")?;
        let valid_until = extract_u64(&map, "valid_until")?;
        let status_list_ref = decode_status_list_ref(&map)?;
        let transparency_proof = decode_inclusion_proof(&map)?;

        Ok(Self {
            vc_id,
            issuer,
            subject_pubkey_thumbprint,
            subject_keys,
            capabilities,
            valid_from,
            valid_until,
            status_list_ref,
            transparency_proof,
        })
    }

    fn to_map(&self) -> Map {
        let mut map = Map::new();
        map.insert("v", 1u64);
        insert_bytes(&mut map, "vc_id", &self.vc_id);
        map.insert("issuer", self.issuer.as_str().to_string());
        insert_bytes(
            &mut map,
            "subject_pubkey_thumbprint",
            self.subject_pubkey_thumbprint.as_bytes(),
        );
        // Subject keys: four sub-keys as a nested map, mirroring the
        // PROTOCOLS §4.1 canonical order.
        let mut keys_map = Map::new();
        insert_bytes(&mut keys_map, "ed25519", &self.subject_keys.ed25519);
        insert_bytes(&mut keys_map, "mldsa", &self.subject_keys.mldsa);
        insert_bytes(&mut keys_map, "x25519", &self.subject_keys.x25519);
        insert_bytes(&mut keys_map, "mlkem", &self.subject_keys.mlkem);
        map.insert("subject_keys", keys_map);
        map.insert("capabilities", scope_set_strings(&self.capabilities));
        map.insert("valid_from", self.valid_from);
        map.insert("valid_until", self.valid_until);
        // Status list ref: nested map.
        let mut slr_map = Map::new();
        slr_map.insert("bucket_url", self.status_list_ref.bucket_url.clone());
        slr_map.insert("bucket_index", self.status_list_ref.bucket_index as u64);
        map.insert("status_list_ref", slr_map);
        // Transparency proof: nested map.
        let mut tp_map = Map::new();
        insert_bytes(&mut tp_map, "log_id", &self.transparency_proof.log_id);
        tp_map.insert("log_index", self.transparency_proof.log_index);
        let path_bytes: Vec<ByteString> = self
            .transparency_proof
            .merkle_path
            .iter()
            .map(|h| ByteString::from(h.as_slice()))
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

// --- L25 domain-separated signing input (ADR-0033) --------------------

/// Domain tag for the [`MemberVC`] hybrid-signature input. The Ed25519
/// half of the Site root key signs MemberVCs, X-Site TCs, Federation
/// Groups, Capability Deltas, and Re-Affirmation Credentials — the
/// length-prefixed tag binds the signature to the *credential type*
/// at the signing-input layer rather than leaning on the canonical
/// CBOR `"type"` discriminator (which is defense-in-depth, never
/// primary defense, per `CLAUDE.md §"Domain separation"`).
pub const MEMBER_VC_DOMAIN_TAG: &[u8] = b"prudent-member-vc-v1\0";

/// Compute the canonical 32-byte SHA-256 digest the Site root hybrid
/// key signs for a [`MemberVC`] per ADR-0033.
///
/// The hash input is
/// `MEMBER_VC_DOMAIN_TAG ‖ len_be(canonical_payload) ‖ canonical_payload`.
///
/// Both the issuer (when signing) and every verifier path (when
/// verifying) call this helper so the signing input is byte-identical
/// on both sides.
pub fn member_vc_signing_input(canonical_payload: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(MEMBER_VC_DOMAIN_TAG);
    h.update((canonical_payload.len() as u32).to_be_bytes());
    h.update(canonical_payload);
    let out = h.finalize();
    let mut a = [0u8; 32];
    a.copy_from_slice(&out);
    a
}

// --- shared decode helpers (used by other credential types too) -------

/// Decode a [`KeySetBytes`] from the nested map at `key` within `map`.
/// `MemberVC` passes `"subject_keys"`; `XSiteTC` passes
/// `"subject_root_pubkeys"`.
pub(crate) fn decode_keyset(map: &Map, key: &'static str) -> Result<KeySetBytes, CredentialError> {
    let keys_cbor = map
        .get::<&str, CBOR>(key)
        .ok_or(CredentialError::MissingField(key))?;
    let keys_map = match keys_cbor.into_case() {
        CBORCase::Map(m) => m,
        _ => return Err(CredentialError::NotAMap("keyset field not a map")),
    };
    let ed25519 = extract_bytes32(&keys_map, "ed25519")?;
    let x25519 = extract_bytes32(&keys_map, "x25519")?;
    let mldsa = extract_bytes(&keys_map, "mldsa", Some(MLDSA44_PUBKEY_LEN))?;
    let mlkem = extract_bytes(&keys_map, "mlkem", Some(MLKEM768_PUBKEY_LEN))?;
    Ok(KeySetBytes {
        ed25519,
        mldsa,
        x25519,
        mlkem,
    })
}

pub(crate) fn decode_status_list_ref(map: &Map) -> Result<StatusListRef, CredentialError> {
    let slr_cbor = map
        .get::<&str, CBOR>("status_list_ref")
        .ok_or(CredentialError::MissingField("status_list_ref"))?;
    let slr_map = match slr_cbor.into_case() {
        CBORCase::Map(m) => m,
        _ => return Err(CredentialError::NotAMap("status_list_ref not a map")),
    };
    let bucket_url = extract_string_capped(&slr_map, "bucket_url", MAX_BUCKET_URL_LEN)?;
    let bucket_index_u64 = extract_u64(&slr_map, "bucket_index")?;
    let bucket_index: u32 =
        bucket_index_u64
            .try_into()
            .map_err(|_| CredentialError::WrongField {
                field: "bucket_index",
                reason: "value exceeds u32 range",
            })?;
    StatusListRef::new(bucket_url, bucket_index)
}

pub(crate) fn decode_inclusion_proof(map: &Map) -> Result<InclusionProof, CredentialError> {
    let tp_cbor = map
        .get::<&str, CBOR>("transparency_proof")
        .ok_or(CredentialError::MissingField("transparency_proof"))?;
    let tp_map = match tp_cbor.into_case() {
        CBORCase::Map(m) => m,
        _ => return Err(CredentialError::NotAMap("transparency_proof not a map")),
    };
    let log_id = extract_bytes32(&tp_map, "log_id")?;
    let log_index = extract_u64(&tp_map, "log_index")?;

    let merkle_path_raw: Vec<ByteString> =
        tp_map
            .extract::<&str, Vec<ByteString>>("merkle_path")
            .map_err(|e| match tp_map.get::<&str, CBOR>("merkle_path") {
                None => CredentialError::MissingField("merkle_path"),
                Some(_) => CredentialError::Dcbor(format!("merkle_path: {e}")),
            })?;
    if merkle_path_raw.len() > MAX_MERKLE_PATH_LEN {
        return Err(CredentialError::MerklePathTooLong(merkle_path_raw.len()));
    }
    let mut merkle_path = Vec::with_capacity(merkle_path_raw.len());
    for (i, bs) in merkle_path_raw.iter().enumerate() {
        if bs.data().len() != 32 {
            return Err(CredentialError::WrongByteLen {
                field: "merkle_path entry",
                expected: 32,
                actual: bs.data().len(),
            });
        }
        let _ = i; // index reserved for future error reporting
        let mut arr = [0u8; 32];
        arr.copy_from_slice(bs.data());
        merkle_path.push(arr);
    }

    let sth_cbor = tp_map
        .get::<&str, CBOR>("sth_ref")
        .ok_or(CredentialError::MissingField("sth_ref"))?;
    let sth_map = match sth_cbor.into_case() {
        CBORCase::Map(m) => m,
        _ => return Err(CredentialError::NotAMap("sth_ref not a map")),
    };
    let sth_ref = SthRef {
        tree_size: extract_u64(&sth_map, "tree_size")?,
        root_hash: extract_bytes32(&sth_map, "root_hash")?,
        timestamp: extract_u64(&sth_map, "timestamp")?,
        sig: extract_bytes_capped(&sth_map, "sig", MAX_STH_SIG_LEN)?,
    };

    Ok(InclusionProof {
        log_id,
        log_index,
        merkle_path,
        sth_ref,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::derive_keyset_from_seed;

    fn sample_vc() -> MemberVC {
        let (ks, _sks) = derive_keyset_from_seed([0x42; 32]);
        let bytes = KeySetBytes::from(&ks);
        let thumb = bytes.thumbprint().expect("canonical lengths");
        MemberVC {
            vc_id: [0xAA; 16],
            issuer: DidUri::new("did:web:site.example").unwrap(),
            subject_pubkey_thumbprint: thumb,
            subject_keys: bytes,
            capabilities: ScopeSet::from_strings(["mesh.peer", "audit.read"]).unwrap(),
            valid_from: 1_700_000_000_000,
            valid_until: 1_700_000_000_000 + 365 * 24 * 60 * 60 * 1000,
            status_list_ref: StatusListRef::new("https://site.example/status/0.cbor", 42).unwrap(),
            transparency_proof: InclusionProof {
                log_id: [0x11; 32],
                log_index: 12345,
                merkle_path: vec![[0x22; 32], [0x33; 32], [0x44; 32]],
                sth_ref: SthRef {
                    tree_size: 100_000,
                    root_hash: [0x55; 32],
                    timestamp: 1_700_000_500_000,
                    sig: vec![0x66; 64],
                },
            },
        }
    }

    #[test]
    fn encode_decode_round_trip() {
        let vc = sample_vc();
        let bytes = vc.encode_payload();
        let decoded = MemberVC::decode_payload(&bytes).expect("decode");
        assert_eq!(decoded, vc);
    }

    #[test]
    fn round_trip_is_byte_stable() {
        let vc = sample_vc();
        let a = vc.encode_payload();
        let b = vc.encode_payload();
        assert_eq!(a, b, "dCBOR canonical encoding must be byte-stable");
    }

    #[test]
    fn decode_rejects_wrong_protocol_version() {
        let mut map = sample_vc().to_map();
        map.insert("v", 99u64);
        let cbor: CBOR = map.into();
        let bytes = cbor.to_cbor_data();
        let err = MemberVC::decode_payload(&bytes).unwrap_err();
        assert!(matches!(
            err,
            CredentialError::WrongProtocolVersion {
                expected: 1,
                actual: 99
            }
        ));
    }

    #[test]
    fn decode_rejects_oversize_merkle_path() {
        let mut vc = sample_vc();
        vc.transparency_proof.merkle_path =
            (0..=MAX_MERKLE_PATH_LEN).map(|i| [i as u8; 32]).collect();
        let bytes = vc.encode_payload();
        let err = MemberVC::decode_payload(&bytes).unwrap_err();
        assert!(matches!(err, CredentialError::MerklePathTooLong(_)));
    }

    #[test]
    fn decode_rejects_short_did_uri() {
        let mut map = sample_vc().to_map();
        map.insert("issuer", "not-a-did".to_string());
        let cbor: CBOR = map.into();
        let bytes = cbor.to_cbor_data();
        let err = MemberVC::decode_payload(&bytes).unwrap_err();
        assert!(matches!(err, CredentialError::DidUriMissingPrefix));
    }

    #[test]
    fn decode_rejects_l15_thumbprint_mismatch() {
        // Lie about the thumbprint while keeping the keyset honest.
        // Must be rejected at decode (L15), not silently accepted for
        // the verifier (1A.5) to catch later.
        let mut vc = sample_vc();
        vc.subject_pubkey_thumbprint = PubkeyThumbprint([0xFF; 32]);
        let bytes = vc.encode_payload();
        let err = MemberVC::decode_payload(&bytes).unwrap_err();
        assert!(
            matches!(err, CredentialError::L15ThumbprintMismatch),
            "expected L15ThumbprintMismatch, got {err:?}"
        );
    }

    #[test]
    fn decode_rejects_oversize_sth_sig() {
        // Pack the SthRef.sig field with > MAX_STH_SIG_LEN bytes.
        let mut vc = sample_vc();
        vc.transparency_proof.sth_ref.sig = vec![0u8; super::super::MAX_STH_SIG_LEN + 1];
        let bytes = vc.encode_payload();
        let err = MemberVC::decode_payload(&bytes).unwrap_err();
        assert!(
            matches!(err, CredentialError::BytesTooLong { field: "sig", .. }),
            "expected BytesTooLong for sig, got {err:?}"
        );
    }

    #[test]
    fn decode_rejects_oversize_issuer_string() {
        // Bypass DidUri::new (which enforces the cap on construction)
        // by inserting a too-long string directly into the map.
        let huge = "did:web:".to_string() + &"a".repeat(super::super::MAX_DID_URI_LEN);
        let mut map = sample_vc().to_map();
        map.insert("issuer", huge);
        let cbor: CBOR = map.into();
        let bytes = cbor.to_cbor_data();
        let err = MemberVC::decode_payload(&bytes).unwrap_err();
        assert!(
            matches!(
                err,
                CredentialError::StringTooLong {
                    field: "issuer",
                    ..
                }
            ),
            "expected StringTooLong for issuer, got {err:?}"
        );
    }

    #[test]
    fn l25_domain_tag_is_load_bearing() {
        // Locks the L25 discipline (ADR-0033) at the helper layer.
        // A signature produced over the bare canonical payload MUST
        // NOT verify against `member_vc_signing_input(&payload)`, and
        // a signature produced over the helper digest MUST NOT
        // verify against the bare payload. Either direction is a
        // regression to the pre-ADR-0033 bare-payload signing the
        // 1D.0–1D.2 review caught.
        use crate::crypto::hybrid::{sign_hybrid_44, verify_hybrid_44};
        let (ks, sks) = derive_keyset_from_seed([0x44; 32]);
        let vc = sample_vc();
        let payload = vc.encode_payload();
        let digest = member_vc_signing_input(&payload);
        let bare_sig = sign_hybrid_44(&sks.ed25519, &sks.mldsa, &payload);
        let domain_sig = sign_hybrid_44(&sks.ed25519, &sks.mldsa, &digest);
        // Bare-payload sig fails under domain-tagged verify.
        assert!(verify_hybrid_44(&ks.ed25519, &ks.mldsa, &digest, &bare_sig).is_err());
        // Domain-tagged sig fails under bare-payload verify.
        assert!(verify_hybrid_44(&ks.ed25519, &ks.mldsa, &payload, &domain_sig).is_err());
        // Sanity: the matched pair does verify.
        verify_hybrid_44(&ks.ed25519, &ks.mldsa, &digest, &domain_sig)
            .expect("matched domain-tagged pair verifies");
    }
}
