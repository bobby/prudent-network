//! Cross-Site Trust Credential (`ADMISSION.md §5.1`).
//!
//! Site A says "I recognise Site B for capabilities {x, y, z}", signed
//! by A's root, logged to the federation transparency log. The
//! verifier walks chains of these credentials at Phase 1A.5 to resolve
//! cross-Site trust paths per §5.2.

use alloc::string::ToString;
use alloc::vec::Vec;

use dcbor::{Map, CBOR};
use sha2::{Digest, Sha256};

use super::member_vc::{decode_inclusion_proof, decode_keyset, decode_status_list_ref};
use super::{
    extract_bytes16, extract_protocol_version, extract_scope_set, extract_string_capped,
    extract_u64, insert_bytes, scope_set_strings, CredentialError, DidUri, InclusionProof,
    StatusListRef, MAX_DID_URI_LEN,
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
        let issuer = DidUri::new(extract_string_capped(&map, "issuer", MAX_DID_URI_LEN)?)?;
        let subject = DidUri::new(extract_string_capped(&map, "subject", MAX_DID_URI_LEN)?)?;

        // A self-issued X-Site TC is semantically meaningless (a Site
        // recognising itself) and the chain walker (1A.5) would loop
        // on it. Reject at decode rather than dispatch to the verifier.
        if issuer == subject {
            return Err(CredentialError::SelfIssuedXSiteTC(
                issuer.as_str().to_string(),
            ));
        }

        let subject_root_pubkeys = decode_keyset(&map, "subject_root_pubkeys")?;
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

// --- L25 domain-separated signing input (ADR-0033) --------------------

/// Domain tag for the [`XSiteTC`] hybrid-signature input. See
/// [`super::member_vc::MEMBER_VC_DOMAIN_TAG`] for the cross-credential
/// rationale.
pub const X_SITE_TC_DOMAIN_TAG: &[u8] = b"prudent-x-site-tc-v1\0";

/// Compute the canonical 32-byte SHA-256 digest the issuing Site's
/// hybrid root key signs for an [`XSiteTC`] per ADR-0033.
///
/// `X_SITE_TC_DOMAIN_TAG ‖ len_be(canonical_payload) ‖ canonical_payload`.
pub fn x_site_tc_signing_input(canonical_payload: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(X_SITE_TC_DOMAIN_TAG);
    h.update((canonical_payload.len() as u32).to_be_bytes());
    h.update(canonical_payload);
    let out = h.finalize();
    let mut a = [0u8; 32];
    a.copy_from_slice(&out);
    a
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

    #[test]
    fn decode_rejects_self_issued_tc() {
        // issuer == subject is rejected at decode — the chain walker
        // (1A.5) would otherwise loop on it.
        let mut tc = sample_tc();
        tc.issuer = DidUri::new("did:web:b.example").unwrap();
        // tc.subject is already did:web:b.example in sample_tc.
        let bytes = tc.encode_payload();
        let err = XSiteTC::decode_payload(&bytes).unwrap_err();
        assert!(
            matches!(err, CredentialError::SelfIssuedXSiteTC(ref d) if d == "did:web:b.example"),
            "expected SelfIssuedXSiteTC, got {err:?}"
        );
    }

    #[test]
    fn chain_three_tcs_subset_at_each_hop() {
        // L8 archetype: a three-link X-Site TC chain where each link
        // restricts the parent's recognised capabilities. The verifier
        // (1A.5) walks this chain with `ScopeSet::is_subset_of` at
        // each hop; lock the shape here.
        let (ks_a, _) = crate::identity::derive_keyset_from_seed([0xA1; 32]);
        let (ks_b, _) = crate::identity::derive_keyset_from_seed([0xB2; 32]);
        let (ks_c, _) = crate::identity::derive_keyset_from_seed([0xC3; 32]);
        let bytes_b = KeySetBytes::from(&ks_b);
        let bytes_c = KeySetBytes::from(&ks_c);

        // A → B with {mesh.peer, audit.read, service.host}
        let tc_ab = XSiteTC {
            tc_id: [0x01; 16],
            issuer: DidUri::new("did:web:a.example").unwrap(),
            subject: DidUri::new("did:web:b.example").unwrap(),
            subject_root_pubkeys: bytes_b.clone(),
            recognised_capabilities: ScopeSet::from_strings([
                "mesh.peer",
                "audit.read",
                "service.host",
            ])
            .unwrap(),
            ..sample_tc()
        };
        // B → C with {mesh.peer, audit.read}   ⊂ A→B
        let tc_bc = XSiteTC {
            tc_id: [0x02; 16],
            issuer: DidUri::new("did:web:b.example").unwrap(),
            subject: DidUri::new("did:web:c.example").unwrap(),
            subject_root_pubkeys: bytes_c.clone(),
            recognised_capabilities: ScopeSet::from_strings(["mesh.peer", "audit.read"]).unwrap(),
            ..sample_tc()
        };
        // Round-trip + invariant check.
        let round_ab = XSiteTC::decode_payload(&tc_ab.encode_payload()).unwrap();
        let round_bc = XSiteTC::decode_payload(&tc_bc.encode_payload()).unwrap();
        assert!(round_bc
            .recognised_capabilities
            .is_subset_of(&round_ab.recognised_capabilities));

        // Negative: a third hop that ADDS a scope must NOT be a subset.
        let tc_cd_bad = XSiteTC {
            recognised_capabilities: ScopeSet::from_strings(["mesh.peer", "admin.site"]).unwrap(),
            ..tc_bc.clone()
        };
        let round_cd = XSiteTC::decode_payload(&tc_cd_bad.encode_payload()).unwrap();
        assert!(!round_cd
            .recognised_capabilities
            .is_subset_of(&round_bc.recognised_capabilities));

        let _ = ks_a; // capability set sample doesn't need ks_a's bytes
    }

    #[test]
    fn l25_domain_tag_is_load_bearing() {
        // Locks ADR-0033 at the helper layer: bare-payload signatures
        // MUST NOT verify against `x_site_tc_signing_input(&payload)`
        // and vice versa.
        use crate::crypto::hybrid::{sign_hybrid_44, verify_hybrid_44};
        let (ks, sks) = derive_keyset_from_seed([0x78; 32]);
        let tc = sample_tc();
        let payload = tc.encode_payload();
        let digest = x_site_tc_signing_input(&payload);
        let bare_sig = sign_hybrid_44(&sks.ed25519, &sks.mldsa, &payload);
        let domain_sig = sign_hybrid_44(&sks.ed25519, &sks.mldsa, &digest);
        assert!(verify_hybrid_44(&ks.ed25519, &ks.mldsa, &digest, &bare_sig).is_err());
        assert!(verify_hybrid_44(&ks.ed25519, &ks.mldsa, &payload, &domain_sig).is_err());
        verify_hybrid_44(&ks.ed25519, &ks.mldsa, &digest, &domain_sig)
            .expect("matched pair verifies");
    }
}
