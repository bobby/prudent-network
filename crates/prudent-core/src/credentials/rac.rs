//! Re-Affirmation Credential (`ADMISSION.md §7.1`).
//!
//! Short-validity (1 hour default) credential issued by a Site to
//! re-affirm that a member's underlying VC is still current. Wrapped
//! in [`Ed25519Envelope`] — `COSE_Sign1` with Ed25519 only per
//! `PROTOCOLS §3.1`: "PQ resistance bounded by short validity; size
//! matters at QR scale."
//!
//! The full 3-message Re-Affirmation challenge-response protocol is a
//! Phase 1B deliverable (`prudent_admission::issuer`). 1A.1 ships the
//! credential wire type only.

use alloc::string::ToString;
use alloc::vec::Vec;

use dcbor::{Map, CBOR};
use sha2::{Digest, Sha256};

use super::{
    extract_bytes16, extract_protocol_version, extract_string_capped, extract_u64, insert_bytes,
    CredentialError, DidUri, MAX_DID_URI_LEN, MAX_TYPE_DISCRIMINATOR_LEN,
};
use crate::codec::cose_sign1::Ed25519Envelope;
use crate::crypto::primitives::ED25519_SIG_LEN;

/// L25 domain-separation tag for [`Rac`] signing (ADR-0038, closing
/// the queued amendment from ADR-0033 §"Open issues" item 1). The
/// Site root Ed25519 key signs many Prudent artifacts; RAC's
/// signing input MUST carry an explicit `prudent-rac-v1` tag rather
/// than relying on the canonical-CBOR `"type"` discriminator, which
/// is defense-in-depth only.
pub const RAC_DOMAIN_TAG: &[u8] = b"prudent-rac-v1\0";

/// Compute the canonical 32-byte SHA-256 digest the Site root Ed25519
/// key signs for a [`Rac`] per ADR-0038.
///
/// The hash input is `RAC_DOMAIN_TAG ‖ len_be(canonical_payload) ‖
/// canonical_payload`. Both the issuer
/// ([`prudent_admission::issuer::rac`]) and the verifier
/// ([`prudent_admission::verifier::engine::verify_rac`]) call this
/// helper so the signing input is byte-identical on both sides.
pub fn rac_signing_input(canonical_payload: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(RAC_DOMAIN_TAG);
    h.update((canonical_payload.len() as u32).to_be_bytes());
    h.update(canonical_payload);
    let out = h.finalize();
    let mut a = [0u8; 32];
    a.copy_from_slice(&out);
    a
}

/// Re-Affirmation Credential per `ADMISSION.md §7.1`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Rac {
    /// UUIDv7 identifying this RAC.
    pub rac_id: [u8; 16],
    /// UUIDv7 of the VC this RAC affirms.
    pub vc_id_ref: [u8; 16],
    /// Issuance time (epoch ms).
    pub issued_at: u64,
    /// Expiry (typically `issued_at + 3_600_000` — 1 hour).
    pub valid_until: u64,
    /// Issuing Site's DID.
    pub issuer_did: DidUri,
}

impl Rac {
    pub fn encode_payload(&self) -> Vec<u8> {
        let cbor: CBOR = self.to_map().into();
        cbor.to_cbor_data()
    }

    pub fn encode_to_envelope(&self, signature: [u8; ED25519_SIG_LEN]) -> Ed25519Envelope {
        Ed25519Envelope {
            payload: self.encode_payload(),
            signature,
        }
    }

    pub fn decode_from_envelope(env: &Ed25519Envelope) -> Result<Self, CredentialError> {
        Self::decode_payload(&env.payload)
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, CredentialError> {
        let map = super::open_map(payload)?;
        extract_protocol_version(&map, 1)?;

        // Per the spec the `type` field is the literal text
        // `"reaffirmation_credential"`. We validate it for discriminator
        // purposes — a verifier that gets a request-shaped message
        // here should reject (L11 visibility, no silent coercion).
        let ty = extract_string_capped(&map, "type", MAX_TYPE_DISCRIMINATOR_LEN)?;
        if ty != "reaffirmation_credential" {
            return Err(CredentialError::WrongField {
                field: "type",
                reason: "expected `reaffirmation_credential`",
            });
        }

        let rac_id = extract_bytes16(&map, "rac_id")?;
        let vc_id_ref = extract_bytes16(&map, "vc_id_ref")?;
        let issued_at = extract_u64(&map, "issued_at")?;
        let valid_until = extract_u64(&map, "valid_until")?;
        let issuer_did = DidUri::new(extract_string_capped(&map, "issuer_did", MAX_DID_URI_LEN)?)?;

        Ok(Self {
            rac_id,
            vc_id_ref,
            issued_at,
            valid_until,
            issuer_did,
        })
    }

    fn to_map(&self) -> Map {
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("type", "reaffirmation_credential".to_string());
        insert_bytes(&mut map, "rac_id", &self.rac_id);
        insert_bytes(&mut map, "vc_id_ref", &self.vc_id_ref);
        map.insert("issued_at", self.issued_at);
        map.insert("valid_until", self.valid_until);
        map.insert("issuer_did", self.issuer_did.as_str().to_string());
        map
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_rac() -> Rac {
        Rac {
            rac_id: [0xA1; 16],
            vc_id_ref: [0xB2; 16],
            issued_at: 1_700_000_000_000,
            valid_until: 1_700_000_000_000 + 60 * 60 * 1000, // 1 hour
            issuer_did: DidUri::new("did:web:site.example").unwrap(),
        }
    }

    #[test]
    fn round_trip() {
        let rac = sample_rac();
        let bytes = rac.encode_payload();
        let decoded = Rac::decode_payload(&bytes).expect("decode");
        assert_eq!(decoded, rac);
    }

    #[test]
    fn decode_rejects_wrong_type_field() {
        let mut map = sample_rac().to_map();
        map.insert("type", "not_a_rac".to_string());
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err = Rac::decode_payload(&bytes).unwrap_err();
        assert!(matches!(
            err,
            CredentialError::WrongField { field: "type", .. }
        ));
    }

    #[test]
    fn l25_domain_tag_is_load_bearing() {
        // Locks the L25 discipline (ADR-0038) at the helper layer.
        // A sig over the bare canonical payload MUST NOT verify
        // against `rac_signing_input(&payload)`, and vice versa.
        // Catches an accidental migration back to bare-payload
        // signing in either direction.
        use crate::crypto::primitives::{sign_ed25519, verify_ed25519};
        use crate::identity::derive_keyset_from_seed;
        let (ks, sks) = derive_keyset_from_seed([0x55; 32]);
        let payload = sample_rac().encode_payload();
        let digest = rac_signing_input(&payload);
        let bare_sig = sign_ed25519(&sks.ed25519, &payload);
        let domain_sig = sign_ed25519(&sks.ed25519, &digest);
        // Bare-payload sig fails under domain-tagged verify.
        assert!(verify_ed25519(&ks.ed25519, &digest, &bare_sig).is_err());
        // Domain-tagged sig fails under bare-payload verify.
        assert!(verify_ed25519(&ks.ed25519, &payload, &domain_sig).is_err());
        // Sanity: the matched pair does verify.
        verify_ed25519(&ks.ed25519, &digest, &domain_sig)
            .expect("matched domain-tagged pair verifies");
    }
}
