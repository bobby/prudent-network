//! [`DisasterAuthorization`] — N-of-M officer-co-signed authorisation
//! to issue a member credential locally during Disaster Mode
//! (`ADMISSION.md §8.4`).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use dcbor::{ByteString, CBORCase, Map, CBOR};
use sha2::{Digest, Sha256};

use super::{DisasterError, MAX_DISASTER_AUTH_PAYLOAD, MAX_OFFICERS_PER_AUTH, MAX_OFFICER_ID_LEN};
use crate::capability::ScopeSet;
use crate::codec::cose::HybridEnvelope44;
use crate::credentials::member_vc::decode_keyset;
use crate::credentials::{
    extract_bytes, extract_bytes16, extract_protocol_version, extract_scope_set,
    extract_string_capped, extract_u64, insert_bytes, open_map_with_limit, scope_set_strings,
    CredentialError, DidUri, MAX_DID_URI_LEN, MAX_TYPE_DISCRIMINATOR_LEN,
};
use crate::crypto::hybrid::{HybridSigError, HybridSignature44};
use crate::crypto::primitives::ED25519_SIG_LEN;
use crate::identity::KeySetBytes;

/// The thing being authorised by an officer quorum — same shape as a
/// [`crate::credentials::MemberVC`] subject claim (minus revocation
/// status / transparency proof, which the disaster path can't yet
/// produce).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IssuanceTarget {
    /// SHA-256 over the four subject pubkeys (`PROTOCOLS §4.1`). L15
    /// cross-protocol binding anchor.
    pub subject_pubkey_thumbprint: [u8; 32],
    pub subject_keys: KeySetBytes,
    pub capabilities: ScopeSet,
    pub valid_from: u64,
    pub valid_until: u64,
}

/// One officer's signature on a [`DisasterAuthorization`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OfficerSig {
    pub officer_id: String,
    pub ed25519_sig: [u8; ED25519_SIG_LEN],
}

/// Officer-co-signed authorisation per `ADMISSION.md §8.4`. Each
/// officer signs `SHA-256(canonical_cbor(authorization without
/// officer_signatures and site_root_sig))` — the canonical signing
/// input is produced by [`officer_signing_input`] below.
///
/// The Site root also co-signs with a hybrid envelope; the
/// [`Self::encode_to_envelope`] / [`Self::decode_from_envelope`] pair
/// wraps the canonical CBOR encoding (including officer_signatures)
/// in [`HybridEnvelope44`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DisasterAuthorization {
    pub issuance_id: [u8; 16],
    pub target: IssuanceTarget,
    pub site_did: DidUri,
    pub round_id: [u8; 8],
    pub officer_signatures: Vec<OfficerSig>,
}

impl DisasterAuthorization {
    /// Canonical encoding of the full authorization (including
    /// officer_signatures, excluding the outer site_root_sig because
    /// that's the envelope wrapper).
    pub fn encode_payload(&self) -> Vec<u8> {
        let cbor: CBOR = self.to_map(true).into();
        cbor.to_cbor_data()
    }

    /// Wrap the authorization in a hybrid envelope using the supplied
    /// (Ed25519, ML-DSA-44) signature pair over [`Self::encode_payload`].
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
        let map = open_map_with_limit(payload, MAX_DISASTER_AUTH_PAYLOAD)?;
        extract_protocol_version(&map, 1)?;

        let ty = extract_string_capped(&map, "type", MAX_TYPE_DISCRIMINATOR_LEN)?;
        if ty != "disaster_authorization" {
            return Err(CredentialError::WrongField {
                field: "type",
                reason: "expected `disaster_authorization`",
            }
            .into());
        }

        let issuance_id = extract_bytes16(&map, "issuance_id")?;
        let target = decode_target(&map)?;
        let site_did = DidUri::new(extract_string_capped(&map, "site_did", MAX_DID_URI_LEN)?)?;
        let round_id_vec = extract_bytes(&map, "round_id", Some(8))?;
        let round_id: [u8; 8] = round_id_vec
            .try_into()
            .expect("length-checked above guarantees 8 bytes");

        let officer_signatures = decode_officer_signatures(&map)?;

        Ok(Self {
            issuance_id,
            target,
            site_did,
            round_id,
            officer_signatures,
        })
    }

    /// Canonical signing input for officer signatures per
    /// `ADMISSION.md §8.4`: the dCBOR encoding of the authorization
    /// WITHOUT the `officer_signatures` field. Officers sign
    /// `SHA-256(this)`.
    ///
    /// Domain separation is provided by the
    /// `"type": "disaster_authorization"` discriminator inside the
    /// canonical encoding — same posture as
    /// [`crate::credentials::OfflineCredentialOffer`]. The signing
    /// input is structurally distinct from any other typed CBOR
    /// artifact under the same officer key.
    pub fn officer_signing_payload(&self) -> Vec<u8> {
        let cbor: CBOR = self.to_map(false).into();
        cbor.to_cbor_data()
    }

    fn to_map(&self, with_officer_signatures: bool) -> Map {
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("type", "disaster_authorization".to_string());
        insert_bytes(&mut map, "issuance_id", &self.issuance_id);

        // target nested map
        let mut target_map = Map::new();
        insert_bytes(
            &mut target_map,
            "subject_pubkey_thumbprint",
            &self.target.subject_pubkey_thumbprint,
        );
        let mut keys_map = Map::new();
        insert_bytes(&mut keys_map, "ed25519", &self.target.subject_keys.ed25519);
        insert_bytes(&mut keys_map, "mldsa", &self.target.subject_keys.mldsa);
        insert_bytes(&mut keys_map, "x25519", &self.target.subject_keys.x25519);
        insert_bytes(&mut keys_map, "mlkem", &self.target.subject_keys.mlkem);
        target_map.insert("subject_keys", keys_map);
        target_map.insert("capabilities", scope_set_strings(&self.target.capabilities));
        target_map.insert("valid_from", self.target.valid_from);
        target_map.insert("valid_until", self.target.valid_until);
        map.insert("target", target_map);

        map.insert("site_did", self.site_did.as_str().to_string());
        insert_bytes(&mut map, "round_id", &self.round_id);

        if with_officer_signatures {
            let sigs: Vec<Map> = self
                .officer_signatures
                .iter()
                .map(officer_sig_to_map)
                .collect();
            map.insert("officer_signatures", sigs);
        }
        map
    }
}

fn officer_sig_to_map(s: &OfficerSig) -> Map {
    let mut m = Map::new();
    m.insert("officer_id", s.officer_id.clone());
    insert_bytes(&mut m, "ed25519_sig", &s.ed25519_sig);
    m
}

fn decode_target(map: &Map) -> Result<IssuanceTarget, DisasterError> {
    let target_cbor = map
        .get::<&str, CBOR>("target")
        .ok_or(CredentialError::MissingField("target"))?;
    let target_map = match target_cbor.into_case() {
        CBORCase::Map(m) => m,
        _ => return Err(CredentialError::NotAMap("target field not a map").into()),
    };

    let thumbprint_vec = extract_bytes(&target_map, "subject_pubkey_thumbprint", Some(32))?;
    let subject_pubkey_thumbprint: [u8; 32] = thumbprint_vec
        .try_into()
        .expect("length-checked above guarantees 32 bytes");

    let subject_keys = decode_keyset(&target_map, "subject_keys")?;
    let capabilities = extract_scope_set(&target_map, "capabilities")?;
    let valid_from = extract_u64(&target_map, "valid_from")?;
    let valid_until = extract_u64(&target_map, "valid_until")?;

    Ok(IssuanceTarget {
        subject_pubkey_thumbprint,
        subject_keys,
        capabilities,
        valid_from,
        valid_until,
    })
}

fn decode_officer_signatures(map: &Map) -> Result<Vec<OfficerSig>, DisasterError> {
    let raw_cbor = map
        .get::<&str, CBOR>("officer_signatures")
        .ok_or(CredentialError::MissingField("officer_signatures"))?;
    let arr = match raw_cbor.into_case() {
        CBORCase::Array(a) => a,
        _ => {
            return Err(CredentialError::WrongField {
                field: "officer_signatures",
                reason: "expected CBOR array",
            }
            .into())
        }
    };
    if arr.len() > MAX_OFFICERS_PER_AUTH {
        return Err(CredentialError::WrongField {
            field: "officer_signatures",
            reason: "officer_signatures exceeds MAX_OFFICERS_PER_AUTH",
        }
        .into());
    }
    let mut sigs: Vec<OfficerSig> = Vec::with_capacity(arr.len());
    for sig_cbor in arr {
        let m = match sig_cbor.into_case() {
            CBORCase::Map(m) => m,
            _ => return Err(CredentialError::NotAMap("officer_sig entry not a map").into()),
        };
        let officer_id = extract_string_capped(&m, "officer_id", MAX_OFFICER_ID_LEN)?;
        let sig_bytes: ByteString = m.extract::<&str, ByteString>("ed25519_sig").map_err(|e| {
            match m.get::<&str, CBOR>("ed25519_sig") {
                None => CredentialError::MissingField("ed25519_sig"),
                Some(_) => CredentialError::Dcbor(format!("ed25519_sig: {e}")),
            }
        })?;
        let sig_slice = sig_bytes.data();
        if sig_slice.len() != ED25519_SIG_LEN {
            return Err(CredentialError::WrongByteLen {
                field: "ed25519_sig",
                expected: ED25519_SIG_LEN,
                actual: sig_slice.len(),
            }
            .into());
        }
        let mut ed25519_sig = [0u8; ED25519_SIG_LEN];
        ed25519_sig.copy_from_slice(sig_slice);
        sigs.push(OfficerSig {
            officer_id,
            ed25519_sig,
        });
    }
    Ok(sigs)
}

/// Compute the SHA-256 hash that officers sign over per
/// `ADMISSION.md §8.4`. Both the issuer (when assembling officer sigs)
/// and the verifier (when validating them) call this helper so the
/// canonical input is byte-identical on both sides.
pub fn officer_signing_input(auth: &DisasterAuthorization) -> [u8; 32] {
    let payload = auth.officer_signing_payload();
    let mut h = Sha256::new();
    h.update(&payload);
    let out = h.finalize();
    let mut a = [0u8; 32];
    a.copy_from_slice(&out);
    a
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::derive_keyset_from_seed;

    fn sample_auth() -> DisasterAuthorization {
        let (ks, _sks) = derive_keyset_from_seed([0xAB; 32]);
        let bytes: KeySetBytes = (&ks).into();
        DisasterAuthorization {
            issuance_id: [0x9A; 16],
            target: IssuanceTarget {
                subject_pubkey_thumbprint: *ks.thumbprint().as_bytes(),
                subject_keys: bytes,
                capabilities: ScopeSet::from_strings(vec!["mesh.peer".to_string()])
                    .expect("scope set"),
                valid_from: 1_700_000_000_000,
                valid_until: 1_700_000_000_000 + 7 * 24 * 60 * 60 * 1000, // 7 days
            },
            site_did: DidUri::new("did:web:site.example").unwrap(),
            round_id: [0xAA; 8],
            officer_signatures: vec![
                OfficerSig {
                    officer_id: "alice".to_string(),
                    ed25519_sig: [0x77; 64],
                },
                OfficerSig {
                    officer_id: "bob".to_string(),
                    ed25519_sig: [0x66; 64],
                },
            ],
        }
    }

    #[test]
    fn round_trip() {
        let auth = sample_auth();
        let bytes = auth.encode_payload();
        let decoded = DisasterAuthorization::decode_payload(&bytes).expect("decode");
        assert_eq!(decoded, auth);
    }

    #[test]
    fn officer_signing_input_is_deterministic() {
        let auth = sample_auth();
        let a = officer_signing_input(&auth);
        let b = officer_signing_input(&auth);
        assert_eq!(a, b);
    }

    #[test]
    fn officer_signing_input_excludes_signatures() {
        // Two authorisations identical except for officer_signatures
        // MUST produce identical signing inputs (officers sign before
        // the aggregate signatures field exists).
        let mut a = sample_auth();
        let mut b = sample_auth();
        a.officer_signatures.clear();
        b.officer_signatures = vec![OfficerSig {
            officer_id: "carol".to_string(),
            ed25519_sig: [0x55; 64],
        }];
        assert_eq!(officer_signing_input(&a), officer_signing_input(&b));
    }

    #[test]
    fn officer_signing_input_distinguishes_different_targets() {
        let a = sample_auth();
        let mut b = a.clone();
        b.target.valid_until += 1; // 1 ms difference
        assert_ne!(officer_signing_input(&a), officer_signing_input(&b));
    }

    #[test]
    fn decode_rejects_wrong_type_field() {
        let mut map = sample_auth().to_map(true);
        map.insert("type", "disaster_authorization_v2".to_string());
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err = DisasterAuthorization::decode_payload(&bytes).unwrap_err();
        assert!(matches!(
            err,
            DisasterError::Credential(CredentialError::WrongField { field: "type", .. })
        ));
    }
}
