//! [`DisasterAuthorization`] — N-of-M officer-co-signed authorisation
//! to issue a member credential locally during Disaster Mode
//! (`ADMISSION.md §8.4`).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use dcbor::{ByteString, CBORCase, Map, CBOR};

use super::{
    DisasterBinding, DisasterError, MAX_DISASTER_AUTH_PAYLOAD, MAX_OFFICERS_PER_AUTH,
    MAX_OFFICER_ID_LEN,
};
use crate::capability::ScopeSet;
use crate::credentials::member_vc::decode_keyset;
use crate::credentials::{
    extract_bytes, extract_bytes16, extract_protocol_version, extract_scope_set,
    extract_string_capped, extract_u64, insert_bytes, open_map_with_limit, scope_set_strings,
    CredentialError, DidUri, MAX_DID_URI_LEN, MAX_TYPE_DISCRIMINATOR_LEN,
};
use crate::crypto::hybrid::HybridSignature44;
use crate::crypto::primitives::{ED25519_SIG_LEN, MLDSA44_SIG_LEN};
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

/// Officer-authorized local issuance with a Site root countersignature.
///
/// Officers sign the bytes from [officer_signing_input]. After the quorum is
/// collected the Site root signs [Self::site_root_signing_input] and includes
/// its inline signature. Verification requires both roles.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DisasterAuthorization {
    pub issuance_id: [u8; 16],
    pub target: IssuanceTarget,
    pub site_did: DidUri,
    pub round_id: [u8; 8],
    pub officer_signatures: Vec<OfficerSig>,
    /// Site root hybrid countersignature. Absent while collecting signatures.
    pub site_root_sig: Option<HybridSignature44>,
}

impl DisasterAuthorization {
    /// Canonical encoding of the full authorization for wire transport
    /// (includes `officer_signatures` and, when set, `site_root_sig`).
    pub fn encode_payload(&self) -> Vec<u8> {
        let cbor: CBOR = self
            .to_map(/*officer_sigs=*/ true, /*site_root_sig=*/ true)
            .into();
        cbor.to_cbor_data()
    }

    /// Canonical bytes the Site root signs to populate
    /// [`Self::site_root_sig`]: full authorization MINUS the inline
    /// `site_root_sig` field (the officer signatures ARE included —
    /// the Site root countersigns the officer-attested content).
    pub fn site_root_signing_payload(&self) -> Vec<u8> {
        let cbor: CBOR = self
            .to_map(/*officer_sigs=*/ true, /*site_root_sig=*/ false)
            .into();
        cbor.to_cbor_data()
    }

    /// Tagged bytes signed directly by both Site root keys. The canonical
    /// payload includes the officer signatures and excludes the Site signature.
    pub fn site_root_signing_input(&self) -> Vec<u8> {
        self.site_root_signing_input_with_binding(None)
    }

    /// Site countersignature input under the independently selected deployment binding.
    pub fn site_root_signing_input_with_binding(
        &self,
        binding: Option<&DisasterBinding>,
    ) -> Vec<u8> {
        authorization_input(
            DISASTER_SITE_ROOT_DOMAIN_TAG,
            b"prudent-disaster-site-root-v2\0",
            &self.site_root_signing_payload(),
            binding,
        )
    }

    pub(super) fn check_officer_signature_limits(&self) -> Result<(), DisasterError> {
        if self.officer_signatures.len() > MAX_OFFICERS_PER_AUTH {
            return Err(CredentialError::WrongField {
                field: "officer_signatures",
                reason: "signature count exceeds MAX_OFFICERS_PER_AUTH",
            }
            .into());
        }
        for signature in &self.officer_signatures {
            if signature.officer_id.is_empty() || signature.officer_id.len() > MAX_OFFICER_ID_LEN {
                return Err(CredentialError::WrongField {
                    field: "officer_id",
                    reason: "officer ID must have between 1 and 64 bytes",
                }
                .into());
            }
        }
        Ok(())
    }

    /// Verify the authorization names the identity derived from its four keys.
    pub fn verify_subject_binding(&self) -> Result<(), DisasterError> {
        let thumbprint = self
            .target
            .subject_keys
            .thumbprint()
            .map_err(DisasterError::SubjectKeyset)?;
        if thumbprint.as_bytes() != &self.target.subject_pubkey_thumbprint {
            return Err(DisasterError::SubjectThumbprintMismatch);
        }
        Ok(())
    }

    /// Verify the required inline Site root signature against the pinned keys.
    pub fn verify_site_root_sig(&self, site_root_pks: &KeySetBytes) -> Result<(), DisasterError> {
        self.verify_site_root_sig_with_binding(site_root_pks, None)
    }

    pub fn verify_site_root_sig_with_binding(
        &self,
        site_root_pks: &KeySetBytes,
        binding: Option<&DisasterBinding>,
    ) -> Result<(), DisasterError> {
        use crate::crypto::hybrid::verify_hybrid_44_bytes;
        if let Some(binding) = binding {
            binding.check_round(self.round_id)?;
        }
        let sig = self
            .site_root_sig
            .as_ref()
            .ok_or(DisasterError::SiteRootSigMissing)?;
        self.check_officer_signature_limits()?;
        let input = self.site_root_signing_input_with_binding(binding);
        verify_hybrid_44_bytes(&site_root_pks.ed25519, &site_root_pks.mldsa, &input, sig)
            .map_err(|source| DisasterError::SiteRootSigFailed { source })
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
        let site_root_sig = decode_optional_site_root_sig(&map)?;

        let authorization = Self {
            issuance_id,
            target,
            site_did,
            round_id,
            officer_signatures,
            site_root_sig,
        };
        if authorization.encode_payload() != payload {
            return Err(CredentialError::WrongField {
                field: "disaster authorization",
                reason: "unexpected fields or noncanonical payload",
            }
            .into());
        }
        Ok(authorization)
    }

    /// Canonical payload for officer signing, before either role's signatures
    /// are present. Use [officer_signing_input] to sign it.
    pub fn officer_signing_payload(&self) -> Vec<u8> {
        let cbor: CBOR = self
            .to_map(/*officer_sigs=*/ false, /*site_root_sig=*/ false)
            .into();
        cbor.to_cbor_data()
    }

    fn to_map(&self, with_officer_signatures: bool, with_site_root_sig: bool) -> Map {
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
        if with_site_root_sig {
            if let Some(sig) = &self.site_root_sig {
                let mut sig_map = Map::new();
                insert_bytes(&mut sig_map, "ed25519", &sig.ed25519);
                insert_bytes(&mut sig_map, "mldsa", &sig.mldsa);
                map.insert("site_root_sig", sig_map);
            }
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

fn decode_optional_site_root_sig(map: &Map) -> Result<Option<HybridSignature44>, DisasterError> {
    let sig_cbor = match map.get::<&str, CBOR>("site_root_sig") {
        Some(c) => c,
        None => return Ok(None),
    };
    let sig_map = match sig_cbor.into_case() {
        CBORCase::Map(m) => m,
        _ => {
            return Err(CredentialError::WrongField {
                field: "site_root_sig",
                reason: "expected CBOR map",
            }
            .into())
        }
    };
    let ed25519_bytes = extract_bytes(&sig_map, "ed25519", Some(ED25519_SIG_LEN))?;
    let mut ed25519_arr = [0u8; ED25519_SIG_LEN];
    ed25519_arr.copy_from_slice(&ed25519_bytes);

    let mldsa_bytes = extract_bytes(&sig_map, "mldsa", Some(MLDSA44_SIG_LEN))?;

    let sig = HybridSignature44::new(ed25519_arr, mldsa_bytes).map_err(|_| {
        CredentialError::WrongField {
            field: "site_root_sig",
            reason: "ML-DSA-44 signature length mismatch",
        }
    })?;
    Ok(Some(sig))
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
        if officer_id.is_empty() {
            return Err(CredentialError::WrongField {
                field: "officer_id",
                reason: "officer ID cannot be empty",
            }
            .into());
        }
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

/// Literal prefix for raw officer signatures over a disaster authorization.
pub const DISASTER_OFFICER_DOMAIN_TAG: &[u8] = b"prudent-disaster-officer-v1\0";
/// Literal prefix for raw Site root countersignatures.
pub const DISASTER_SITE_ROOT_DOMAIN_TAG: &[u8] = b"prudent-disaster-site-root-v1\0";

/// Tagged bytes signed directly by an officer. Both roles' signatures are
/// excluded from the canonical payload.
pub fn officer_signing_input(auth: &DisasterAuthorization) -> Vec<u8> {
    officer_signing_input_with_binding(auth, None)
}

/// Officer input under the independently selected deployment binding.
pub fn officer_signing_input_scoped(
    auth: &DisasterAuthorization,
    binding: &DisasterBinding,
) -> Vec<u8> {
    officer_signing_input_with_binding(auth, Some(binding))
}

pub(super) fn officer_signing_input_with_binding(
    auth: &DisasterAuthorization,
    binding: Option<&DisasterBinding>,
) -> Vec<u8> {
    authorization_input(
        DISASTER_OFFICER_DOMAIN_TAG,
        b"prudent-disaster-officer-v2\0",
        &auth.officer_signing_payload(),
        binding,
    )
}

fn authorization_input(
    unscoped_tag: &[u8],
    scoped_tag: &[u8],
    payload: &[u8],
    binding: Option<&DisasterBinding>,
) -> Vec<u8> {
    let Some(binding) = binding else {
        return tagged_input(unscoped_tag, payload);
    };
    let mut input = tagged_input(scoped_tag, payload);
    input.extend_from_slice(&(binding.as_bytes().len() as u64).to_be_bytes());
    input.extend_from_slice(binding.as_bytes());
    input
}

fn tagged_input(tag: &[u8], payload: &[u8]) -> Vec<u8> {
    let length = (payload.len() as u64).to_be_bytes();
    let mut input = Vec::with_capacity(tag.len() + length.len() + payload.len());
    input.extend_from_slice(tag);
    input.extend_from_slice(&length);
    input.extend_from_slice(payload);
    input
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
            site_root_sig: None,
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
        let mut map = sample_auth().to_map(true, true);
        map.insert("type", "disaster_authorization_v2".to_string());
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err = DisasterAuthorization::decode_payload(&bytes).unwrap_err();
        assert!(matches!(
            err,
            DisasterError::Credential(CredentialError::WrongField { field: "type", .. })
        ));
    }

    #[test]
    fn site_root_signing_input_excludes_inline_site_root_sig() {
        // The Site root signs its own input → the input MUST be
        // independent of whether site_root_sig is populated; otherwise
        // the signature would self-reference.
        let mut auth = sample_auth();
        let a = auth.site_root_signing_input();
        auth.site_root_sig = Some(
            HybridSignature44::new([0u8; ED25519_SIG_LEN], vec![0u8; MLDSA44_SIG_LEN])
                .expect("zero-bytes sig of correct length"),
        );
        let b = auth.site_root_signing_input();
        assert_eq!(a, b);
    }

    #[test]
    fn signing_roles_use_distinct_literal_tags_and_exact_lengths() {
        let auth = sample_auth();
        let officer_payload = auth.officer_signing_payload();
        let site_payload = auth.site_root_signing_payload();
        let mut expected_officer = b"prudent-disaster-officer-v1\0".to_vec();
        expected_officer.extend_from_slice(&(officer_payload.len() as u64).to_be_bytes());
        expected_officer.extend_from_slice(&officer_payload);
        let mut expected_site = b"prudent-disaster-site-root-v1\0".to_vec();
        expected_site.extend_from_slice(&(site_payload.len() as u64).to_be_bytes());
        expected_site.extend_from_slice(&site_payload);

        assert_eq!(officer_signing_input(&auth), expected_officer);
        assert_eq!(auth.site_root_signing_input(), expected_site);
    }

    #[test]
    fn round_trip_with_inline_site_root_sig() {
        // A populated inline site_root_sig must round-trip through
        // the wire format.
        let mut auth = sample_auth();
        let hybrid =
            HybridSignature44::new([0x55u8; ED25519_SIG_LEN], vec![0xAAu8; MLDSA44_SIG_LEN])
                .expect("constant-length sig");
        auth.site_root_sig = Some(hybrid);
        let bytes = auth.encode_payload();
        let decoded = DisasterAuthorization::decode_payload(&bytes).expect("decode");
        assert_eq!(decoded, auth);
        assert!(decoded.site_root_sig.is_some());
    }

    #[test]
    fn verify_site_root_sig_round_trip() {
        use crate::crypto::hybrid::sign_hybrid_44;
        use crate::identity::derive_keyset_from_seed;

        let (ks, sks) = derive_keyset_from_seed([0x42; 32]);
        let mut auth = sample_auth();
        let input = auth.site_root_signing_input();
        let sig = sign_hybrid_44(&sks.ed25519, &sks.mldsa, &input);
        auth.site_root_sig = Some(sig);

        let pks: KeySetBytes = (&ks).into();
        auth.verify_site_root_sig(&pks)
            .expect("inline sig must verify");
    }

    #[test]
    fn verify_site_root_sig_rejects_officer_and_retired_digest_inputs() {
        use crate::{codec::domain_separated_digest, crypto::hybrid::sign_hybrid_44};

        let (keys, secrets) = derive_keyset_from_seed([0x42; 32]);
        let mut auth = sample_auth();
        let pks = KeySetBytes::from(&keys);
        let old_digest = domain_separated_digest(
            b"prudent-disaster-auth-v1\0",
            &auth.site_root_signing_payload(),
        );
        for input in [officer_signing_input(&auth), old_digest.to_vec()] {
            auth.site_root_sig = Some(sign_hybrid_44(&secrets.ed25519, &secrets.mldsa, &input));
            assert!(matches!(
                auth.verify_site_root_sig(&pks),
                Err(DisasterError::SiteRootSigFailed { .. })
            ));
        }
    }

    #[test]
    fn verify_site_root_sig_rejects_missing() {
        let (ks, _sks) = derive_keyset_from_seed([0x42; 32]);
        let pks: KeySetBytes = (&ks).into();
        let auth = sample_auth(); // site_root_sig: None
        let err = auth.verify_site_root_sig(&pks).unwrap_err();
        assert!(matches!(err, DisasterError::SiteRootSigMissing));
    }
}
