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

/// Officer-co-signed authorisation per `ADMISSION.md §8.4`. Each
/// officer signs `SHA-256(DISASTER_AUTH_DOMAIN_TAG ‖ len_be(canonical)
/// ‖ canonical_cbor(authorization without officer_signatures and
/// site_root_sig))` — the canonical signing input is produced by
/// [`officer_signing_input`] below.
///
/// # Site root countersignature
///
/// ADMISSION.md §8.4 line 429 specifies that an authorization carries
/// BOTH an N-of-M officer quorum AND a Site root countersignature so
/// the verifier can authenticate the issuing Site directly without
/// also having to authenticate the officer roster out-of-band. The
/// implementation supports two layouts:
///
/// 1. **Inline (preferred when a self-contained artifact is needed):**
///    populate the [`Self::site_root_sig`] field with a
///    [`HybridSignature44`] over [`Self::site_root_signing_input`].
///    The full canonical encoding ([`Self::encode_payload`]) carries
///    the signature inline; verifiers check it via
///    [`Self::verify_site_root_sig`].
/// 2. **Envelope-wrapped (back-compat with pre-1B.5 callers):** leave
///    [`Self::site_root_sig`] = `None` and instead wrap the
///    authorization in a [`HybridEnvelope44`] via
///    [`Self::encode_to_envelope`]. The envelope's hybrid signature
///    covers the same logical content (canonical of auth without
///    site_root_sig). The verifier decodes the envelope and verifies
///    against the Site's trusted-root hybrid keys.
///
/// A verifier MUST require at least one of the two paths to validate;
/// see `prudent_admission::disaster::verify::verify_disaster_issued`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DisasterAuthorization {
    pub issuance_id: [u8; 16],
    pub target: IssuanceTarget,
    pub site_did: DidUri,
    pub round_id: [u8; 8],
    pub officer_signatures: Vec<OfficerSig>,
    /// Optional Site root hybrid signature over
    /// [`Self::site_root_signing_input`] — `None` when the
    /// authorization is delivered via an envelope wrapper instead
    /// (legacy / convenience path). See the type-level doc-comment
    /// for the two layouts.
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

    /// Wrap the authorization in a hybrid envelope. The hybrid signature
    /// MUST be computed over [`Self::site_root_signing_input`]
    /// (canonical without `site_root_sig`), NOT over
    /// [`Self::encode_payload`] — otherwise an inline `site_root_sig`
    /// would self-reference. The envelope payload still carries the
    /// full wire form (including inline `site_root_sig` if set) so the
    /// envelope sig and inline sig are independently verifiable.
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

    /// Compute the 32-byte SHA-256 digest the Site root Ed25519 +
    /// ML-DSA-44 keys sign over to populate [`Self::site_root_sig`].
    ///
    /// The hash input is
    /// `DISASTER_AUTH_DOMAIN_TAG ‖ len_be(payload) ‖ payload`, where
    /// `payload` is [`Self::site_root_signing_payload`]. NOTE: the
    /// officer signing input and the Site root signing input share the
    /// same domain tag but cover different canonical payloads (the
    /// officer input ALSO excludes `officer_signatures`); they are
    /// therefore not byte-identical and cannot be cross-replayed.
    pub fn site_root_signing_input(&self) -> [u8; 32] {
        let payload = self.site_root_signing_payload();
        let mut h = Sha256::new();
        h.update(super::DISASTER_AUTH_DOMAIN_TAG);
        h.update((payload.len() as u32).to_be_bytes());
        h.update(&payload);
        let out = h.finalize();
        let mut a = [0u8; 32];
        a.copy_from_slice(&out);
        a
    }

    /// Compose an inline Site root signature. Returns a copy of `self`
    /// with [`Self::site_root_sig`] populated; the caller computes the
    /// hybrid signature over [`Self::site_root_signing_input`].
    pub fn with_site_root_sig(mut self, sig: HybridSignature44) -> Self {
        self.site_root_sig = Some(sig);
        self
    }

    /// Verify the inline Site root signature against `site_root_pks`.
    /// Returns `Ok(())` on success, `Err(())` if no inline signature is
    /// set, signature length is wrong, or verification fails.
    ///
    /// Verifiers MUST treat absence (`site_root_sig.is_none()`) as
    /// equivalent to a verify failure — the caller's responsibility is
    /// to either present an inline-signed authorization or to verify
    /// the envelope wrapper separately.
    pub fn verify_site_root_sig(&self, site_root_pks: &KeySetBytes) -> Result<(), DisasterError> {
        use crate::crypto::hybrid::verify_hybrid_44_bytes;
        let sig = self
            .site_root_sig
            .as_ref()
            .ok_or(DisasterError::SiteRootSigMissing)?;
        let digest = self.site_root_signing_input();
        verify_hybrid_44_bytes(&site_root_pks.ed25519, &site_root_pks.mldsa, &digest, sig)
            .map_err(|source| DisasterError::SiteRootSigFailed { source })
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
        let site_root_sig = decode_optional_site_root_sig(&map)?;

        Ok(Self {
            issuance_id,
            target,
            site_did,
            round_id,
            officer_signatures,
            site_root_sig,
        })
    }

    /// Canonical signing input for officer signatures per
    /// `ADMISSION.md §8.4`: the dCBOR encoding of the authorization
    /// WITHOUT `officer_signatures` AND WITHOUT `site_root_sig`.
    /// Officers sign `SHA-256(DISASTER_AUTH_DOMAIN_TAG ‖ len_be(this) ‖ this)`
    /// via [`officer_signing_input`].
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

/// Domain-separation tag prefixed onto the canonical CBOR before
/// hashing for officer signatures. Even though officer Ed25519 keys
/// are dedicated per `ADMISSION.md §9` (so the L15 cross-protocol
/// surface is narrower than for the Site root key), the project's
/// crypto-design discipline (CLAUDE.md "Crypto + state-machine design
/// discipline") still requires an explicit length-prefixed domain tag
/// on any shared-key signing input — the "type discriminator inside
/// canonical CBOR" defense is fragile against any future Site-signed
/// or officer-co-signed artifact whose canonical encoding happens to
/// share a byte prefix. The trailing NUL is self-terminating.
pub const DISASTER_AUTH_DOMAIN_TAG: &[u8] = b"prudent-disaster-auth-v1\0";

/// Compute the SHA-256 hash that officers sign over per
/// `ADMISSION.md §8.4`.
///
/// The hash input is
/// `DISASTER_AUTH_DOMAIN_TAG ‖ len_be(canonical_payload) ‖ canonical_payload`,
/// where `canonical_payload` is the dCBOR encoding of the
/// authorization WITHOUT the `officer_signatures` field and WITHOUT
/// the optional `site_root_sig` field (both are added post officer
/// signing — see [`DisasterAuthorization::officer_signing_payload`]).
///
/// Both the issuer (when assembling officer sigs) and the verifier
/// (when validating them) call this helper so the canonical input is
/// byte-identical on both sides.
pub fn officer_signing_input(auth: &DisasterAuthorization) -> [u8; 32] {
    let payload = auth.officer_signing_payload();
    let mut h = Sha256::new();
    h.update(DISASTER_AUTH_DOMAIN_TAG);
    h.update((payload.len() as u32).to_be_bytes());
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
    fn site_root_signing_input_differs_from_officer_signing_input() {
        // The two signing inputs share a domain tag but cover
        // different canonical payloads (officer excludes
        // officer_signatures; site root includes them). They MUST be
        // distinct so a Site root signature cannot be presented as
        // an officer signature.
        let auth = sample_auth();
        let officer = officer_signing_input(&auth);
        let site_root = auth.site_root_signing_input();
        assert_ne!(officer, site_root);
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
        let digest = auth.site_root_signing_input();
        let sig = sign_hybrid_44(&sks.ed25519, &sks.mldsa, &digest);
        auth.site_root_sig = Some(sig);

        let pks: KeySetBytes = (&ks).into();
        auth.verify_site_root_sig(&pks)
            .expect("inline sig must verify");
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
