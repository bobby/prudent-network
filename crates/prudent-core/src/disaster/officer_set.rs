//! [`DisasterOfficerSet`] — signed roster of Site officers who may
//! co-sign disaster issuance (`ADMISSION.md §8.4` / §9).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use dcbor::{ByteString, CBORCase, Map, CBOR};
use sha2::{Digest, Sha256};

use super::{DisasterError, MAX_OFFICERS_PER_SET, MAX_OFFICER_ID_LEN, MAX_OFFICER_SET_PAYLOAD};
use crate::codec::cose_sign1::Ed25519Envelope;
use crate::credentials::{
    extract_protocol_version, extract_string_capped, extract_u64, insert_bytes,
    open_map_with_limit, CredentialError, DidUri, MAX_DID_URI_LEN, MAX_TYPE_DISCRIMINATOR_LEN,
};
use crate::identity::ED25519_PUBKEY_LEN;

/// One officer in a [`DisasterOfficerSet`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Officer {
    /// Stable identifier (e.g., `"alice"`). Capped at
    /// [`MAX_OFFICER_ID_LEN`].
    pub officer_id: String,
    /// 32-byte Ed25519 verifying key. NOT the four-key keyset —
    /// officers sign over disaster authorizations only; the dedicated
    /// key is rotated independently of any Member VC.
    pub ed25519_pub: [u8; ED25519_PUBKEY_LEN],
    /// Officer's validity start (epoch ms).
    pub valid_from: u64,
    /// Officer's validity end (epoch ms).
    pub valid_until: u64,
}

/// Signed roster of officers authorised to co-sign Disaster Mode
/// issuance. Lives as a service entry on the Site DID Document
/// (`#disaster-officers`, ADMISSION.md §9). Encoded as canonical dCBOR
/// + wrapped in an [`Ed25519Envelope`] under the Site root.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DisasterOfficerSet {
    pub site_did: DidUri,
    /// Current officer roster. Length capped at
    /// [`MAX_OFFICERS_PER_SET`].
    pub officers: Vec<Officer>,
    /// `M` per `ADMISSION.md §8.4` — total officers in the set.
    pub quorum_m: u8,
    /// `N` per `ADMISSION.md §8.4` — required signatures for a quorum.
    pub quorum_n: u8,
    /// Roster issuance timestamp (epoch ms).
    pub issued_at: u64,
}

impl DisasterOfficerSet {
    pub fn encode_payload(&self) -> Vec<u8> {
        let cbor: CBOR = self.to_map().into();
        cbor.to_cbor_data()
    }

    pub fn encode_to_envelope(
        &self,
        signature: [u8; crate::crypto::primitives::ED25519_SIG_LEN],
    ) -> Ed25519Envelope {
        Ed25519Envelope {
            payload: self.encode_payload(),
            signature,
        }
    }

    pub fn decode_from_envelope(env: &Ed25519Envelope) -> Result<Self, DisasterError> {
        Self::decode_payload(&env.payload)
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, DisasterError> {
        let map = open_map_with_limit(payload, MAX_OFFICER_SET_PAYLOAD)?;
        extract_protocol_version(&map, 1)?;

        let ty = extract_string_capped(&map, "type", MAX_TYPE_DISCRIMINATOR_LEN)?;
        if ty != "disaster_officer_set" {
            return Err(CredentialError::WrongField {
                field: "type",
                reason: "expected `disaster_officer_set`",
            }
            .into());
        }

        let site_did = DidUri::new(extract_string_capped(&map, "site_did", MAX_DID_URI_LEN)?)?;

        let officers = decode_officers(&map)?;

        let quorum_m_u64 = extract_u64(&map, "quorum_M")?;
        let quorum_n_u64 = extract_u64(&map, "quorum_N")?;
        let quorum_m: u8 = quorum_m_u64
            .try_into()
            .map_err(|_| CredentialError::WrongField {
                field: "quorum_M",
                reason: "value exceeds u8 range",
            })?;
        let quorum_n: u8 = quorum_n_u64
            .try_into()
            .map_err(|_| CredentialError::WrongField {
                field: "quorum_N",
                reason: "value exceeds u8 range",
            })?;
        if quorum_n == 0 || quorum_n > quorum_m {
            return Err(CredentialError::WrongField {
                field: "quorum_N",
                reason: "quorum_N must satisfy 1 <= N <= M",
            }
            .into());
        }
        if (officers.len() as u64) != quorum_m_u64 {
            return Err(CredentialError::WrongField {
                field: "quorum_M",
                reason: "quorum_M must equal the officers vector length",
            }
            .into());
        }

        let issued_at = extract_u64(&map, "issued_at")?;

        Ok(Self {
            site_did,
            officers,
            quorum_m,
            quorum_n,
            issued_at,
        })
    }

    fn to_map(&self) -> Map {
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("type", "disaster_officer_set".to_string());
        map.insert("site_did", self.site_did.as_str().to_string());

        let officer_maps: Vec<Map> = self.officers.iter().map(officer_to_map).collect();
        map.insert("officers", officer_maps);

        map.insert("quorum_M", self.quorum_m as u64);
        map.insert("quorum_N", self.quorum_n as u64);
        map.insert("issued_at", self.issued_at);
        map
    }

    /// Find an officer by ID. O(N) over the roster; the set is bounded
    /// at [`MAX_OFFICERS_PER_SET`] so this is fine for verification
    /// hot paths.
    pub fn find_officer(&self, officer_id: &str) -> Option<&Officer> {
        self.officers.iter().find(|o| o.officer_id == officer_id)
    }
}

/// L25 domain-separation tag for [`DisasterOfficerSet`] signing
/// (ADR-0038). The Site root Ed25519 key signs many Prudent
/// artifacts; the officer set's signing input MUST carry an explicit
/// `prudent-disaster-officer-set-v1` tag.
pub const DISASTER_OFFICER_SET_DOMAIN_TAG: &[u8] = b"prudent-disaster-officer-set-v1\0";

/// Compute the canonical 32-byte SHA-256 digest the Site root Ed25519
/// key signs for a [`DisasterOfficerSet`] per ADR-0038.
///
/// The hash input is
/// `DISASTER_OFFICER_SET_DOMAIN_TAG ‖ len_be(canonical_payload) ‖
/// canonical_payload`.
pub fn disaster_officer_set_signing_input(canonical_payload: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DISASTER_OFFICER_SET_DOMAIN_TAG);
    h.update((canonical_payload.len() as u32).to_be_bytes());
    h.update(canonical_payload);
    let out = h.finalize();
    let mut a = [0u8; 32];
    a.copy_from_slice(&out);
    a
}

fn officer_to_map(o: &Officer) -> Map {
    let mut m = Map::new();
    m.insert("officer_id", o.officer_id.clone());
    insert_bytes(&mut m, "ed25519_pub", &o.ed25519_pub);
    m.insert("valid_from", o.valid_from);
    m.insert("valid_until", o.valid_until);
    m
}

fn decode_officers(map: &Map) -> Result<Vec<Officer>, DisasterError> {
    let raw_cbor = map
        .get::<&str, CBOR>("officers")
        .ok_or(CredentialError::MissingField("officers"))?;
    let arr = match raw_cbor.into_case() {
        CBORCase::Array(a) => a,
        _ => {
            return Err(CredentialError::WrongField {
                field: "officers",
                reason: "expected CBOR array",
            }
            .into())
        }
    };
    if arr.len() > MAX_OFFICERS_PER_SET {
        return Err(CredentialError::WrongField {
            field: "officers",
            reason: "officer set exceeds MAX_OFFICERS_PER_SET",
        }
        .into());
    }

    let mut officers: Vec<Officer> = Vec::with_capacity(arr.len());
    for officer_cbor in arr {
        let m = match officer_cbor.into_case() {
            CBORCase::Map(m) => m,
            _ => {
                return Err(CredentialError::NotAMap("officer entry not a map").into());
            }
        };
        let officer_id = extract_string_capped(&m, "officer_id", MAX_OFFICER_ID_LEN)?;
        let ed25519_pub_bytes: ByteString =
            m.extract::<&str, ByteString>("ed25519_pub").map_err(|e| {
                match m.get::<&str, CBOR>("ed25519_pub") {
                    None => CredentialError::MissingField("ed25519_pub"),
                    Some(_) => CredentialError::Dcbor(format!("ed25519_pub: {e}")),
                }
            })?;
        let ed25519_pub_slice = ed25519_pub_bytes.data();
        if ed25519_pub_slice.len() != ED25519_PUBKEY_LEN {
            return Err(CredentialError::WrongByteLen {
                field: "ed25519_pub",
                expected: ED25519_PUBKEY_LEN,
                actual: ed25519_pub_slice.len(),
            }
            .into());
        }
        let mut ed25519_pub = [0u8; ED25519_PUBKEY_LEN];
        ed25519_pub.copy_from_slice(ed25519_pub_slice);

        let valid_from = extract_u64(&m, "valid_from")?;
        let valid_until = extract_u64(&m, "valid_until")?;

        // Dedup detection: same officer_id appearing twice is malformed
        // (L11 — surface rather than silently dedup).
        if officers.iter().any(|o| o.officer_id == officer_id) {
            return Err(CredentialError::WrongField {
                field: "officers",
                reason: "duplicate officer_id in roster",
            }
            .into());
        }

        officers.push(Officer {
            officer_id,
            ed25519_pub,
            valid_from,
            valid_until,
        });
    }
    Ok(officers)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_set() -> DisasterOfficerSet {
        DisasterOfficerSet {
            site_did: DidUri::new("did:web:site.example").unwrap(),
            officers: vec![
                Officer {
                    officer_id: "alice".to_string(),
                    ed25519_pub: [0x11; 32],
                    valid_from: 1_700_000_000_000,
                    valid_until: 1_900_000_000_000,
                },
                Officer {
                    officer_id: "bob".to_string(),
                    ed25519_pub: [0x22; 32],
                    valid_from: 1_700_000_000_000,
                    valid_until: 1_900_000_000_000,
                },
            ],
            quorum_m: 2,
            quorum_n: 2,
            issued_at: 1_700_000_000_000,
        }
    }

    #[test]
    fn round_trip() {
        let set = sample_set();
        let bytes = set.encode_payload();
        let decoded = DisasterOfficerSet::decode_payload(&bytes).expect("decode");
        assert_eq!(decoded, set);
    }

    #[test]
    fn decode_rejects_quorum_n_zero() {
        let mut set = sample_set();
        set.quorum_n = 0;
        let bytes = set.encode_payload();
        let err = DisasterOfficerSet::decode_payload(&bytes).unwrap_err();
        assert!(matches!(
            err,
            DisasterError::Credential(CredentialError::WrongField {
                field: "quorum_N",
                ..
            })
        ));
    }

    #[test]
    fn decode_rejects_quorum_n_greater_than_m() {
        let mut set = sample_set();
        set.quorum_n = 5; // M = 2
        let bytes = set.encode_payload();
        let err = DisasterOfficerSet::decode_payload(&bytes).unwrap_err();
        assert!(matches!(
            err,
            DisasterError::Credential(CredentialError::WrongField {
                field: "quorum_N",
                ..
            })
        ));
    }

    #[test]
    fn decode_rejects_quorum_m_mismatch() {
        // quorum_M = 3 but officers.len() = 2.
        let mut set = sample_set();
        set.quorum_m = 3;
        let bytes = set.encode_payload();
        let err = DisasterOfficerSet::decode_payload(&bytes).unwrap_err();
        assert!(matches!(
            err,
            DisasterError::Credential(CredentialError::WrongField {
                field: "quorum_M",
                ..
            })
        ));
    }

    #[test]
    fn decode_rejects_duplicate_officer_id() {
        let mut set = sample_set();
        set.officers[1].officer_id = "alice".to_string();
        let bytes = set.encode_payload();
        let err = DisasterOfficerSet::decode_payload(&bytes).unwrap_err();
        assert!(matches!(
            err,
            DisasterError::Credential(CredentialError::WrongField {
                field: "officers",
                ..
            })
        ));
    }

    #[test]
    fn find_officer_works() {
        let set = sample_set();
        assert!(set.find_officer("alice").is_some());
        assert!(set.find_officer("eve").is_none());
    }

    #[test]
    fn l25_domain_tag_is_load_bearing() {
        // Locks ADR-0038 at the helper layer for DisasterOfficerSet.
        use crate::crypto::primitives::{sign_ed25519, verify_ed25519};
        use crate::identity::derive_keyset_from_seed;
        let (ks, sks) = derive_keyset_from_seed([0x77; 32]);
        let payload = sample_set().encode_payload();
        let digest = disaster_officer_set_signing_input(&payload);
        let bare_sig = sign_ed25519(&sks.ed25519, &payload);
        let domain_sig = sign_ed25519(&sks.ed25519, &digest);
        assert!(verify_ed25519(&ks.ed25519, &digest, &bare_sig).is_err());
        assert!(verify_ed25519(&ks.ed25519, &payload, &domain_sig).is_err());
        verify_ed25519(&ks.ed25519, &digest, &domain_sig)
            .expect("matched domain-tagged pair verifies");
    }
}
