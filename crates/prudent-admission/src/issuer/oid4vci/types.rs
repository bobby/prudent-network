//! OID4VCI 1.0 Final JSON wire types — the subset Prudent's
//! Pre-Authorized Code Flow needs.
//!
//! All types `Serialize` / `Deserialize` via `serde` + `serde_json`.
//! Field names match the OID4VCI spec exactly so a wire dump round-
//! trips through walt.id-class wallets without surprises.

use base64::Engine;
use serde::{Deserialize, Serialize};

/// The pre-authorized-code grant type URI per RFC OID4VCI 1.0 §3.5.
pub const PRE_AUTHORIZED_CODE_GRANT: &str = "urn:ietf:params:oauth:grant-type:pre-authorized_code";

/// The credential-configuration ID for Prudent Member VCs.
/// `IssuerMetadata::credential_configurations_supported` advertises
/// this string; the wallet echoes it in `CredentialRequest`.
pub const SUPPORTED_CREDENTIAL_CONFIGURATION_ID: &str = "MeshMembershipCredential";

/// OID4VCI 1.0 §4.1 — `CredentialOffer` JSON object the issuer
/// generates and the wallet receives out-of-band (typically a QR or
/// deep-link).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CredentialOffer {
    /// HTTPS URL of the credential issuer — the wallet uses this as
    /// the base for the `/token` and `/credential` endpoints.
    pub credential_issuer: String,
    /// IDs of the credential configurations the wallet may request.
    /// Always `["MeshMembershipCredential"]` in Phase 1B.
    pub credential_configuration_ids: Vec<String>,
    /// Grant types the issuer accepts for this offer.
    pub grants: GrantConfig,
}

/// OID4VCI 1.0 §4.1.1 — `grants` object. Keyed by grant-type URI.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GrantConfig {
    /// Pre-Authorized Code Flow parameters. Keyed under the long
    /// URI per spec.
    #[serde(rename = "urn:ietf:params:oauth:grant-type:pre-authorized_code")]
    pub pre_authorized_code: GrantParams,
}

/// Parameters for the pre-authorized-code grant.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GrantParams {
    /// 32-byte random code (base64url-encoded on the wire). Wallet
    /// echoes verbatim in the `/token` request.
    #[serde(rename = "pre-authorized_code")]
    pub pre_authorized_code: String,
    /// Optional `tx_code` requirement. When present, the wallet must
    /// supply a PIN matching this shape in the `/token` request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_code: Option<TxCodeConfig>,
}

/// OID4VCI 1.0 §4.1.1 — `tx_code` configuration. Tells the wallet
/// what PIN format the issuer expects.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TxCodeConfig {
    /// Number of digits / characters.
    pub length: u8,
    /// `"numeric"` or `"text"`.
    pub input_mode: String,
    /// Optional human-readable description for the wallet UI.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// OID4VCI 1.0 §3.4 — wallet → /token request. Form-encoded on the
/// wire; we represent as a struct so the state machine has typed
/// access. The HTTP wrapper (1B.5) converts from the
/// `application/x-www-form-urlencoded` body.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TokenRequest {
    /// MUST equal [`PRE_AUTHORIZED_CODE_GRANT`].
    pub grant_type: String,
    /// The code from the offer's `grants` field.
    #[serde(rename = "pre-authorized_code")]
    pub pre_authorized_code: String,
    /// PIN if the offer required one; absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub tx_code: Option<String>,
}

/// OID4VCI 1.0 §3.4 — /token response.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TokenResponse {
    /// Opaque bearer token the wallet presents to /credential.
    pub access_token: String,
    /// Always `"Bearer"` per OID4VCI / RFC 6750.
    pub token_type: String,
    /// Lifetime in seconds (Phase 1B: 300 = 5 min).
    pub expires_in: u64,
    /// Proof-of-possession challenge — the wallet signs
    /// `SHA-256(c_nonce ‖ issuer_did)` with its Ed25519 key.
    pub c_nonce: String,
    /// `c_nonce` lifetime in seconds (Phase 1B: 300 = 5 min).
    pub c_nonce_expires_in: u64,
}

/// OID4VCI 1.0 §6.1 — wallet → /credential request body.
///
/// The wire shape is a JSON body plus an `Authorization: Bearer
/// <access_token>` header. The header is the HTTP wrapper's
/// concern; the state-machine method takes it as a separate
/// parameter.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CredentialRequest {
    /// MUST equal [`SUPPORTED_CREDENTIAL_CONFIGURATION_ID`].
    pub credential_configuration_id: String,
    /// Proof of possession — wallet demonstrates control of the
    /// keys the credential will bind to.
    pub proof: ProofOfPossession,
    /// The member's full four-key bundle (base64url-encoded byte
    /// strings). The server verifies `SHA-256(ed25519 ‖ mldsa ‖
    /// x25519 ‖ mlkem) == pre_auth.subject_pubkey_thumbprint` to
    /// enforce L15 binding at the issuance boundary.
    ///
    /// `prudent_core::credentials::MemberVC::decode_payload` already
    /// re-runs the L15 check at consumption time per ADR-0014; this
    /// is the issuance-side counterpart that closes the loop:
    /// "what we issued is what the verifier accepts."
    pub subject_keys: SubjectKeysWire,
}

/// Four-pubkey bundle, base64url-encoded on the wire (matches
/// OID4VCI's JWK / SD-JWT-style encoding for binary fields).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SubjectKeysWire {
    /// 32-byte Ed25519 verifying key.
    pub ed25519: String,
    /// 1312-byte ML-DSA-44 verifying key.
    pub mldsa: String,
    /// 32-byte X25519 public key.
    pub x25519: String,
    /// 1184-byte ML-KEM-768 encapsulation key.
    pub mlkem: String,
}

impl SubjectKeysWire {
    /// Project to the canonical typed form used throughout
    /// `prudent_core`. Returns `None` on base64 decode failure or
    /// wrong-length component (the typed `KeySetBytes`-from-vec
    /// path does NOT enforce length — `thumbprint()` does, but we
    /// surface the failure earlier here for L11).
    pub fn to_keyset_bytes(&self) -> Result<prudent_core::identity::KeySetBytes, &'static str> {
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let ed = b64.decode(&self.ed25519).map_err(|_| "ed25519 base64")?;
        let ml = b64.decode(&self.mldsa).map_err(|_| "mldsa base64")?;
        let xk = b64.decode(&self.x25519).map_err(|_| "x25519 base64")?;
        let mlkem = b64.decode(&self.mlkem).map_err(|_| "mlkem base64")?;
        if ed.len() != prudent_core::identity::ED25519_PUBKEY_LEN {
            return Err("ed25519 length");
        }
        if xk.len() != prudent_core::identity::X25519_PUBKEY_LEN {
            return Err("x25519 length");
        }
        if ml.len() != prudent_core::identity::MLDSA44_PUBKEY_LEN {
            return Err("mldsa length");
        }
        if mlkem.len() != prudent_core::identity::MLKEM768_PUBKEY_LEN {
            return Err("mlkem length");
        }
        let mut ed_arr = [0u8; prudent_core::identity::ED25519_PUBKEY_LEN];
        ed_arr.copy_from_slice(&ed);
        let mut x_arr = [0u8; prudent_core::identity::X25519_PUBKEY_LEN];
        x_arr.copy_from_slice(&xk);
        Ok(prudent_core::identity::KeySetBytes {
            ed25519: ed_arr,
            mldsa: ml,
            x25519: x_arr,
            mlkem,
        })
    }

    /// Build from a typed `KeySetBytes` for tests + clients.
    pub fn from_keyset_bytes(bytes: &prudent_core::identity::KeySetBytes) -> Self {
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        Self {
            ed25519: b64.encode(bytes.ed25519),
            mldsa: b64.encode(&bytes.mldsa),
            x25519: b64.encode(bytes.x25519),
            mlkem: b64.encode(&bytes.mlkem),
        }
    }
}

/// OID4VCI 1.0 §6.1 — `proof` JSON object inside `CredentialRequest`.
///
/// Phase 1B uses a custom `proof_type = "cose_sign1_admission_vc"`
/// per ADMISSION.md §6.1 ("Proof of key possession: COSE_Sign1 over
/// the credential request, signed with member's hybrid Ed25519
/// signing key"). The OID4VCI 1.0 spec accommodates custom proof
/// types out of the box. JWT-typed proofs may be added in 1B.5 if
/// walt.id requires them.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProofOfPossession {
    /// `"cose_sign1_admission_vc"` for Phase 1B.
    pub proof_type: String,
    /// Base64url-encoded `Ed25519Envelope` bytes. Payload MUST equal
    /// `SHA-256(c_nonce ‖ issuer_did)`; signature MUST be the
    /// member's Ed25519 over the payload.
    pub cose_sign1: String,
}

/// OID4VCI 1.0 §6.2 — /credential response.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CredentialResponse {
    /// `"cose_sign_admission_vc"` — our credential format. Tells the
    /// wallet the wire shape inside `credential`.
    pub format: String,
    /// Base64url-encoded `HybridEnvelope44` bytes. The wallet stores
    /// these verbatim and presents them at relying parties (who
    /// verify via `prudent_admission::verifier::Verifier::verify`).
    pub credential: String,
}

/// OID4VCI 1.0 §11.2 — `/.well-known/openid-credential-issuer`
/// discovery document.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IssuerMetadata {
    /// HTTPS URL of this issuer.
    pub credential_issuer: String,
    /// HTTPS URL of the OAuth2 token endpoint (typically
    /// `{credential_issuer}/token`).
    pub token_endpoint: String,
    /// HTTPS URL of the credential issuance endpoint (typically
    /// `{credential_issuer}/credential`).
    pub credential_endpoint: String,
    /// Map of `configuration_id → CredentialConfiguration`.
    pub credential_configurations_supported:
        std::collections::BTreeMap<String, CredentialConfiguration>,
}

/// One entry of `credential_configurations_supported`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CredentialConfiguration {
    /// Format tag — `"cose_sign_admission_vc"`.
    pub format: String,
    /// Free-form discovery-doc display fields (the spec encourages
    /// human-readable descriptions for wallets). Omitted in 1B.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display: Option<serde_json::Value>,
    /// Supported proof types — `["cose_sign1_admission_vc"]` in
    /// Phase 1B.
    pub proof_types_supported: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_offer_round_trips_json() {
        let offer = CredentialOffer {
            credential_issuer: "https://site.example".into(),
            credential_configuration_ids: vec![SUPPORTED_CREDENTIAL_CONFIGURATION_ID.into()],
            grants: GrantConfig {
                pre_authorized_code: GrantParams {
                    pre_authorized_code: "abcdef".into(),
                    tx_code: Some(TxCodeConfig {
                        length: 6,
                        input_mode: "numeric".into(),
                        description: None,
                    }),
                },
            },
        };
        let json = serde_json::to_string(&offer).unwrap();
        let parsed: CredentialOffer = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, offer);
        // Spot-check field names match the wire spec.
        assert!(json.contains("\"credential_issuer\""));
        assert!(json.contains("urn:ietf:params:oauth:grant-type:pre-authorized_code"));
        assert!(json.contains("\"pre-authorized_code\""));
        assert!(json.contains("\"tx_code\""));
    }

    #[test]
    fn token_request_round_trips_json() {
        let req = TokenRequest {
            grant_type: PRE_AUTHORIZED_CODE_GRANT.into(),
            pre_authorized_code: "abcdef".into(),
            tx_code: Some("123456".into()),
        };
        let json = serde_json::to_string(&req).unwrap();
        let parsed: TokenRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, req);
    }

    #[test]
    fn token_response_round_trips_json() {
        let resp = TokenResponse {
            access_token: "tok-abc".into(),
            token_type: "Bearer".into(),
            expires_in: 300,
            c_nonce: "nonce-xyz".into(),
            c_nonce_expires_in: 300,
        };
        let json = serde_json::to_string(&resp).unwrap();
        let parsed: TokenResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, resp);
    }

    #[test]
    fn subject_keys_round_trip_keysetbytes() {
        let (typed, _) = prudent_core::identity::derive_keyset_from_seed([0xAB; 32]);
        let bytes = prudent_core::identity::KeySetBytes::from(&typed);
        let wire = SubjectKeysWire::from_keyset_bytes(&bytes);
        let back = wire.to_keyset_bytes().expect("round trip");
        assert_eq!(back, bytes);
    }

    #[test]
    fn subject_keys_rejects_bad_lengths() {
        let bad = SubjectKeysWire {
            ed25519: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0u8; 16]),
            mldsa: base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(vec![0u8; prudent_core::identity::MLDSA44_PUBKEY_LEN]),
            x25519: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0u8; 32]),
            mlkem: base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(vec![0u8; prudent_core::identity::MLKEM768_PUBKEY_LEN]),
        };
        assert_eq!(bad.to_keyset_bytes().unwrap_err(), "ed25519 length");
    }
}
