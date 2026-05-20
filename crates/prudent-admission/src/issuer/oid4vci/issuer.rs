//! `OID4VCIIssuer` — sync state machine driving the three-step
//! Pre-Authorized Code Flow.

use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use prudent_core::capability::ScopeSet;
use prudent_core::codec::cose::HybridEnvelope44;
use prudent_core::codec::cose_sign1::Ed25519Envelope;
use prudent_core::credentials::{DidUri, MemberVC, StatusListRef};
use prudent_core::crypto::hybrid::sign_hybrid_44;
use prudent_core::crypto::primitives::verify_ed25519;
use prudent_core::identity::{PubkeyThumbprint, SecretKeyBundle};
use subtle::ConstantTimeEq;

use super::error::OID4VCIError;
use super::rekor::RekorSubmitter;
use super::store::{AccessTokenEntry, AccessTokenStore, PreAuthCodeEntry, PreAuthCodeStore};
use super::types::{
    CredentialOffer, CredentialRequest, CredentialResponse, GrantConfig, GrantParams,
    ProofOfPossession, TokenRequest, TokenResponse, TxCodeConfig, PRE_AUTHORIZED_CODE_GRANT,
    SUPPORTED_CREDENTIAL_CONFIGURATION_ID,
};

/// Domain-separation tag for the Pre-Authorized Code Flow proof-of-
/// possession payload. Prefixed inside the COSE_Sign1 payload so the
/// member's Ed25519 signature cannot collide with any other Prudent
/// protocol that signs an unrelated structure under the same Ed25519
/// key (RAC Message 3, Member VC, peer handshake — the Ed25519 key is
/// reused across the L15-bound four-key identity).
pub const POP_DOMAIN_TAG: &[u8] = b"prudent-oid4vci-pop-v1\0";

/// Default pre-authorized-code TTL: 10 minutes.
pub const DEFAULT_PRE_AUTH_CODE_TTL_MS: u64 = 10 * 60 * 1000;
/// Default access-token + c_nonce TTL: 5 minutes.
pub const DEFAULT_ACCESS_TOKEN_TTL_MS: u64 = 5 * 60 * 1000;
/// Default issued-VC validity: 1 year per `ADMISSION.md §3.2`.
pub const DEFAULT_VC_VALIDITY_MS: u64 = 365 * 24 * 60 * 60 * 1000;

/// Default clock-skew tolerance (ms) applied to pre-auth code +
/// access-token expiry checks. Matches the Roughtime ±60s
/// convention used elsewhere in the crate.
pub const DEFAULT_CLOCK_SKEW_TOLERANCE_MS: u64 = 60_000;

/// The result of a successful credential-request redemption: the
/// freshly-built [`MemberVC`] plus the `HybridEnvelope44` wrapping
/// it. The HTTP wrapper (1B.5) base64url-encodes the envelope bytes
/// into the [`CredentialResponse`].
#[derive(Debug)]
pub struct IssuedCredential {
    pub vc: MemberVC,
    pub envelope: HybridEnvelope44,
    /// The [`CredentialResponse`] body — fully built so the HTTP
    /// wrapper just serialises to JSON. Convenience.
    pub response: CredentialResponse,
}

/// Build an [`OID4VCIIssuer`] step by step.
///
/// The site root's secret material (`SecretKeyBundle`) is passed
/// in once and `Arc`-shared inside the built issuer so clones don't
/// duplicate the secret material. The bundle's `mlkem` /`x25519`
/// halves are unused by the issuer but stay attached because the
/// bundle is the canonical "Site root identity" carrier across the
/// crate (`derive_keyset_from_seed` returns one).
pub struct OID4VCIIssuerBuilder {
    issuer_did: DidUri,
    site_secret: SecretKeyBundle,
    pre_auth_store: Arc<dyn PreAuthCodeStore>,
    access_token_store: Arc<dyn AccessTokenStore>,
    rekor_submitter: Arc<dyn RekorSubmitter>,
    pre_auth_code_ttl_ms: u64,
    access_token_ttl_ms: u64,
}

impl OID4VCIIssuerBuilder {
    /// Start a build with the four required dependencies.
    pub fn new(
        issuer_did: DidUri,
        site_secret: SecretKeyBundle,
        pre_auth_store: Arc<dyn PreAuthCodeStore>,
        access_token_store: Arc<dyn AccessTokenStore>,
        rekor_submitter: Arc<dyn RekorSubmitter>,
    ) -> Self {
        Self {
            issuer_did,
            site_secret,
            pre_auth_store,
            access_token_store,
            rekor_submitter,
            pre_auth_code_ttl_ms: DEFAULT_PRE_AUTH_CODE_TTL_MS,
            access_token_ttl_ms: DEFAULT_ACCESS_TOKEN_TTL_MS,
        }
    }

    /// Override the pre-authorized-code TTL (default 10 min).
    pub fn pre_auth_code_ttl_ms(mut self, ms: u64) -> Self {
        self.pre_auth_code_ttl_ms = ms;
        self
    }

    /// Override the access-token + c_nonce TTL (default 5 min).
    pub fn access_token_ttl_ms(mut self, ms: u64) -> Self {
        self.access_token_ttl_ms = ms;
        self
    }

    /// Finalise.
    pub fn build(self) -> OID4VCIIssuer {
        OID4VCIIssuer {
            issuer_did: self.issuer_did,
            site_secret: Arc::new(self.site_secret),
            pre_auth_store: self.pre_auth_store,
            access_token_store: self.access_token_store,
            rekor_submitter: self.rekor_submitter,
            pre_auth_code_ttl_ms: self.pre_auth_code_ttl_ms,
            access_token_ttl_ms: self.access_token_ttl_ms,
        }
    }
}

/// The OID4VCI issuer state machine. Clone-cheap (every field is
/// `Arc`-shared); spawn one instance and share across worker tasks.
#[derive(Clone)]
pub struct OID4VCIIssuer {
    issuer_did: DidUri,
    site_secret: Arc<SecretKeyBundle>,
    pre_auth_store: Arc<dyn PreAuthCodeStore>,
    access_token_store: Arc<dyn AccessTokenStore>,
    rekor_submitter: Arc<dyn RekorSubmitter>,
    pre_auth_code_ttl_ms: u64,
    access_token_ttl_ms: u64,
}

impl OID4VCIIssuer {
    /// Generate a fresh `CredentialOffer` bound to the supplied
    /// member identity.
    ///
    /// The caller has performed out-of-band registration: it knows
    /// the member's `pubkey_thumbprint`, the capabilities the Site
    /// will grant, and the status-list slot the issued VC will
    /// occupy. The pre-authorized code is 32 random bytes
    /// base64url-encoded; the caller supplies them deterministically
    /// in tests, from `rand::random()` in production.
    ///
    /// `tx_code_pin` is the PIN value the wallet must echo at /token
    /// (the offer carries only the SHAPE — length + input_mode —
    /// not the value). `None` means no PIN required.
    #[allow(clippy::too_many_arguments)]
    pub fn generate_offer(
        &self,
        pre_authorized_code_bytes: [u8; 32],
        subject_pubkey_thumbprint: PubkeyThumbprint,
        capabilities: ScopeSet,
        status_list_ref: StatusListRef,
        vc_valid_from_ms: u64,
        vc_valid_until_ms: u64,
        tx_code_pin: Option<String>,
        now_ms: u64,
    ) -> CredentialOffer {
        let code = B64URL.encode(pre_authorized_code_bytes);
        let entry = PreAuthCodeEntry {
            subject_pubkey_thumbprint,
            capabilities,
            tx_code: tx_code_pin.clone(),
            expires_at_ms: now_ms.saturating_add(self.pre_auth_code_ttl_ms),
            status_list_ref,
            vc_valid_from_ms,
            vc_valid_until_ms,
        };
        self.pre_auth_store.insert(code.clone(), entry);
        CredentialOffer {
            credential_issuer: format!(
                "https://{}",
                self.issuer_did
                    .as_str()
                    .strip_prefix("did:web:")
                    .unwrap_or(self.issuer_did.as_str())
            ),
            credential_configuration_ids: vec![SUPPORTED_CREDENTIAL_CONFIGURATION_ID.to_string()],
            grants: GrantConfig {
                pre_authorized_code: GrantParams {
                    pre_authorized_code: code,
                    tx_code: tx_code_pin.as_ref().map(|p| TxCodeConfig {
                        length: p.len() as u8,
                        input_mode: if p.chars().all(|c| c.is_ascii_digit()) {
                            "numeric".into()
                        } else {
                            "text".into()
                        },
                        description: None,
                    }),
                },
            },
        }
    }

    /// Handle a /token request — wallet redeems the pre-authorized
    /// code for an access_token + c_nonce. Single-use; the code is
    /// removed from the store atomically.
    ///
    /// `access_token_bytes` + `c_nonce_bytes` are caller-supplied
    /// randomness so tests pin them deterministically.
    pub fn handle_token_request(
        &self,
        req: &TokenRequest,
        access_token_bytes: [u8; 32],
        c_nonce_bytes: [u8; 32],
        now_ms: u64,
    ) -> Result<TokenResponse, OID4VCIError> {
        if req.grant_type != PRE_AUTHORIZED_CODE_GRANT {
            return Err(OID4VCIError::UnsupportedGrant(req.grant_type.clone()));
        }
        let pre_auth = self
            .pre_auth_store
            .take(&req.pre_authorized_code)
            .ok_or(OID4VCIError::PreAuthCodeNotFound)?;
        // Allow a small clock-skew window so a wallet running on a
        // slightly fast clock isn't denied at the boundary.
        if now_ms
            > pre_auth
                .expires_at_ms
                .saturating_add(DEFAULT_CLOCK_SKEW_TOLERANCE_MS)
        {
            return Err(OID4VCIError::PreAuthCodeExpired);
        }
        match (&pre_auth.tx_code, &req.tx_code) {
            (Some(expected), Some(presented)) => {
                // Constant-time PIN compare. Length must match first
                // (`ct_eq` requires equal-length inputs); a length
                // mismatch leaks at most "wrong length," which is
                // already visible via the offer's `length` field.
                let expected_bytes = expected.as_bytes();
                let presented_bytes = presented.as_bytes();
                if expected_bytes.len() != presented_bytes.len()
                    || expected_bytes.ct_eq(presented_bytes).unwrap_u8() == 0
                {
                    return Err(OID4VCIError::TxCodeMismatch);
                }
            }
            (Some(_), None) => return Err(OID4VCIError::TxCodeRequired),
            (None, Some(_)) => return Err(OID4VCIError::TxCodeUnexpected),
            (None, None) => {}
        }
        let access_token = B64URL.encode(access_token_bytes);
        let c_nonce = B64URL.encode(c_nonce_bytes);
        self.access_token_store.insert(
            access_token.clone(),
            AccessTokenEntry {
                c_nonce: c_nonce.clone(),
                expires_at_ms: now_ms.saturating_add(self.access_token_ttl_ms),
                issuer_did: self.issuer_did.clone(),
                pre_auth,
            },
        );
        Ok(TokenResponse {
            access_token,
            token_type: "Bearer".into(),
            expires_in: self.access_token_ttl_ms / 1000,
            c_nonce,
            c_nonce_expires_in: self.access_token_ttl_ms / 1000,
        })
    }

    /// Handle a /credential request — wallet presents the access
    /// token + proof of possession, server validates + issues the
    /// `MemberVC` envelope.
    ///
    /// `access_token` is the Bearer value from the request's
    /// `Authorization` header (HTTP wrapper extracts it; the state
    /// machine takes it directly). `vc_id` is the UUIDv7 the
    /// credential will carry — caller supplies deterministically.
    pub fn handle_credential_request(
        &self,
        access_token: &str,
        req: &CredentialRequest,
        vc_id: [u8; 16],
        now_ms: u64,
    ) -> Result<IssuedCredential, OID4VCIError> {
        // VALIDATE-BEFORE-TAKE. Peek at the access token first and
        // run every check that can fail BEFORE consuming the token.
        // A wallet whose proof is rejected (wrong proof_type, bad
        // sig, L15 mismatch) gets to retry against the same access
        // token instead of having its credential allowance burned by
        // an attacker who fired a malformed /credential at the same
        // token. Only after every validation passes do we take + sign.
        let token_entry = self
            .access_token_store
            .get(access_token)
            .ok_or(OID4VCIError::AccessTokenNotFound)?;
        if now_ms
            > token_entry
                .expires_at_ms
                .saturating_add(DEFAULT_CLOCK_SKEW_TOLERANCE_MS)
        {
            return Err(OID4VCIError::AccessTokenExpired);
        }
        if req.credential_configuration_id != SUPPORTED_CREDENTIAL_CONFIGURATION_ID {
            return Err(OID4VCIError::UnsupportedConfiguration(
                req.credential_configuration_id.clone(),
            ));
        }
        if req.proof.proof_type != "cose_sign1_admission_vc" {
            return Err(OID4VCIError::UnsupportedProofType(
                req.proof.proof_type.clone(),
            ));
        }
        // Decode subject_keys + L15 check.
        let subject_keys = req
            .subject_keys
            .to_keyset_bytes()
            .map_err(OID4VCIError::SubjectKeysDecode)?;
        let computed_thumb = subject_keys
            .thumbprint()
            .map_err(|_| OID4VCIError::SubjectKeysDecode("pubkey length invariant violated"))?;
        if computed_thumb != token_entry.pre_auth.subject_pubkey_thumbprint {
            return Err(OID4VCIError::L15ThumbprintMismatch);
        }
        // Verify proof envelope.
        let proof_bytes = B64URL
            .decode(&req.proof.cose_sign1)
            .map_err(|e| OID4VCIError::ProofBase64(e.to_string()))?;
        let proof_env = Ed25519Envelope::decode(&proof_bytes)?;
        let expected_payload = expected_proof_payload(&token_entry.c_nonce, &self.issuer_did);
        if proof_env.payload != expected_payload {
            return Err(OID4VCIError::ProofPayloadMismatch);
        }
        // The proof envelope is signed by the member's Ed25519 key
        // (the one inside `subject_keys`). Verify against that.
        let ed_pk = ed25519_dalek::VerifyingKey::from_bytes(&subject_keys.ed25519)
            .map_err(|_| OID4VCIError::SubjectKeysDecode("ed25519 not on curve"))?;
        verify_ed25519(&ed_pk, &proof_env.payload, &proof_env.signature)
            .map_err(|_| OID4VCIError::ProofSignatureFailed)?;
        // Every validation passed. NOW consume the access token
        // atomically. If `take` returns `None` here, a concurrent
        // request beat us to the punch — surface as AccessTokenNotFound.
        let token_entry = self
            .access_token_store
            .take(access_token)
            .ok_or(OID4VCIError::AccessTokenNotFound)?;
        // Build credential. The Rekor leaf is hashed over `vc_id`
        // alone (per ADR-0016 leaf-hashing convention) so the
        // submitter doesn't need the envelope bytes — we can submit
        // before encoding the envelope.
        let inclusion = self.rekor_submitter.submit(&vc_id, now_ms)?;
        let final_vc = MemberVC {
            vc_id,
            issuer: self.issuer_did.clone(),
            subject_pubkey_thumbprint: token_entry.pre_auth.subject_pubkey_thumbprint,
            subject_keys: subject_keys.clone(),
            capabilities: token_entry.pre_auth.capabilities.clone(),
            valid_from: token_entry.pre_auth.vc_valid_from_ms,
            valid_until: token_entry.pre_auth.vc_valid_until_ms,
            status_list_ref: token_entry.pre_auth.status_list_ref.clone(),
            transparency_proof: inclusion,
        };
        let payload = final_vc.encode_payload();
        // ADR-0033: hybrid signature is over the domain-separated
        // signing input, not the bare payload. The verifier (and the
        // conformance tests) call `member_vc_signing_input` on the
        // envelope's payload to recompute the input on the verify side.
        let signing_input = prudent_core::credentials::member_vc_signing_input(&payload);
        let signature = sign_hybrid_44(
            &self.site_secret.ed25519,
            &self.site_secret.mldsa,
            &signing_input,
        );
        let envelope = HybridEnvelope44 { payload, signature };
        // Build response.
        let envelope_bytes = envelope.encode()?;
        let response = CredentialResponse {
            format: "cose_sign_admission_vc".into(),
            credential: B64URL.encode(&envelope_bytes),
        };
        Ok(IssuedCredential {
            vc: final_vc,
            envelope,
            response,
        })
    }

    /// Periodic eviction call — drives both stores' TTL cleanup.
    /// Correctness doesn't depend on it because `handle_*` methods
    /// check `now > expires_at` regardless; this is for memory hygiene.
    pub fn tick_evict(&self, now_ms: u64) {
        self.pre_auth_store.evict_expired(now_ms);
        self.access_token_store.evict_expired(now_ms);
    }

    /// The issuer's DID — wallets see this in the credential's
    /// `issuer` field and in the discovery doc.
    pub fn issuer_did(&self) -> &DidUri {
        &self.issuer_did
    }
}

/// Compute the canonical proof payload that the wallet's
/// COSE_Sign1 Ed25519 signature covers.
///
/// Encoding (binary, sign-then-verify input):
///
/// ```text
///   POP_DOMAIN_TAG
///     ‖ 4-byte-be-len(c_nonce_utf8) ‖ c_nonce_utf8
///     ‖ 4-byte-be-len(issuer_did_utf8) ‖ issuer_did_utf8
/// ```
///
/// Why a structured payload rather than a bare `SHA-256(…)` digest:
///
/// - **Domain separation.** [`POP_DOMAIN_TAG`] is hashed-in so the
///   Ed25519 signature cannot collide with any other Prudent protocol
///   that signs under the same member key (the Ed25519 key is shared
///   across Member VC / RAC / peer handshake via the L15 four-key
///   binding).
/// - **Length prefixes.** `c_nonce` and `issuer_did` are both
///   variable-length; without explicit lengths, an adversary
///   controlling either input can shift the boundary. With 4-byte
///   big-endian prefixes the structure is unambiguous.
/// - **Real COSE_Sign1.** The `proof_type` is
///   `cose_sign1_admission_vc` — Ed25519 inside [`Ed25519Envelope`]
///   signs the payload bytes directly (no separate hash step), so
///   the payload IS the structured input rather than a digest of it.
fn expected_proof_payload(c_nonce: &str, issuer_did: &DidUri) -> Vec<u8> {
    let c_nonce_bytes = c_nonce.as_bytes();
    let issuer_bytes = issuer_did.as_str().as_bytes();
    let mut buf =
        Vec::with_capacity(POP_DOMAIN_TAG.len() + 4 + c_nonce_bytes.len() + 4 + issuer_bytes.len());
    buf.extend_from_slice(POP_DOMAIN_TAG);
    buf.extend_from_slice(&(c_nonce_bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(c_nonce_bytes);
    buf.extend_from_slice(&(issuer_bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(issuer_bytes);
    buf
}

/// Decode a proof-of-possession envelope from the wire — exposed
/// `pub` so tests + the HTTP wrapper can hand-build proofs.
pub fn proof_payload(c_nonce: &str, issuer_did: &DidUri) -> Vec<u8> {
    expected_proof_payload(c_nonce, issuer_did)
}

/// Build a `ProofOfPossession` envelope from raw c_nonce + member
/// Ed25519 signing key. Convenience for tests + wallets.
pub fn build_proof(
    c_nonce: &str,
    issuer_did: &DidUri,
    member_ed25519_sk: &ed25519_dalek::SigningKey,
) -> ProofOfPossession {
    use ed25519_dalek::Signer;
    let payload = expected_proof_payload(c_nonce, issuer_did);
    let sig_bytes = member_ed25519_sk.sign(&payload).to_bytes();
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&sig_bytes);
    let env = Ed25519Envelope {
        payload,
        signature: sig,
    };
    ProofOfPossession {
        proof_type: "cose_sign1_admission_vc".into(),
        cose_sign1: B64URL.encode(env.encode().expect("envelope encodes")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::issuer::oid4vci::rekor::InMemoryRekorSubmitter;
    use crate::issuer::oid4vci::store::{InMemoryAccessTokenStore, InMemoryPreAuthCodeStore};
    use prudent_core::identity::derive_keyset_from_seed;

    fn build_issuer(site_seed: u8) -> (OID4VCIIssuer, DidUri) {
        let did = DidUri::new("did:web:test-issuer.example").unwrap();
        let (_typed, secrets) = derive_keyset_from_seed([site_seed; 32]);
        let issuer = OID4VCIIssuerBuilder::new(
            did.clone(),
            secrets,
            Arc::new(InMemoryPreAuthCodeStore::new()),
            Arc::new(InMemoryAccessTokenStore::new()),
            Arc::new(InMemoryRekorSubmitter::new([0xAB; 32])),
        )
        .build();
        (issuer, did)
    }

    #[test]
    fn generate_offer_stamps_pre_auth_code_into_store() {
        let (issuer, _) = build_issuer(0x10);
        let offer = issuer.generate_offer(
            [0x42; 32],
            PubkeyThumbprint([0x11; 32]),
            ScopeSet::from_strings(["mesh.peer"]).unwrap(),
            StatusListRef::new("https://x/0.cbor", 0).unwrap(),
            1_700_000_000_000,
            1_800_000_000_000,
            None,
            1_700_000_000_000,
        );
        assert_eq!(offer.credential_configuration_ids.len(), 1);
        assert!(!offer
            .grants
            .pre_authorized_code
            .pre_authorized_code
            .is_empty());
        assert!(offer.grants.pre_authorized_code.tx_code.is_none());
    }

    #[test]
    fn proof_payload_helper_matches_internal() {
        let did = DidUri::new("did:web:p.example").unwrap();
        let nonce = "test-nonce-abc";
        let public = proof_payload(nonce, &did);
        let internal = expected_proof_payload(nonce, &did);
        assert_eq!(public, internal);
    }

    #[test]
    fn issuer_did_accessor() {
        let (issuer, did) = build_issuer(0x20);
        assert_eq!(issuer.issuer_did(), &did);
    }
}
