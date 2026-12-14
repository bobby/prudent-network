//! Discriminated [`OID4VCIError`] enum (L11) — one variant per
//! silent-drop path in the three-step issuance flow.

use prudent_core::codec::cose::EnvelopeError;
use prudent_core::codec::cose_sign1::CoseSign1Error;
use prudent_core::credentials::CredentialError;
use prudent_core::crypto::hybrid::HybridSigError;
use thiserror::Error;

/// Top-level error returned by [`super::OID4VCIIssuer`] methods.
#[derive(Debug, Error)]
pub enum OID4VCIError {
    #[error("token/code input exceeds the bounded request profile")]
    TokenInputTooLarge,
    #[error("invalid approved HTTPS issuer URL")]
    IssuerUrl,
    #[error(transparent)]
    Clock(#[from] prudent_core::clock::DecisionTimeError),
    #[error("the witnessed credential validity window elapsed")]
    CredentialWindowElapsed,
    #[error("credential validity window has not started for the full time interval")]
    CredentialWindowNotStarted,
    #[error("the selected status slot is revoked")]
    StatusSlotRevoked,
    #[error("a reserved status slot for the preceding device is still active")]
    PredecessorNotRevoked,
    #[error("device addition does not match the approved device, slot or issuing authority")]
    DeviceAdditionScope,
    #[error("the enrolled device's addition approval was rejected: {0}")]
    DeviceAdditionProof(#[from] prudent_core::credentials::DeviceAdditionError),
    #[error("the approving membership did not authorize adding a device: {0}")]
    DeviceAdditionMembership(#[source] Box<crate::verifier::VerifierError>),
    #[error("the selected status bucket is frozen")]
    StatusBucketFrozen,
    #[error("current enrollment status is unavailable")]
    StatusUnavailable,
    #[error("invalid enrollment lifetime or elapsed approval")]
    EnrollmentLifetime,
    #[error(transparent)]
    Store(#[from] super::store::StoreError),
    #[error("enrollment token exchange unavailable")]
    TokenExchangeUnavailable,
    #[error("content-bound logging failed: {0}")]
    ContentLog(#[from] crate::transparency::ContentLogError),
    #[error("logged credential encoding failed: {0}")]
    Bundle(#[from] prudent_core::transparency::BundleError),
    #[error("proof input has {actual} bytes, limit {limit}")]
    ProofInputTooLarge { actual: usize, limit: usize },
    // --- Generic --------------------------------------------------
    /// JSON parsing failed for any of the wire types. Stringified
    /// since `serde_json::Error` doesn't have stable error codes
    /// the verifier wants to discriminate on.
    #[error("JSON parse failed: {0}")]
    Json(String),

    // --- /token request --------------------------------------------
    /// `grant_type` was not the expected pre-authorized-code URI.
    #[error("unsupported grant_type: {0}")]
    UnsupportedGrant(String),

    /// The presented pre-authorized code didn't match any cached
    /// entry. Either never issued, already redeemed (single-use),
    /// or evicted after the 10-minute TTL.
    #[error("pre-authorized_code not recognised or already redeemed")]
    PreAuthCodeNotFound,

    /// The cached pre-auth entry required a `tx_code` (PIN) but the
    /// request omitted it.
    #[error("tx_code required but absent")]
    TxCodeRequired,

    /// The request's `tx_code` didn't match the cached PIN.
    #[error("tx_code does not match")]
    TxCodeMismatch,

    /// The pre-auth entry reached its local expiry deadline.
    #[error("pre-authorized_code expired")]
    PreAuthCodeExpired,

    /// The cached pre-auth entry did NOT require a `tx_code` but
    /// the request presented one. L11 visibility — avoid silently
    /// ignoring unsolicited PINs.
    #[error("tx_code presented but offer did not require one")]
    TxCodeUnexpected,

    // --- /credential request ---------------------------------------
    /// `Authorization: Bearer <token>` header missing or malformed.
    #[error("missing or malformed Bearer token")]
    MissingAccessToken,

    /// The Bearer token didn't match any cached access-token entry.
    /// Either never issued, already redeemed (single-use after a
    /// successful issuance), or evicted after TTL.
    #[error("access_token not recognised or already redeemed")]
    AccessTokenNotFound,

    /// The access token was cached but past its 5-minute TTL
    /// since issuance. Distinct discriminator from
    /// [`Self::AccessTokenNotFound`] so the wallet knows whether to
    /// re-run /token (expired) vs. give up (never existed / already
    /// redeemed).
    #[error("access_token expired")]
    AccessTokenExpired,

    /// `credential_configuration_id` in the request didn't match
    /// our published config.
    #[error("unsupported credential_configuration_id: {0}")]
    UnsupportedConfiguration(String),

    /// `proof.proof_type` wasn't `cose_sign1_admission_vc`. (JWT
    /// proof types deferred to 1B.5 if walt.id requires them.)
    #[error("unsupported proof_type: {0}")]
    UnsupportedProofType(String),

    /// The proof envelope's base64 didn't decode.
    #[error("proof base64 decode failed: {0}")]
    ProofBase64(String),

    /// The proof envelope was malformed (wrong COSE_Sign1 shape,
    /// detached payload, oversize, etc.).
    #[error("proof envelope rejected: {0}")]
    ProofEnvelope(#[from] CoseSign1Error),

    /// The proof's payload didn't match
    /// `SHA-256(c_nonce ‖ issuer_did)`. Either the wallet used the
    /// wrong c_nonce / DID OR is presenting a stale proof captured
    /// from a different issuer.
    #[error("proof payload does not match expected SHA-256(c_nonce ‖ issuer_did)")]
    ProofPayloadMismatch,

    /// `SubjectKeysWire` decode failed (base64 or wrong length).
    #[error("subject_keys decode failed: {0}")]
    SubjectKeysDecode(&'static str),

    /// The L15 thumbprint of the presented `subject_keys` didn't
    /// match the `subject_pubkey_thumbprint` the pre-auth entry was
    /// bound to. Defends issuance against a wallet that completes
    /// the pre-auth handshake with a different keyset than what was
    /// registered out-of-band.
    #[error("L15 thumbprint mismatch — presented keys differ from pre-auth registration")]
    L15ThumbprintMismatch,

    /// The proof's Ed25519 signature didn't verify against the
    /// member's stored Ed25519 pubkey.
    #[error("proof signature failed to verify")]
    ProofSignatureFailed,

    // --- Credential build ------------------------------------------
    /// The hybrid signature on the issued credential could not be
    /// constructed — typically a length-mismatch on the ML-DSA
    /// signature (which is type-enforced upstream, so this fires
    /// only on internal invariant breakage).
    #[error("hybrid signature construction failed: {0}")]
    HybridSig(#[from] HybridSigError),

    /// The constructed `MemberVC` could not be encoded for some
    /// reason — credential-layer field error.
    #[error("credential build failed: {0}")]
    CredentialBuild(#[from] CredentialError),

    /// The issuer envelope could not be encoded.
    #[error("envelope encode failed: {0}")]
    EnvelopeEncode(#[from] EnvelopeError),

    // --- Rekor submission ------------------------------------------
    #[error("pending issuance state missing")]
    PendingIssuanceMissing,
}

impl OID4VCIError {
    /// Map the variant to an OAuth 2.0 / OID4VCI standard error
    /// code per RFC 6749 §5.2 + OpenID4VCI 1.0 §6.3. The HTTP wrapper
    /// (Phase 1B.5) populates the response body's `error` field with
    /// this string so spec-compliant wallets can pattern-match on it.
    pub fn as_oauth_code(&self) -> &'static str {
        use OID4VCIError::*;
        match self {
            TokenInputTooLarge => "invalid_request",
            // Token-endpoint failures.
            UnsupportedGrant(_) => "unsupported_grant_type",
            PreAuthCodeNotFound | PreAuthCodeExpired => "invalid_grant",
            TxCodeRequired | TxCodeMismatch | TxCodeUnexpected => "invalid_grant",
            // Credential-endpoint failures.
            MissingAccessToken
            | AccessTokenNotFound
            | AccessTokenExpired
            | CredentialWindowElapsed
            | CredentialWindowNotStarted => "invalid_token",
            StatusSlotRevoked
            | StatusBucketFrozen
            | PredecessorNotRevoked
            | DeviceAdditionScope
            | DeviceAdditionProof(_)
            | DeviceAdditionMembership(_) => "invalid_grant",
            Clock(_) | Store(_) | TokenExchangeUnavailable | StatusUnavailable => {
                "temporarily_unavailable"
            }
            UnsupportedConfiguration(_) => "unsupported_credential_format",
            UnsupportedProofType(_) => "invalid_proof",
            ProofBase64(_)
            | ProofEnvelope(_)
            | ProofInputTooLarge { .. }
            | ProofPayloadMismatch
            | ProofSignatureFailed => "invalid_proof",
            SubjectKeysDecode(_) | L15ThumbprintMismatch => "invalid_proof",
            // Server-side issuance failures — not the client's fault.
            IssuerUrl
            | EnrollmentLifetime
            | ContentLog(_)
            | Bundle(_)
            | HybridSig(_)
            | CredentialBuild(_)
            | EnvelopeEncode(_)
            | PendingIssuanceMissing
            | Json(_) => "server_error",
        }
    }
}
