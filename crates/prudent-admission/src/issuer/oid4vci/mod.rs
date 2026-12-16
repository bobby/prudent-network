//! OID4VCI Pre-Authorized Code Flow issuer (ADR-0019, Phase 1B.2).
//!
//! Hand-rolled per DEPENDENCIES §J ("OID4VCI Rust: at-risk, hand-roll
//! required") — no maintained Rust crate exists for the OID4VCI 1.0
//! Final (OIDF, January 2026) spec. This module implements only the
//! Pre-Authorized Code Flow subset that `ADMISSION.md §6.1` requires;
//! Authorization Code Flow, Wallet Attestation, dynamic discovery,
//! and DPoP are explicitly out of scope (deferred to Phase 2 or
//! removed entirely per the locked planning decision).
//!
//! # Flow per `ADMISSION.md §6.1` + OID4VCI 1.0 §3.5
//!
//! 1. **Out-of-band registration** — the member generates a four-key
//!    keyset offline (`ADMISSION.md §6.3`) and shares the
//!    `pubkey_thumbprint` with the Site via whatever channel the
//!    deployment chooses (email, web form, in-person enrolment).
//! 2. **Issuer generates a `CredentialOffer`** via
//!    [`OID4VCIIssuer::generate_offer`] bound to that thumbprint +
//!    the capabilities the Site grants this member.
//! 3. **Wallet redeems the offer** via the OAuth2-style token
//!    endpoint: [`OID4VCIIssuer::handle_token_request`] validates the
//!    `pre-authorized_code` (single-use, 10-min TTL) plus optional
//!    `tx_code` PIN, returns an `access_token` + `c_nonce`.
//! 4. **Wallet posts a proof of possession** via
//!    [`OID4VCIIssuer::handle_credential_request`]: the access token
//!    plus an `Ed25519Envelope` over the framed nonce and issuer DID
//!    signed by the member's Ed25519 signing key, plus the member's
//!    full four-key bundle. Server verifies the L15 thumbprint, the
//!    proof signature, builds + signs the `MemberVC`, submits to
//!    Rekor via the injected content-log submitter, returns the
//!    `LoggedEnvelope44` bytes wrapped in a `CredentialResponse`.
//!
//! The optional `issuer-http` feature provides the Prudent wallet token and
//! credential routes. The deployment supplies an HTTPS listener, issuer
//! and request material source, and provisions witnessed offers separately.
//!
//! # Deferred issuer features
//!
//! - **`/.well-known/openid-credential-issuer` discovery doc.** The
//!   [`IssuerMetadata`] struct is defined here so 1B.5 only adds the
//!   route handler.
//! - **JWT proof types.** Today the proof-of-possession is the
//!   `cose_sign1_admission_vc` custom type. If walt.id requires JWT,
//!   1B.5 adds a parallel proof variant.
//!
//! # L7 caps
//!
//! - Pre-authorized code TTL: 10 minutes from `generate_offer`.
//! - `c_nonce` TTL: 5 minutes from `handle_token_request`.
//! - Access token TTL: 5 minutes from `handle_token_request`.
//! - 64 KiB max body for incoming credential requests (caller
//!   enforces at the HTTP boundary; the state-machine methods take
//!   `&[u8]`).

pub mod error;
#[cfg(all(feature = "issuer-http", not(madsim)))]
pub mod http;
pub mod issuer;
pub mod store;
pub mod types;
pub mod wallet;
#[cfg(not(madsim))]
pub mod wallet_https;

pub use error::OID4VCIError;
pub use issuer::{
    AuthorizedDeviceApproval, DeviceApprovalRequest, IssuedCredential, OID4VCIIssuer,
    OID4VCIIssuerBuilder, RotationOfferGrant,
};
pub use store::{
    AccessTokenEntry, AccessTokenStore, InMemoryAccessTokenStore, InMemoryPreAuthCodeStore,
    PreAuthCodeEntry, PreAuthCodeStore,
};
pub use types::{
    CredentialOffer, CredentialRequest, CredentialResponse, GrantConfig, GrantParams,
    IssuerMetadata, ProofOfPossession, TokenRequest, TokenResponse, TxCodeConfig,
    PRE_AUTHORIZED_CODE_GRANT, SUPPORTED_CREDENTIAL_CONFIGURATION_ID,
};
