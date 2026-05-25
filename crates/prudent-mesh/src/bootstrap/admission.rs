//! Admission-layer signed bootstrap fetch per `MESH_ROUTING.md §5.3`
//! and `decisions/ADR-0064-bootstrap-signature-verification.md`.
//!
//! Feature-gated on `admission-bootstrap`.
//!
//! 1. Resolve the issuer's DID Document via `prudent-admission`.
//! 2. Find the `MeshRoutingBootstrap2025` service entry.
//! 3. HTTP GET the endpoint.
//! 4. Decode a [`SignedBootstrapList`] from the response body.
//! 5. Verify the signer's `MemberVC` (carries `mesh.bootstrap`) via the
//!    admission `Verifier::verify` 8-step pipeline.
//! 6. Verify the bootstrap envelope's hybrid signature against the
//!    verified signer's pubkeys using the L25 signing input.
//! 7. Decode the inner `BootstrapList`, check validity window against
//!    `now_ms`, and check `network_gid` matches the consumer's expected.
//! 8. Validate L7 caps.
//!
//! Per L26 the caller supplies `now_ms`; the fetcher does not call
//! `SystemTime::now()`. Operators wire a `Clock` impl at the call site.

use std::time::Duration;

use prudent_admission::did_resolver::{DidResolver, ResolverError};
use prudent_admission::verifier::{Verifier, VerifierError, VerifierInput};
use prudent_core::address::NetworkGid;
use prudent_core::capability::Scope;
use prudent_core::crypto::hybrid::{verify_hybrid_44_bytes, HybridVerifyBytesError};

use super::types::{
    bootstrap_list_signing_input, BootstrapError, BootstrapList, SignedBootstrapList,
    MAX_SIGNED_BOOTSTRAP_LIST_BYTES,
};

/// Service type identifier for mesh-routing bootstrap endpoints.
pub const MESH_ROUTING_BOOTSTRAP_SERVICE_TYPE: &str = "MeshRoutingBootstrap2025";

/// Maximum HTTP response body for a signed bootstrap-list fetch (L7).
///
/// Sized to fit a maximum-size `SignedBootstrapList`:
/// inner `BootstrapList` ≤ 64 KiB + hybrid envelope framing + signer
/// `MemberVC` (~6 KiB) + worst-case X-Site TC chain. The cap is enforced
/// against the HTTP body BEFORE CBOR decode begins.
pub const MAX_ADMISSION_BOOTSTRAP_BYTES: usize = MAX_SIGNED_BOOTSTRAP_LIST_BYTES;

/// Default HTTP timeout for the bootstrap fetch.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// Admission scope the signer's `MemberVC` must carry to authorize
/// publishing a `BootstrapList`. ADR-0064.
pub const MESH_BOOTSTRAP_SCOPE: &str = "mesh.bootstrap";

/// Fetch and verify a signed bootstrap list from the admission layer.
///
/// Arguments:
/// - `did_uri` — the DID of the Site whose bootstrap list we want.
/// - `resolver` — a `DidResolver` (reused across calls for caching).
/// - `client` — a `reqwest::Client` (reused for connection pooling).
/// - `verifier` — admission `Verifier` configured with the trusted
///   roots for the federation that signs this list.
/// - `expected_network_gid` — the network GID the caller expects.
///   Defends against cross-network confusion attacks.
/// - `now_ms` — caller-supplied wall-clock for the validity-window
///   check (L26).
///
/// Returns the verified inner `BootstrapList` on success.
pub async fn fetch_signed_bootstrap_list(
    did_uri: &str,
    resolver: &DidResolver,
    client: &reqwest::Client,
    verifier: &Verifier,
    expected_network_gid: NetworkGid,
    now_ms: u64,
) -> Result<BootstrapList, AdmissionBootstrapError> {
    // 1. Resolve the issuer's DID Document.
    let doc = resolver
        .resolve(did_uri)
        .await
        .map_err(AdmissionBootstrapError::Resolve)?;

    // 2. Find the bootstrap service entry.
    let entry = doc
        .service
        .iter()
        .find(|s| s.service_type == MESH_ROUTING_BOOTSTRAP_SERVICE_TYPE)
        .ok_or(AdmissionBootstrapError::MissingService)?;

    // 3. HTTP GET.
    let url = &entry.service_endpoint;
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| AdmissionBootstrapError::Http(e.to_string()))?;

    if !resp.status().is_success() {
        return Err(AdmissionBootstrapError::Http(format!(
            "HTTP {}",
            resp.status()
        )));
    }

    let body = resp
        .bytes()
        .await
        .map_err(|e| AdmissionBootstrapError::Http(e.to_string()))?;
    if body.len() > MAX_ADMISSION_BOOTSTRAP_BYTES {
        return Err(AdmissionBootstrapError::BodyTooLarge(body.len()));
    }

    // 4. Decode SignedBootstrapList.
    let signed = SignedBootstrapList::decode(&body)?;
    signed.validate()?;

    verify_signed_bootstrap_list(signed, verifier, expected_network_gid, now_ms)
}

/// Decode-free verification of an already-loaded [`SignedBootstrapList`].
/// Used by the fetcher above; exposed separately so the integration test
/// can drive verification with an in-memory envelope, no HTTP roundtrip.
pub fn verify_signed_bootstrap_list(
    signed: SignedBootstrapList,
    verifier: &Verifier,
    expected_network_gid: NetworkGid,
    now_ms: u64,
) -> Result<BootstrapList, AdmissionBootstrapError> {
    // 5. Verify the signer's MemberVC via the admission 8-step pipeline.
    //    `required_capability = mesh.bootstrap` — failure here covers
    //    revocation, expired, missing capability, etc.
    let required_capability = Scope::admission(MESH_BOOTSTRAP_SCOPE)
        .map_err(|e| AdmissionBootstrapError::ScopeBuild(e.to_string()))?;
    let mut signer_input =
        VerifierInput::new(signed.signer_credential, required_capability, now_ms);
    signer_input.chain = signed
        .chain
        .into_iter()
        .map(prudent_admission::verifier::ChainLink::new)
        .collect();
    let signer_claim = verifier
        .verify(signer_input)
        .map_err(AdmissionBootstrapError::SignerVerify)?;

    // 6. Verify the bootstrap envelope's hybrid signature against the
    //    signer's pubkeys, with the L25 signing input.
    let signing_input = bootstrap_list_signing_input(&signed.envelope.payload);
    verify_hybrid_44_bytes(
        &signer_claim.claim.subject_keys.ed25519,
        &signer_claim.claim.subject_keys.mldsa,
        &signing_input,
        &signed.envelope.signature,
    )
    .map_err(AdmissionBootstrapError::EnvelopeSignature)?;

    // 7. Decode the inner BootstrapList.
    let list = BootstrapList::decode(&signed.envelope.payload)?;

    // 8a. Validity-window check (L26: caller-supplied now_ms).
    if now_ms < list.valid_from {
        return Err(AdmissionBootstrapError::NotYetValid {
            now_ms,
            valid_from: list.valid_from,
        });
    }
    if now_ms >= list.valid_until {
        return Err(AdmissionBootstrapError::Expired {
            now_ms,
            valid_until: list.valid_until,
        });
    }

    // 8b. Network GID confusion-attack defence.
    if list.network_gid != expected_network_gid {
        return Err(AdmissionBootstrapError::WrongNetworkGid {
            expected: expected_network_gid,
            actual: list.network_gid,
        });
    }

    // 8c. L7 caps on the inner list.
    list.validate()?;
    Ok(list)
}

/// Discriminated errors for the admission-layer signed bootstrap path
/// (L11). Each rejected fetch maps to one variant; operators alert on
/// each independently.
#[derive(Debug, thiserror::Error)]
pub enum AdmissionBootstrapError {
    /// DID Document resolution failed.
    #[error("DID resolution failed: {0}")]
    Resolve(#[from] ResolverError),

    /// The DID Document does not contain a `MeshRoutingBootstrap2025`
    /// service entry.
    #[error("DID Document missing MeshRoutingBootstrap2025 service entry")]
    MissingService,

    /// HTTP fetch failed or returned a non-success status.
    #[error("HTTP fetch failed: {0}")]
    Http(String),

    /// Response body exceeded the L7 cap.
    #[error("response body exceeds {MAX_ADMISSION_BOOTSTRAP_BYTES} bytes: {0}")]
    BodyTooLarge(usize),

    /// dCBOR decode or shape validation failed at either the outer
    /// `SignedBootstrapList` or the inner `BootstrapList`.
    #[error("bootstrap list decode failed: {0}")]
    Decode(#[from] BootstrapError),

    /// `Scope::admission("mesh.bootstrap")` failed — should be
    /// unreachable, but surfaced rather than panicked per L11.
    #[error("internal: mesh.bootstrap scope construction failed: {0}")]
    ScopeBuild(String),

    /// The signer's `MemberVC` failed admission verification — revoked,
    /// expired, missing `mesh.bootstrap` capability, chain mismatch,
    /// transparency-log failure, etc. Wrapped variant carries the
    /// specific 8-step pipeline rejection.
    #[error("signer credential verification failed: {0}")]
    SignerVerify(VerifierError),

    /// The bootstrap envelope's hybrid signature did not verify against
    /// the verified signer's pubkeys.
    #[error("bootstrap envelope signature failed: {0}")]
    EnvelopeSignature(HybridVerifyBytesError),

    /// `now_ms` is earlier than `BootstrapList::valid_from`.
    #[error("bootstrap list not yet valid: now={now_ms}, valid_from={valid_from}")]
    NotYetValid { now_ms: u64, valid_from: u64 },

    /// `now_ms` is at or past `BootstrapList::valid_until`.
    #[error("bootstrap list expired: now={now_ms}, valid_until={valid_until}")]
    Expired { now_ms: u64, valid_until: u64 },

    /// The decoded list's `network_gid` does not match what the consumer
    /// asked for. Defends against cross-network confusion (a list valid
    /// for network A being served to a node joining network B).
    #[error("network GID mismatch: expected {expected:?}, got {actual:?}")]
    WrongNetworkGid {
        expected: NetworkGid,
        actual: NetworkGid,
    },
}
