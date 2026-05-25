//! Admission-layer bootstrap fetch per `MESH_ROUTING.md §5.3`.
//!
//! Feature-gated on `admission-bootstrap`.
//!
//! 1. Resolve the issuer's DID Document via `prudent-admission`.
//! 2. Find the `MeshRoutingBootstrap2025` service entry.
//! 3. HTTP GET the endpoint.
//! 4. Decode the body as a signed `BootstrapList` CBOR.
//!
//! Signature verification is a v1 follow-up — ROADMAP §4.3 OPEN row
//! "Admission-served bootstrap signature verification". The
//! `BootstrapList` wire format does not yet carry a signature; the
//! production runner declines to wire the trust-on-fetch result into
//! peer admission until the signed-envelope ADR lands. The fetch
//! primitive below is exercised by integration tests.

use std::time::Duration;

use reqwest;

use prudent_admission::did_resolver::{DidResolver, ResolverError};

use super::types::{BootstrapError, BootstrapList};

/// Service type identifier for mesh-routing bootstrap endpoints.
pub const MESH_ROUTING_BOOTSTRAP_SERVICE_TYPE: &str = "MeshRoutingBootstrap2025";

/// Maximum HTTP response body for a bootstrap-list fetch. L7.
pub const MAX_ADMISSION_BOOTSTRAP_BYTES: usize = 64 * 1024;

/// Default HTTP timeout for the bootstrap fetch.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// Fetch a bootstrap list from the admission layer.
///
/// - `did_uri` — the DID of the Site whose bootstrap list we want.
/// - `resolver` — a `DidResolver` (reused across calls for caching).
/// - `client` — a `reqwest::Client` (reused across calls for connection
///   pooling; callers should build one with the desired TLS config).
///
/// Returns the decoded `BootstrapList` on success.
pub async fn fetch_bootstrap_list(
    did_uri: &str,
    resolver: &DidResolver,
    client: &reqwest::Client,
) -> Result<BootstrapList, AdmissionBootstrapError> {
    let doc = resolver
        .resolve(did_uri)
        .await
        .map_err(AdmissionBootstrapError::Resolve)?;

    let entry = doc
        .service
        .iter()
        .find(|s| s.service_type == MESH_ROUTING_BOOTSTRAP_SERVICE_TYPE)
        .ok_or(AdmissionBootstrapError::MissingService)?;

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

    let list = BootstrapList::decode(&body).map_err(AdmissionBootstrapError::Decode)?;
    list.validate().map_err(AdmissionBootstrapError::Decode)?;
    Ok(list)
}

/// Discriminated errors for the admission-layer bootstrap path (L11).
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

    /// dCBOR decode or validation failed.
    #[error("bootstrap list decode failed: {0}")]
    Decode(#[from] BootstrapError),
}
