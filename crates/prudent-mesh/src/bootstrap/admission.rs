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
//!    verified signer's pubkeys using the expected RFC COSE purpose/context.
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

use super::types::{
    BootstrapError, BootstrapList, SignedBootstrapList, MAX_SIGNED_BOOTSTRAP_LIST_BYTES,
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
    time: prudent_core::clock::DecisionTime,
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

    // 3. HTTP GET with bounded streaming reception.
    let body = fetch_bounded_body(client, &entry.service_endpoint).await?;

    // 4. Decode SignedBootstrapList.
    let signed = SignedBootstrapList::decode(&body)?;

    #[cfg(not(madsim))]
    let (list, validity) = {
        let verifier = verifier.clone();
        tokio::task::spawn_blocking(move || {
            verify_bootstrap_inner(signed, &verifier, expected_network_gid, time)
        })
        .await
        .map_err(|_| AdmissionBootstrapError::VerificationWorker)?
    }?;
    #[cfg(madsim)]
    let (list, validity) = verify_bootstrap_inner(signed, verifier, expected_network_gid, time)?;
    validity
        .check()
        .map_err(|e| AdmissionBootstrapError::SignerVerify(e.into()))?;
    Ok(list)
}

/// Private transport boundary, also exercised with chunked HTTP responses.
async fn fetch_bounded_body(
    client: &reqwest::Client,
    url: &str,
) -> Result<Vec<u8>, AdmissionBootstrapError> {
    let mut resp = client
        .get(url)
        .timeout(FETCH_TIMEOUT)
        .send()
        .await
        .map_err(|e| AdmissionBootstrapError::Http(e.to_string()))?;

    if !resp.status().is_success() {
        return Err(AdmissionBootstrapError::Http(format!(
            "HTTP {}",
            resp.status()
        )));
    }

    if let Some(size) = resp.content_length() {
        if size > MAX_ADMISSION_BOOTSTRAP_BYTES as u64 {
            return Err(AdmissionBootstrapError::BodyTooLarge(
                usize::try_from(size).map_or(usize::MAX, |n| n),
            ));
        }
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| AdmissionBootstrapError::Http(e.to_string()))?
    {
        if chunk.len() > MAX_ADMISSION_BOOTSTRAP_BYTES - body.len() {
            return Err(AdmissionBootstrapError::BodyTooLarge(
                body.len().saturating_add(chunk.len()),
            ));
        }
        body.extend_from_slice(&chunk);
    }

    Ok(body)
}

/// Decode-free verification of an already-loaded [`SignedBootstrapList`].
/// Used by the fetcher above; exposed separately so the integration test
/// can drive verification with an in-memory envelope, no HTTP roundtrip.
pub fn verify_signed_bootstrap_list(
    signed: SignedBootstrapList,
    verifier: &Verifier,
    expected_network_gid: NetworkGid,
    time: prudent_core::clock::DecisionTime,
) -> Result<BootstrapList, AdmissionBootstrapError> {
    Ok(verify_bootstrap_inner(signed, verifier, expected_network_gid, time)?.0)
}

fn verify_bootstrap_inner(
    signed: SignedBootstrapList,
    verifier: &Verifier,
    expected_network_gid: NetworkGid,
    time: prudent_core::clock::DecisionTime,
) -> Result<(BootstrapList, prudent_core::clock::DecisionValidity), AdmissionBootstrapError> {
    // Typed callers cannot bypass the wire version/count/byte limits.
    signed.validate()?;
    // 5. Verify the signer's MemberVC via the admission 8-step pipeline.
    //    `required_capability = mesh.bootstrap` — failure here covers
    //    revocation, expired, missing capability, etc.
    let required_capability = Scope::admission(MESH_BOOTSTRAP_SCOPE)
        .map_err(|e| AdmissionBootstrapError::ScopeBuild(e.to_string()))?;
    let mut signer_input =
        VerifierInput::new(signed.signer_credential, required_capability, time.clone());
    signer_input.evidence.chain = signed
        .chain
        .into_iter()
        .map(prudent_admission::verifier::ChainLink::new)
        .collect();
    signer_input.evidence.federation_groups = signed.federation_groups;
    let signer_claim = verifier
        .verify(signer_input)
        .map_err(AdmissionBootstrapError::SignerVerify)?;

    // 6. Verify the bootstrap envelope's hybrid signature against the
    //    signer's pubkeys, with the expected RFC COSE purpose/context.

    (signed.envelope)
        .verify_bytes(
            prudent_core::codec::CosePurpose::BootstrapList,
            &signer_claim.claim.subject_keys.ed25519,
            &signer_claim.claim.subject_keys.mldsa,
        )
        .map_err(AdmissionBootstrapError::EnvelopeSignature)?;

    // 7. Decode the inner BootstrapList.
    let list = BootstrapList::decode(&signed.envelope.payload)?;

    // Recheck after all source/crypto work with the original decision clock.
    let now = time
        .interval()
        .map_err(|e| AdmissionBootstrapError::SignerVerify(e.into()))?;
    signer_claim
        .check_interval()
        .map_err(AdmissionBootstrapError::SignerVerify)?;
    if now.earliest_ms() < list.valid_from {
        return Err(AdmissionBootstrapError::NotYetValid {
            now_ms: now.earliest_ms(),
            valid_from: list.valid_from,
        });
    }
    if now.latest_ms() >= list.valid_until {
        return Err(AdmissionBootstrapError::Expired {
            now_ms: now.latest_ms(),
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
    let validity = prudent_core::clock::DecisionValidity::new_interval(
        time,
        list.valid_until.min(signer_claim.valid_until()),
    )
    .map_err(|e| AdmissionBootstrapError::SignerVerify(e.into()))?;
    Ok((list, validity))
}

/// Discriminated errors for the admission-layer signed bootstrap path
/// (L11). Each rejected fetch maps to one variant; operators alert on
/// each independently.
#[derive(Debug, thiserror::Error)]
pub enum AdmissionBootstrapError {
    #[error("bootstrap verification worker failed")]
    VerificationWorker,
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
    EnvelopeSignature(prudent_core::codec::cose::EnvelopeError),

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

#[cfg(all(test, not(madsim)))]
mod receive_tests {
    use super::*;
    use std::io::{Read as _, Write as _};
    /// Bind before spawning, so the fixture has no port-release or startup race.
    fn serve(header: &'static str, chunks: Vec<Vec<u8>>) -> (String, std::thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let thread = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut request = [0u8; 4096];
            let mut received = 0;
            loop {
                assert!(received < request.len(), "fixture request header cap");
                let count = socket.read(&mut request[received..]).unwrap();
                assert_ne!(count, 0, "incomplete fixture request");
                received += count;
                if request[..received].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            if socket.write_all(header.as_bytes()).is_err() {
                return;
            }
            for chunk in chunks {
                if socket.write_all(&chunk).is_err() {
                    break;
                }
            }
        });
        (format!("http://{address}/bootstrap"), thread)
    }
    #[tokio::test]
    async fn declared_oversize_body_is_rejected_before_waiting_for_it() {
        let (url, thread) = serve(
            "HTTP/1.1 200 OK\r\nContent-Length: 524289\r\nConnection: close\r\n\r\n",
            vec![],
        );
        assert!(matches!(
            fetch_bounded_body(&reqwest::Client::new(), &url).await,
            Err(AdmissionBootstrapError::BodyTooLarge(524289))
        ));
        thread.join().unwrap();
    }
    #[tokio::test]
    async fn chunked_body_enforces_the_limit_without_a_content_length() {
        // Each chunk is valid HTTP; stop on the first byte beyond the budget.
        let data = vec![b'x'; 8192];
        let mut chunk = b"2000\r\n".to_vec();
        chunk.extend_from_slice(&data);
        chunk.extend_from_slice(b"\r\n");
        let mut chunks = vec![chunk; 64];
        chunks.push(b"1\r\nx\r\n0\r\n\r\n".to_vec());
        let (url, thread) = serve(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            chunks,
        );
        assert!(matches!(
            fetch_bounded_body(&reqwest::Client::new(), &url).await,
            Err(AdmissionBootstrapError::BodyTooLarge(524289))
        ));
        thread.join().unwrap();
    }
    #[tokio::test]
    async fn exact_receive_budget_is_allowed() {
        let (url, thread) = serve(
            "HTTP/1.1 200 OK\r\nContent-Length: 524288\r\nConnection: close\r\n\r\n",
            vec![vec![b'x'; MAX_ADMISSION_BOOTSTRAP_BYTES]],
        );
        assert_eq!(
            fetch_bounded_body(&reqwest::Client::new(), &url)
                .await
                .unwrap()
                .len(),
            MAX_ADMISSION_BOOTSTRAP_BYTES
        );
        thread.join().unwrap();
    }
}
