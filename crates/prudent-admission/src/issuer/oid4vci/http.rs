//! HTTP routes for Prudent's issuer profile. Mount on the approved HTTPS
//! server with the deployment's transport limits. Offer creation stays in
//! the operator workflow.

use std::sync::Arc;

use axum::{
    extract::{rejection::FormRejection, rejection::JsonRejection, DefaultBodyLimit, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Form, Json, Router,
};
use prudent_core::{
    clock::{Clock, DecisionTimeSource, RegressionCheckedClock},
    transparency::{AnchorEntropy, CommitmentOpening},
};
use zeroize::ZeroizeOnDrop;

use super::{
    types::MAX_OID4VCI_TOKEN_STRING_BYTES, CredentialRequest, OID4VCIIssuer, TokenRequest,
};

const MAX_TOKEN_BODY_BYTES: usize = 8 * 1024;
const MAX_CREDENTIAL_BODY_BYTES: usize = 64 * 1024;

#[derive(ZeroizeOnDrop)]
pub struct TokenMaterial {
    pub access_token: [u8; 32],
    pub nonce: [u8; 32],
}

pub struct CredentialMaterial {
    pub vc_id: [u8; 16],
    pub opening: CommitmentOpening,
    pub anchor_entropy: AnchorEntropy,
}

/// Supply fresh cryptographic material per request.
/// Return `None` when the source is unavailable. Implementations
/// keep any shared entropy state synchronized and must never reuse material.
pub trait RequestMaterial: Send + Sync {
    fn token(&self) -> Option<TokenMaterial>;
    fn credential(&self) -> Option<CredentialMaterial>;
}

#[derive(Clone)]
struct IssuerState {
    issuer: Arc<OID4VCIIssuer>,
    material: Arc<dyn RequestMaterial>,
    clock: DecisionTimeSource,
}

/// Construct the two Prudent wallet endpoints. The deployment owns TLS,
/// listener policy, and the privileged witness workflow that creates offers.
pub fn wallet_routes(
    issuer: Arc<OID4VCIIssuer>,
    material: Arc<dyn RequestMaterial>,
    clock: Arc<dyn Clock>,
) -> Router {
    wallet_routes_with_time(
        issuer,
        material,
        DecisionTimeSource::Point(Arc::new(RegressionCheckedClock::new(clock))),
    )
}

/// Mount wallet endpoints with the Site's authority clock.
pub fn wallet_routes_with_time(
    issuer: Arc<OID4VCIIssuer>,
    material: Arc<dyn RequestMaterial>,
    clock: DecisionTimeSource,
) -> Router {
    Router::new()
        .route(
            "/token",
            post(token).layer(DefaultBodyLimit::max(MAX_TOKEN_BODY_BYTES)),
        )
        .route(
            "/credential",
            post(credential).layer(DefaultBodyLimit::max(MAX_CREDENTIAL_BODY_BYTES)),
        )
        .with_state(IssuerState {
            issuer,
            material,
            clock,
        })
}

fn response(status: StatusCode, body: impl serde::Serialize) -> Response {
    (
        status,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
        ],
        Json(body),
    )
        .into_response()
}

fn error(status: StatusCode, code: &'static str) -> Response {
    let mut output = response(status, serde_json::json!({ "error": code }));
    if status == StatusCode::UNAUTHORIZED {
        output.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            header::HeaderValue::from_static("Bearer error=\"invalid_token\""),
        );
    }
    output
}

fn malformed(status: StatusCode) -> Response {
    match status {
        StatusCode::PAYLOAD_TOO_LARGE | StatusCode::UNSUPPORTED_MEDIA_TYPE => {
            error(status, "invalid_request")
        }
        _ => error(StatusCode::BAD_REQUEST, "invalid_request"),
    }
}

fn issuer_error(error_value: super::OID4VCIError) -> Response {
    let code = error_value.as_oauth_code();
    let status = match code {
        "invalid_token" => StatusCode::UNAUTHORIZED,
        "server_error" => StatusCode::INTERNAL_SERVER_ERROR,
        "temporarily_unavailable" => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::BAD_REQUEST,
    };
    error(status, code)
}

async fn token(
    State(state): State<IssuerState>,
    form: Result<Form<TokenRequest>, FormRejection>,
) -> Response {
    let Form(request) = match form {
        Ok(form) => form,
        Err(rejection) => return malformed(rejection.status()),
    };
    let Some(material) = state.material.token() else {
        return error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    let time = state.clock.decision();
    match tokio::task::spawn_blocking(move || {
        state
            .issuer
            .handle_token_request(&request, material.access_token, material.nonce, time)
    })
    .await
    {
        Ok(Ok(token)) => response(StatusCode::OK, token),
        Ok(Err(error_value)) => issuer_error(error_value),
        Err(_) => error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable"),
    }
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let raw = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    let (scheme, token) = raw.split_once(' ')?;
    let token = token.trim_start_matches(' ');
    (scheme.eq_ignore_ascii_case("bearer")
        && !token.is_empty()
        && token.len() <= MAX_OID4VCI_TOKEN_STRING_BYTES
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
    .then_some(token)
}

async fn credential(
    State(state): State<IssuerState>,
    headers: HeaderMap,
    json: Result<Json<CredentialRequest>, JsonRejection>,
) -> Response {
    let Some(access_token) = bearer(&headers) else {
        return error(StatusCode::UNAUTHORIZED, "invalid_token");
    };
    let Json(request) = match json {
        Ok(json) => json,
        Err(rejection) => return malformed(rejection.status()),
    };
    let Some(material) = state.material.credential() else {
        return error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    match state
        .issuer
        .handle_credential_request(
            access_token,
            &request,
            material.vc_id,
            material.opening,
            material.anchor_entropy,
            state.clock.decision(),
        )
        .await
    {
        Ok(issued) => response(StatusCode::OK, issued.response),
        Err(error_value) => issuer_error(error_value),
    }
}
