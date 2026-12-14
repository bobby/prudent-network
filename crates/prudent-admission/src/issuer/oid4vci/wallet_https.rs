//! HTTPS transport for a witnessed device redeeming an operator-approved offer.

use std::time::Duration;

use futures_util::StreamExt;
use prudent_core::{
    capability::Scope, clock::DecisionTime, credentials::AdmissionAudience,
    transparency::LoggedEnvelope44,
};
use reqwest::{header, Certificate, Client, RequestBuilder, StatusCode};
use serde::de::DeserializeOwned;
use thiserror::Error;
use url::Url;
use zeroize::Zeroizing;

use crate::verifier::{VerifiedClaim, Verifier};

use super::{
    types::{
        issuer_base, CredentialOffer, MAX_OID4VCI_CONFIG_IDS, MAX_OID4VCI_SHORT_STRING_BYTES,
        MAX_OID4VCI_TOKEN_STRING_BYTES, SUPPORTED_CREDENTIAL_CONFIGURATION_ID,
    },
    wallet::{DeviceEnrollment, EnrollmentResponseError, PendingEnrollment},
    OID4VCIError, TokenResponse, PRE_AUTHORIZED_CODE_GRANT,
};

const MAX_RESPONSE_BYTES: usize = 32 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Error)]
pub enum WalletHttpsError {
    #[error("invalid approved HTTPS issuer URL")]
    IssuerUrl,
    #[error("credential offer does not match the approved issuer or enrollment profile")]
    Offer,
    #[error("could not configure the enrollment HTTPS client")]
    Client,
    #[error("enrollment HTTPS request failed")]
    Transport,
    #[error("issuer rejected the enrollment request with HTTP status {0}")]
    Status(StatusCode),
    #[error("issuer response exceeds the enrollment byte limit")]
    ResponseTooLarge,
    #[error("invalid enrollment response")]
    Response,
    #[error(transparent)]
    Proof(#[from] OID4VCIError),
    #[error(transparent)]
    Verification(#[from] EnrollmentResponseError),
}

/// A client fixed to one locally provisioned issuer base URL and TLS root.
/// Offer contents never select the network destination.
pub struct WalletHttps {
    issuer_url: Url,
    token_url: Url,
    credential_url: Url,
    client: Client,
    audience: Option<AdmissionAudience>,
}

impl WalletHttps {
    pub fn new(issuer_url: Url, site_tls_root: Certificate) -> Result<Self, WalletHttpsError> {
        let issuer_url = issuer_base(issuer_url).ok_or(WalletHttpsError::IssuerUrl)?;
        let token_url = issuer_url
            .join("token")
            .map_err(|_| WalletHttpsError::IssuerUrl)?;
        let credential_url = issuer_url
            .join("credential")
            .map_err(|_| WalletHttpsError::IssuerUrl)?;
        let client = Client::builder()
            .https_only(true)
            .tls_certs_only([site_tls_root])
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|_| WalletHttpsError::Client)?;
        Ok(Self {
            issuer_url,
            token_url,
            credential_url,
            client,
            audience: None,
        })
    }

    /// Require proofs for the independently provisioned deployment.
    pub fn with_admission_audience(mut self, audience: AdmissionAudience) -> Self {
        self.audience = Some(audience);
        self
    }

    /// Redeem one witnessed offer and validate the resulting credential with
    /// the device identity and caller-provisioned admission verifier.
    pub async fn redeem(
        &self,
        enrollment: &DeviceEnrollment<'_>,
        offer: &CredentialOffer,
        pin: Option<&str>,
        verifier: &Verifier,
        required_capability: Scope,
        time: DecisionTime,
    ) -> Result<(LoggedEnvelope44, VerifiedClaim), WalletHttpsError> {
        Ok(self
            .request_credential(enrollment, offer, pin)
            .await?
            .verify(verifier, required_capability, time)
            .await?)
    }

    /// Consume the offer over the pinned HTTPS connection. The returned
    /// response is bound to this device and Site and still needs the wallet's
    /// independent status and checkpoint verification before it can be used.
    pub async fn request_credential(
        &self,
        enrollment: &DeviceEnrollment<'_>,
        offer: &CredentialOffer,
        pin: Option<&str>,
    ) -> Result<PendingEnrollment, WalletHttpsError> {
        let form = self.token_form(offer, pin)?;
        let token: TokenResponse = send_json(
            self.client
                .post(self.token_url.clone())
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(form),
        )
        .await?;
        let access_token = Zeroizing::new(token.access_token);
        let nonce = Zeroizing::new(token.c_nonce);
        if !token.token_type.eq_ignore_ascii_case("bearer")
            || !opaque_token(&access_token)
            || !opaque_token(&nonce)
        {
            return Err(WalletHttpsError::Response);
        }

        let credential_request = match self.audience.as_ref() {
            Some(audience) => enrollment.credential_request_for_deployment(
                &nonce,
                self.issuer_url.clone(),
                audience,
            )?,
            None => enrollment.credential_request(&nonce)?,
        };
        let json =
            serde_json::to_vec(&credential_request).map_err(|_| WalletHttpsError::Response)?;
        let credential = send_json(
            self.client
                .post(self.credential_url.clone())
                .header(header::CONTENT_TYPE, "application/json")
                .bearer_auth(access_token.as_str())
                .body(json),
        )
        .await?;
        Ok(enrollment.pending_credential(&credential)?)
    }

    fn token_form(
        &self,
        offer: &CredentialOffer,
        pin: Option<&str>,
    ) -> Result<String, WalletHttpsError> {
        let grant = &offer.grants.pre_authorized_code;
        if offer.credential_issuer.len() > MAX_OID4VCI_SHORT_STRING_BYTES
            || offer.credential_configuration_ids.len() > MAX_OID4VCI_CONFIG_IDS
            || !offer
                .credential_configuration_ids
                .iter()
                .any(|id| id == SUPPORTED_CREDENTIAL_CONFIGURATION_ID)
            || !opaque_token(&grant.pre_authorized_code)
            || pin.is_some_and(|value| value.len() > MAX_OID4VCI_SHORT_STRING_BYTES)
        {
            return Err(WalletHttpsError::Offer);
        }
        let offered = Url::parse(&offer.credential_issuer)
            .ok()
            .and_then(issuer_base)
            .ok_or(WalletHttpsError::Offer)?;
        if offered != self.issuer_url {
            return Err(WalletHttpsError::Offer);
        }
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        form.append_pair("grant_type", PRE_AUTHORIZED_CODE_GRANT)
            .append_pair("pre-authorized_code", &grant.pre_authorized_code);
        if let Some(pin) = pin {
            form.append_pair("tx_code", pin);
        }
        Ok(form.finish())
    }
}

fn opaque_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_OID4VCI_TOKEN_STRING_BYTES
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

async fn send_json<T: DeserializeOwned>(request: RequestBuilder) -> Result<T, WalletHttpsError> {
    let response = request
        .send()
        .await
        .map_err(|_| WalletHttpsError::Transport)?;
    if response.status() != StatusCode::OK {
        return Err(WalletHttpsError::Status(response.status()));
    }
    if response
        .content_length()
        .is_some_and(|size| size > MAX_RESPONSE_BYTES as u64)
    {
        return Err(WalletHttpsError::ResponseTooLarge);
    }
    let mut stream = response.bytes_stream();
    let mut body = Zeroizing::new(Vec::new());
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| WalletHttpsError::Transport)?;
        if chunk.len() > MAX_RESPONSE_BYTES - body.len() {
            return Err(WalletHttpsError::ResponseTooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|_| WalletHttpsError::Response)
}
