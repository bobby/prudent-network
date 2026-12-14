//! `OID4VCIIssuer` — sync state machine driving the three-step
//! Pre-Authorized Code Flow.

use std::{
    num::NonZeroU64,
    sync::{Arc, Mutex},
};

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use prudent_core::capability::ScopeSet;
use prudent_core::clock::{DecisionTime, TimeInterval};
use prudent_core::codec::cose::HybridEnvelope44;
use prudent_core::codec::cose_sign1::Ed25519Envelope;
use prudent_core::codec::{CoseContext, CosePurpose};
use prudent_core::credentials::{
    AdmissionAudience, DeviceApproval, DeviceApprovalAction, DidUri, MemberVC, StatusListRef,
};
use prudent_core::identity::{PubkeyThumbprint, SecretKeyBundle};
use prudent_core::{oid4vci, status_list::MAX_BUCKET_SIZE};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::error::OID4VCIError;
use super::store::{AccessTokenEntry, AccessTokenStore, PreAuthCodeEntry, PreAuthCodeStore};
use super::types::{
    CredentialOffer, CredentialRequest, CredentialResponse, GrantConfig, GrantParams,
    ProofOfPossession, TokenRequest, TokenResponse, TxCodeConfig, PRE_AUTHORIZED_CODE_GRANT,
    SUPPORTED_CREDENTIAL_CONFIGURATION_ID,
};
use crate::{
    transparency::{ContentLogSubmitter, PendingLogged44, STHCache},
    verifier::status::{CheckedStatusBucket, StatusBucketProvider, StatusCheckError},
};
use prudent_core::identity::KeySetBytes;
use prudent_core::transparency::{AnchorEntropy, CommitmentOpening, LoggedEnvelope44};

pub use prudent_core::oid4vci::POP_PAYLOAD_TAG;

/// Default pre-authorized-code TTL: 10 minutes.
pub const DEFAULT_PRE_AUTH_CODE_TTL_MS: u64 = 10 * 60 * 1000;
/// Default access-token + c_nonce TTL: 5 minutes.
pub const DEFAULT_ACCESS_TOKEN_TTL_MS: u64 = 5 * 60 * 1000;
/// Default issued-VC validity: 1 year per `ADMISSION.md §3.2`.
pub const DEFAULT_VC_VALIDITY_MS: u64 = 365 * 24 * 60 * 60 * 1000;

/// The result of a successful credential-request redemption: the
/// freshly-built [`MemberVC`] plus the `HybridEnvelope44` wrapping
/// it. The HTTP wrapper (1B.5) base64url-encodes the envelope bytes
/// into the [`CredentialResponse`].
#[derive(Debug)]
pub struct IssuedCredential {
    pub vc: MemberVC,
    pub envelope: LoggedEnvelope44,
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
    credential_issuer: String,
    site_secret: SecretKeyBundle,
    pre_auth_store: Arc<dyn PreAuthCodeStore>,
    access_token_store: Arc<dyn AccessTokenStore>,
    rekor_submitter: Arc<dyn ContentLogSubmitter>,
    status_provider: Option<Arc<dyn StatusBucketProvider>>,
    status_max_age_ms: u64,
    audience: Option<AdmissionAudience>,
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
        rekor_submitter: Arc<dyn ContentLogSubmitter>,
    ) -> Self {
        let credential_issuer = format!(
            "https://{}",
            issuer_did
                .as_str()
                .strip_prefix("did:web:")
                .unwrap_or(issuer_did.as_str()),
        );
        Self {
            issuer_did,
            credential_issuer,
            site_secret,
            pre_auth_store,
            access_token_store,
            rekor_submitter,
            status_provider: None,
            status_max_age_ms: u64::MAX,
            audience: None,
            pre_auth_code_ttl_ms: DEFAULT_PRE_AUTH_CODE_TTL_MS,
            access_token_ttl_ms: DEFAULT_ACCESS_TOKEN_TTL_MS,
        }
    }

    /// Set the approved HTTPS base advertised in witnessed offers.
    pub fn credential_issuer(mut self, url: url::Url) -> Result<Self, OID4VCIError> {
        let url = super::types::issuer_base(url).ok_or(OID4VCIError::IssuerUrl)?;
        self.credential_issuer = url.into();
        Ok(self)
    }

    /// Require an authenticated current status observation for each issuance decision.
    pub fn status_provider(mut self, provider: Arc<dyn StatusBucketProvider>) -> Self {
        self.status_provider = Some(provider);
        self
    }

    /// Require authenticated status and tighten its deadline using the
    /// bucket's signed issue time.
    pub fn status_max_age(mut self, age_ms: NonZeroU64) -> Self {
        self.status_max_age_ms = self.status_max_age_ms.min(age_ms.get());
        self
    }

    /// Sign credentials and their transparency commitments for one deployment.
    pub fn admission_audience(mut self, audience: AdmissionAudience) -> Self {
        self.audience = Some(audience);
        self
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
            credential_issuer: self.credential_issuer,
            site_secret: Arc::new(self.site_secret),
            pre_auth_store: self.pre_auth_store,
            access_token_store: self.access_token_store,
            rekor_submitter: self.rekor_submitter,
            status_provider: self.status_provider,
            status_max_age_ms: self.status_max_age_ms,
            audience: self.audience,
            pre_auth_code_ttl_ms: self.pre_auth_code_ttl_ms,
            access_token_ttl_ms: self.access_token_ttl_ms,
            token_exchange: Arc::new(Mutex::new(())),
        }
    }
}

/// In-progress issuance is retained with the token until a logged credential
/// is delivered. Debug output never reveals the credential or opening.
pub(crate) struct PreparedCredential {
    vc: MemberVC,
    pending: PendingLogged44,
}
impl std::fmt::Debug for PreparedCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PreparedCredential([REDACTED])")
    }
}

/// The OID4VCI issuer state machine. Clone-cheap (every field is
/// `Arc`-shared); spawn one instance and share across worker tasks.
#[derive(Clone)]
pub struct OID4VCIIssuer {
    issuer_did: DidUri,
    credential_issuer: String,
    site_secret: Arc<SecretKeyBundle>,
    pre_auth_store: Arc<dyn PreAuthCodeStore>,
    access_token_store: Arc<dyn AccessTokenStore>,
    rekor_submitter: Arc<dyn ContentLogSubmitter>,
    status_provider: Option<Arc<dyn StatusBucketProvider>>,
    status_max_age_ms: u64,
    audience: Option<AdmissionAudience>,
    pre_auth_code_ttl_ms: u64,
    access_token_ttl_ms: u64,
    token_exchange: Arc<Mutex<()>>,
}

#[derive(Clone, Copy)]
enum SlotUse {
    Allocate,
    Issue,
}

fn check_enrollment_status(
    provider: &dyn StatusBucketProvider,
    issuer: &DidUri,
    reference: &StatusListRef,
    time: &DecisionTime,
    usage: SlotUse,
    max_age_ms: u64,
) -> Result<u64, OID4VCIError> {
    let bucket = current_enrollment_bucket(provider, issuer, reference, time)?;
    if matches!(usage, SlotUse::Allocate) && bucket.frozen {
        return Err(OID4VCIError::StatusBucketFrozen);
    }
    let deadline = enrollment_bucket_deadline(&bucket, time, max_age_ms)?;
    if bucket
        .into_withdrawals()
        .has_revocation(reference.bucket_index)
        .map_err(|_| OID4VCIError::StatusUnavailable)?
    {
        return Err(OID4VCIError::StatusSlotRevoked);
    }
    Ok(deadline)
}

fn current_enrollment_bucket(
    provider: &dyn StatusBucketProvider,
    issuer: &DidUri,
    reference: &StatusListRef,
    time: &DecisionTime,
) -> Result<CheckedStatusBucket, OID4VCIError> {
    let read_time = time.interval()?;
    CheckedStatusBucket::fetch(provider, issuer, reference, time, read_time).map_err(|error| {
        match error {
            StatusCheckError::Time(error) => OID4VCIError::Clock(error),
            _ => OID4VCIError::StatusUnavailable,
        }
    })
}

fn enrollment_bucket_deadline(
    bucket: &CheckedStatusBucket,
    time: &DecisionTime,
    max_age_ms: u64,
) -> Result<u64, OID4VCIError> {
    let deadline = bucket.deadline_with_max_age(max_age_ms);
    if deadline < bucket.valid_until && time.interval()?.latest_ms() >= deadline {
        return Err(OID4VCIError::StatusUnavailable);
    }
    Ok(deadline)
}

#[derive(Clone, Debug)]
pub(crate) struct EnrollmentApprover {
    status: Option<StatusListRef>,
    deadline: u64,
}

/// Evidence and expected policy for adding a device under a direct Site membership.
pub struct DeviceApprovalRequest<'a> {
    pub membership: LoggedEnvelope44,
    pub approval: &'a [u8],
    pub expected_device: PubkeyThumbprint,
    pub status: StatusListRef,
    pub capabilities: ScopeSet,
}

/// One authorized offer, still subject to the operator's durable slot reservation.
pub struct AuthorizedDeviceApproval {
    issuer: DidUri,
    root: PubkeyThumbprint,
    audience: AdmissionAudience,
    device: PubkeyThumbprint,
    status: StatusListRef,
    capabilities: ScopeSet,
    approving_status: StatusListRef,
    deadline: u64,
    action: DeviceApprovalAction,
    approver_device: PubkeyThumbprint,
    member_valid_until: u64,
}

impl AuthorizedDeviceApproval {
    pub fn approving_slot(&self) -> &StatusListRef {
        &self.approving_status
    }

    pub fn approving_device(&self) -> PubkeyThumbprint {
        self.approver_device
    }

    pub fn authority_deadline(&self) -> u64 {
        self.deadline
    }

    pub fn member_valid_until(&self) -> u64 {
        self.member_valid_until
    }
}

/// The protected Site reservation supplies this grant after withdrawal.
pub struct RotationOfferGrant {
    pub device: PubkeyThumbprint,
    pub capabilities: ScopeSet,
    pub status: StatusListRef,
    pub valid_until: u64,
    pub deadline: u64,
}

struct OfferAuthorization {
    device: PubkeyThumbprint,
    capabilities: ScopeSet,
    status: StatusListRef,
    valid_from: u64,
    valid_until: u64,
    approver: Option<EnrollmentApprover>,
}

impl OID4VCIIssuer {
    /// Authorize a new device under the current direct Site membership and
    /// exact signed approval. The caller provides independently retained
    /// checkpoint evidence and subsequently reserves the authorized slot.
    pub fn authorize_device_approval(
        &self,
        action: DeviceApprovalAction,
        request: DeviceApprovalRequest<'_>,
        checkpoints: Arc<dyn STHCache>,
        time: &DecisionTime,
    ) -> Result<AuthorizedDeviceApproval, OID4VCIError> {
        use crate::verifier::{MembershipEvidence, TrustedRoot, Verifier};

        let audience = self.audience.ok_or(OID4VCIError::DeviceAdditionScope)?;
        let provider = self
            .status_provider
            .clone()
            .ok_or(OID4VCIError::StatusUnavailable)?;
        let keys = self.site_secret.public_keys();
        let mut verifier = Verifier::new(
            vec![TrustedRoot {
                site: self.issuer_did.clone(),
                root_pubkeys: (&keys).into(),
            }],
            provider,
            checkpoints,
            self.rekor_submitter.log_id(),
        )
        .with_admission_audience(audience);
        if let Some(max_age) = NonZeroU64::new(self.status_max_age_ms) {
            verifier = verifier.with_status_max_age(max_age);
        }
        let member = verifier
            .authenticate_member(&MembershipEvidence::new(request.membership), time.clone())
            .map_err(|error| OID4VCIError::DeviceAdditionMembership(Box::new(error)))?;
        let claim = member.claim();
        let approval = DeviceApproval::verify(
            request.approval,
            action,
            audience,
            &claim.subject_keys,
            time.interval()?,
        )?;
        if approval.member != member.credential_digest()
            || approval.device != request.expected_device
            || approval.device == claim.subject_pubkey_thumbprint
            || approval.status != request.status
            || approval.status == claim.status_list_ref
            || !request
                .capabilities
                .is_subset_of(member.effective_capabilities())
        {
            return Err(OID4VCIError::DeviceAdditionScope);
        }
        let deadline = approval.valid_until.min(member.authority_valid_until());
        time.check_interval_until(deadline)?;
        Ok(AuthorizedDeviceApproval {
            issuer: self.issuer_did.clone(),
            root: keys.thumbprint(),
            audience,
            device: request.expected_device,
            status: request.status,
            capabilities: request.capabilities,
            approving_status: claim.status_list_ref.clone(),
            deadline,
            action,
            approver_device: claim.subject_pubkey_thumbprint,
            member_valid_until: claim.valid_until,
        })
    }

    /// Generate the wallet offer after the Site has durably reserved its slot.
    pub fn generate_device_addition_offer(
        &self,
        code: [u8; 32],
        addition: AuthorizedDeviceApproval,
        valid_until: u64,
        pin: Option<String>,
        time: DecisionTime,
    ) -> Result<CredentialOffer, OID4VCIError> {
        if addition.action != DeviceApprovalAction::Add
            || self.audience != Some(addition.audience)
            || self.issuer_did != addition.issuer
            || self.site_secret.public_keys().thumbprint() != addition.root
        {
            return Err(OID4VCIError::DeviceAdditionScope);
        }
        let grant = OfferAuthorization {
            device: addition.device,
            capabilities: addition.capabilities,
            status: addition.status,
            valid_from: time.interval()?.earliest_ms(),
            valid_until: valid_until.min(addition.member_valid_until),
            approver: Some(EnrollmentApprover {
                status: Some(addition.approving_status),
                deadline: addition.deadline,
            }),
        };
        self.generate_authorized_offer(code, grant, pin, time)
    }
    /// Issue a wallet offer for a Site-approved rotation. The Site validates
    /// the protected reservation and the predecessor's complete withdrawal.
    pub fn generate_rotation_offer(
        &self,
        code: [u8; 32],
        rotation: RotationOfferGrant,
        pin: Option<String>,
        time: DecisionTime,
    ) -> Result<CredentialOffer, OID4VCIError> {
        let grant = OfferAuthorization {
            device: rotation.device,
            capabilities: rotation.capabilities,
            status: rotation.status,
            valid_from: time.interval()?.earliest_ms(),
            valid_until: rotation.valid_until,
            approver: Some(EnrollmentApprover {
                status: None,
                deadline: rotation.deadline,
            }),
        };
        self.generate_authorized_offer(code, grant, pin, time)
    }

    /// Check eligibility before the stock operator path reserves a status slot.
    pub fn check_offer_status(
        &self,
        reference: &StatusListRef,
        time: &DecisionTime,
    ) -> Result<(), OID4VCIError> {
        self.status_deadline(reference, time, SlotUse::Allocate)?;
        Ok(())
    }

    /// Require a single fresh authenticated bucket view that withdraws every
    /// reserved slot for the old device in that bucket. The operator's
    /// reservation store selects the complete device slot list.
    pub fn check_replacement_status(
        &self,
        previous: &StatusListRef,
        reserved_slots: &[u32],
        time: &DecisionTime,
    ) -> Result<(), OID4VCIError> {
        if reserved_slots.len() > MAX_BUCKET_SIZE as usize
            || !reserved_slots.contains(&previous.bucket_index)
        {
            return Err(OID4VCIError::StatusUnavailable);
        }
        let provider = self
            .status_provider
            .as_ref()
            .ok_or(OID4VCIError::StatusUnavailable)?;
        let bucket =
            current_enrollment_bucket(provider.as_ref(), &self.issuer_did, previous, time)?;
        let deadline = enrollment_bucket_deadline(&bucket, time, self.status_max_age_ms)?;
        let withdrawals = bucket.into_withdrawals();
        for slot in reserved_slots {
            if !withdrawals
                .has_revocation(*slot)
                .map_err(|_| OID4VCIError::StatusUnavailable)?
            {
                return Err(OID4VCIError::PredecessorNotRevoked);
            }
        }
        time.check_interval_until(deadline)?;
        Ok(())
    }

    fn status_deadline(
        &self,
        reference: &StatusListRef,
        time: &DecisionTime,
        usage: SlotUse,
    ) -> Result<u64, OID4VCIError> {
        match &self.status_provider {
            Some(provider) => check_enrollment_status(
                provider.as_ref(),
                &self.issuer_did,
                reference,
                time,
                usage,
                self.status_max_age_ms,
            ),
            None if self.status_max_age_ms < u64::MAX => Err(OID4VCIError::StatusUnavailable),
            None => Ok(u64::MAX),
        }
    }

    fn grant_status_deadline(
        &self,
        reference: &StatusListRef,
        approver: Option<&EnrollmentApprover>,
        time: &DecisionTime,
        usage: SlotUse,
    ) -> Result<u64, OID4VCIError> {
        let mut deadline = self.status_deadline(reference, time, usage)?;
        if let Some(approver) = approver {
            time.check_interval_until(approver.deadline)?;
            deadline = deadline.min(approver.deadline);
            if let Some(status) = &approver.status {
                deadline = deadline.min(self.status_deadline(status, time, SlotUse::Issue)?);
            }
        }
        Ok(deadline)
    }

    async fn credential_status_deadline(
        &self,
        entry: &PreAuthCodeEntry,
        time: &DecisionTime,
    ) -> Result<u64, OID4VCIError> {
        #[cfg(madsim)]
        {
            self.grant_status_deadline(
                &entry.status_list_ref,
                entry.approver.as_ref(),
                time,
                SlotUse::Issue,
            )
        }
        #[cfg(not(madsim))]
        {
            let (issuer, time) = (self.clone(), time.clone());
            let (reference, approver) = (entry.status_list_ref.clone(), entry.approver.clone());
            tokio::task::spawn_blocking(move || {
                issuer.grant_status_deadline(&reference, approver.as_ref(), &time, SlotUse::Issue)
            })
            .await
            .map_err(|_| OID4VCIError::StatusUnavailable)?
        }
    }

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
        time: DecisionTime,
    ) -> Result<CredentialOffer, OID4VCIError> {
        self.generate_authorized_offer(
            pre_authorized_code_bytes,
            OfferAuthorization {
                device: subject_pubkey_thumbprint,
                capabilities,
                status: status_list_ref,
                valid_from: vc_valid_from_ms,
                valid_until: vc_valid_until_ms,
                approver: None,
            },
            tx_code_pin,
            time,
        )
    }

    fn generate_authorized_offer(
        &self,
        pre_authorized_code_bytes: [u8; 32],
        grant: OfferAuthorization,
        tx_code_pin: Option<String>,
        time: DecisionTime,
    ) -> Result<CredentialOffer, OID4VCIError> {
        let _transaction = self
            .token_exchange
            .lock()
            .map_err(|_| OID4VCIError::TokenExchangeUnavailable)?;
        if grant.valid_from >= grant.valid_until {
            return Err(OID4VCIError::CredentialWindowElapsed);
        }
        let status_deadline = self.grant_status_deadline(
            &grant.status,
            grant.approver.as_ref(),
            &time,
            SlotUse::Allocate,
        )?;
        self.pre_auth_store
            .evict_expired(time.interval()?.earliest_ms());
        let deadline = enrollment_deadline(
            time.interval()?.earliest_ms(),
            self.pre_auth_code_ttl_ms,
            grant.valid_until,
        )?;
        let release_deadline = deadline.min(status_deadline);
        let code = B64URL.encode(pre_authorized_code_bytes);
        let entry = PreAuthCodeEntry {
            subject_pubkey_thumbprint: grant.device,
            capabilities: grant.capabilities,
            tx_code: tx_code_pin.clone(),
            expires_at_ms: deadline,
            status_list_ref: grant.status,
            vc_valid_from_ms: grant.valid_from,
            vc_valid_until_ms: grant.valid_until,
            approver: grant.approver,
        };
        self.pre_auth_store.insert(&code, entry)?;
        if let Err(error) = time.check_interval_until(release_deadline) {
            self.pre_auth_store.take(&code);
            return Err(error.into());
        }
        Ok(CredentialOffer {
            credential_issuer: self.credential_issuer.clone(),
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
        })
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
        time: DecisionTime,
    ) -> Result<TokenResponse, OID4VCIError> {
        check_token_input(&req.pre_authorized_code)?;
        if req.grant_type != PRE_AUTHORIZED_CODE_GRANT {
            return Err(OID4VCIError::UnsupportedGrant(req.grant_type.clone()));
        }
        let _transaction = self
            .token_exchange
            .lock()
            .map_err(|_| OID4VCIError::TokenExchangeUnavailable)?;
        let pre_auth = self
            .pre_auth_store
            .get(&req.pre_authorized_code)
            .ok_or(OID4VCIError::PreAuthCodeNotFound)?;
        let offer_deadline = pre_auth.expires_at_ms;
        let check_offer = |status_deadline| {
            let interval = time.check_interval_until(status_deadline)?;
            if interval.latest_ms() >= offer_deadline {
                return Err(OID4VCIError::PreAuthCodeExpired);
            }
            Ok(interval)
        };
        check_offer(u64::MAX)?;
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
        let status_deadline = self.grant_status_deadline(
            &pre_auth.status_list_ref,
            pre_auth.approver.as_ref(),
            &time,
            SlotUse::Issue,
        )?;
        self.access_token_store
            .evict_expired(check_offer(status_deadline)?.earliest_ms());
        let expires_at_ms = enrollment_deadline(
            check_offer(status_deadline)?.earliest_ms(),
            self.access_token_ttl_ms,
            pre_auth.vc_valid_until_ms,
        )?;
        let access_token = B64URL.encode(access_token_bytes);
        let c_nonce = B64URL.encode(c_nonce_bytes);
        let entry = AccessTokenEntry {
            pending: Default::default(),
            c_nonce: c_nonce.clone(),
            expires_at_ms,
            issuer_did: self.issuer_did.clone(),
            pre_auth,
        };
        // Reserve capacity before taking the offer. A failed reservation or
        // validation must leave the witnessed offer unconsumed.
        self.access_token_store
            .insert(&access_token, entry.clone())?;
        let release = (|| {
            let check_exchange = || {
                let now_ms = check_offer(status_deadline)?.latest_ms();
                if now_ms >= expires_at_ms {
                    return Err(OID4VCIError::TokenExchangeUnavailable);
                }
                Ok(now_ms)
            };
            check_exchange()?;
            if self.pre_auth_store.take(&req.pre_authorized_code).is_none() {
                return Err(OID4VCIError::PreAuthCodeNotFound);
            }
            check_exchange()
        })();
        let expires_in = match release {
            Ok(now_ms) => (expires_at_ms - now_ms) / 1000,
            Err(error) => {
                self.access_token_store.take_current(&access_token, &entry);
                return Err(error);
            }
        };
        Ok(TokenResponse {
            access_token,
            token_type: "Bearer".into(),
            expires_in,
            c_nonce,
            c_nonce_expires_in: expires_in,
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
    /// The live decision clock rechecks the token and issuance deadlines
    /// after waiting on the reservation or transparency service.
    pub async fn handle_credential_request(
        &self,
        access_token: &str,
        req: &CredentialRequest,
        vc_id: [u8; 16],
        opening: CommitmentOpening,
        anchor_entropy: AnchorEntropy,
        time: DecisionTime,
    ) -> Result<IssuedCredential, OID4VCIError> {
        check_token_input(access_token)?;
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
        let check_time = |status_deadline| {
            let interval = time.check_interval_until(status_deadline)?;
            if interval.earliest_ms() < token_entry.pre_auth.vc_valid_from_ms {
                return Err(OID4VCIError::CredentialWindowNotStarted);
            }
            if interval.latest_ms() >= token_entry.pre_auth.vc_valid_until_ms {
                return Err(OID4VCIError::CredentialWindowElapsed);
            }
            if interval.latest_ms() >= token_entry.expires_at_ms {
                return Err(OID4VCIError::AccessTokenExpired);
            }
            Ok::<TimeInterval, OID4VCIError>(interval)
        };
        check_time(u64::MAX)?;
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
        let expected_payload = proof_payload(&token_entry.c_nonce, &self.issuer_did)?;
        if !bool::from(subtle::ConstantTimeEq::ct_eq(
            proof_env.payload.as_slice(),
            expected_payload.as_slice(),
        )) {
            return Err(OID4VCIError::ProofPayloadMismatch);
        }
        // The proof envelope is signed by the member's Ed25519 key
        // (the one inside `subject_keys`). Verify against that.
        let ed_pk = ed25519_dalek::VerifyingKey::from_bytes(&subject_keys.ed25519)
            .map_err(|_| OID4VCIError::SubjectKeysDecode("ed25519 not on curve"))?;
        let binding = self.audience.as_ref().map(|audience| {
            deployment_proof_binding(audience, &computed_thumb, &self.credential_issuer)
        });
        let context = binding.as_ref().map_or(
            CoseContext::new(CosePurpose::Oid4vciProof),
            oid4vci::DeploymentProofBinding::context,
        );
        proof_env
            .verify(context, &ed_pk)
            .map_err(|_| OID4VCIError::ProofSignatureFailed)?;
        // Serialize validated requests for this token. A transient log failure
        // retains the identical signed artifact/opening/anchor for the retry.
        // No lock or token is consumed before proof validation completes.
        let mut state = token_entry.pending.lock().await;
        if !self
            .access_token_store
            .get(access_token)
            .is_some_and(|current| current.same_reservation(&token_entry))
        {
            return Err(OID4VCIError::AccessTokenNotFound);
        }
        check_time(u64::MAX)?;
        let initial_status_deadline = self
            .credential_status_deadline(&token_entry.pre_auth, &time)
            .await?;
        check_time(initial_status_deadline)?;
        if state.is_none() {
            let vc = MemberVC {
                vc_id,
                issuer: self.issuer_did.clone(),
                subject_pubkey_thumbprint: token_entry.pre_auth.subject_pubkey_thumbprint,
                subject_keys,
                capabilities: token_entry.pre_auth.capabilities.clone(),
                valid_from: token_entry.pre_auth.vc_valid_from_ms,
                valid_until: token_entry.pre_auth.vc_valid_until_ms,
                status_list_ref: token_entry.pre_auth.status_list_ref.clone(),
            };
            let context = match self.audience.as_ref() {
                Some(audience) => audience.context(CosePurpose::MemberVc),
                None => CoseContext::new(CosePurpose::MemberVc),
            };
            let artifact = HybridEnvelope44::sign(
                vc.encode_payload(),
                context,
                &self.site_secret.ed25519,
                &self.site_secret.mldsa,
            )?;
            let keys = KeySetBytes::from(&self.site_secret.public_keys());
            let pending = PendingLogged44::prepare(
                artifact,
                context,
                &keys,
                self.rekor_submitter.log_id(),
                opening,
                anchor_entropy,
            )?;
            *state = Some(PreparedCredential { vc, pending });
        }
        let prepared = state.as_ref().ok_or(OID4VCIError::PendingIssuanceMissing)?;
        let envelope = prepared
            .pending
            .submit(
                self.rekor_submitter.as_ref(),
                check_time(initial_status_deadline)?.earliest_ms() / 1000,
            )
            .await?;
        check_time(initial_status_deadline)?;
        let final_status_deadline = self
            .credential_status_deadline(&token_entry.pre_auth, &time)
            .await?;
        let status_deadline = initial_status_deadline.min(final_status_deadline);
        let final_vc = prepared.vc.clone();
        // Build response.
        let envelope_bytes = envelope.encode()?;
        let response = CredentialResponse {
            format: super::types::MEMBER_CREDENTIAL_FORMAT.into(),
            credential: B64URL.encode(&envelope_bytes),
        };
        check_time(status_deadline)?;
        // Only a complete, logged response consumes the single-use allowance.
        self.access_token_store
            .take_current(access_token, &token_entry)
            .ok_or(OID4VCIError::AccessTokenNotFound)?;
        *state = None;
        check_time(status_deadline)?;
        Ok(IssuedCredential {
            vc: final_vc,
            envelope,
            response,
        })
    }

    /// Periodic eviction call — drives both stores' TTL cleanup.
    /// Correctness doesn't depend on it because `handle_*` methods
    /// check `now >= expires_at` regardless; this is for memory hygiene.
    pub fn tick_evict(&self, now_ms: u64) -> Result<(), OID4VCIError> {
        let _transaction = self
            .token_exchange
            .lock()
            .map_err(|_| OID4VCIError::TokenExchangeUnavailable)?;
        self.pre_auth_store.evict_expired(now_ms);
        self.access_token_store.evict_expired(now_ms);
        Ok(())
    }

    /// The issuer's DID — wallets see this in the credential's
    /// `issuer` field and in the discovery doc.
    pub fn issuer_did(&self) -> &DidUri {
        &self.issuer_did
    }
}

fn enrollment_deadline(
    now_ms: u64,
    ttl_ms: u64,
    approval_until_ms: u64,
) -> Result<u64, OID4VCIError> {
    let nominal = now_ms
        .checked_add(ttl_ms)
        .ok_or(OID4VCIError::EnrollmentLifetime)?;
    let deadline = nominal.min(approval_until_ms);
    if deadline <= now_ms {
        return Err(OID4VCIError::EnrollmentLifetime);
    }
    Ok(deadline)
}

fn check_token_input(input: &str) -> Result<(), OID4VCIError> {
    if input.len() > super::types::MAX_OID4VCI_TOKEN_STRING_BYTES {
        return Err(OID4VCIError::TokenInputTooLarge);
    }
    Ok(())
}

/// Construct the bounded proof payload for wallets and the HTTP wrapper.
pub fn proof_payload(c_nonce: &str, issuer_did: &DidUri) -> Result<Vec<u8>, OID4VCIError> {
    oid4vci::proof_payload(c_nonce, issuer_did).map_err(proof_input_too_large)
}

fn proof_input_too_large(error: oid4vci::ProofNonceTooLarge) -> OID4VCIError {
    OID4VCIError::ProofInputTooLarge {
        actual: error.actual,
        limit: error.limit,
    }
}

/// Build a `ProofOfPossession` envelope from raw c_nonce + member
/// Ed25519 signing key. Convenience for tests + wallets.
pub fn build_proof(
    c_nonce: &str,
    issuer_did: &DidUri,
    member_ed25519_sk: &ed25519_dalek::SigningKey,
) -> Result<ProofOfPossession, OID4VCIError> {
    build_proof_with_context(
        c_nonce,
        issuer_did,
        CosePurpose::Oid4vciProof.into(),
        member_ed25519_sk,
    )
}

pub(crate) fn deployment_proof_binding(
    audience: &AdmissionAudience,
    device: &PubkeyThumbprint,
    canonical_issuer_base: &str,
) -> oid4vci::DeploymentProofBinding {
    oid4vci::DeploymentProofBinding::new(
        audience,
        device,
        Sha256::digest(canonical_issuer_base.as_bytes()).into(),
    )
}

pub(crate) fn build_proof_with_context(
    c_nonce: &str,
    issuer_did: &DidUri,
    context: CoseContext<'_>,
    member_ed25519_sk: &ed25519_dalek::SigningKey,
) -> Result<ProofOfPossession, OID4VCIError> {
    let proof = oid4vci::sign_proof_with_context(c_nonce, issuer_did, context, member_ed25519_sk)
        .map_err(|error| match error {
        oid4vci::ProofError::Nonce(error) => proof_input_too_large(error),
        oid4vci::ProofError::Envelope(error) => OID4VCIError::from(error),
    })?;
    Ok(ProofOfPossession {
        proof_type: "cose_sign1_admission_vc".into(),
        cose_sign1: B64URL.encode(proof),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::issuer::oid4vci::store::{InMemoryAccessTokenStore, InMemoryPreAuthCodeStore};
    use crate::transparency::{LogId, MemoryContentLog};
    use prudent_core::identity::derive_keyset_from_seed;

    fn build_issuer(site_seed: u8) -> (OID4VCIIssuer, DidUri) {
        let did = DidUri::new("did:web:test-issuer.example").unwrap();
        let (_typed, secrets) = derive_keyset_from_seed([site_seed; 32]);
        let issuer = OID4VCIIssuerBuilder::new(
            did.clone(),
            secrets,
            Arc::new(InMemoryPreAuthCodeStore::new()),
            Arc::new(InMemoryAccessTokenStore::new()),
            Arc::new(MemoryContentLog::new(LogId([0xAB; 32]))),
        )
        .build();
        (issuer, did)
    }

    #[test]
    fn generate_offer_stamps_pre_auth_code_into_store() {
        let (issuer, _) = build_issuer(0x10);
        let offer = issuer
            .generate_offer(
                [0x42; 32],
                PubkeyThumbprint([0x11; 32]),
                ScopeSet::from_strings(["mesh.peer"]).unwrap(),
                StatusListRef::new("https://x/0.cbor", 0, 0).unwrap(),
                1_700_000_000_000,
                1_800_000_000_000,
                None,
                prudent_core::clock::FixedClock::new(1_700_000_000_000).decision(),
            )
            .expect("witnessed offer");
        assert_eq!(offer.credential_configuration_ids.len(), 1);
        assert!(!offer
            .grants
            .pre_authorized_code
            .pre_authorized_code
            .is_empty());
        assert!(offer.grants.pre_authorized_code.tx_code.is_none());
    }

    #[test]
    fn issuer_did_accessor() {
        let (issuer, did) = build_issuer(0x20);
        assert_eq!(issuer.issuer_did(), &did);
    }
}
