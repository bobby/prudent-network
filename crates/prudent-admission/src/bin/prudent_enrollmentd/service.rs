//! The Unix Site enrollment service and witnessed offer command.

use std::{
    collections::HashMap,
    fmt,
    fs::{self, File, TryLockError},
    future::IntoFuture,
    io::{self, Read, Write},
    num::NonZeroU64,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    extract::{rejection::JsonRejection, DefaultBodyLimit, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use clap::{Args, Parser, Subcommand};
use futures_util::StreamExt as _;
use prudent_admission::{
    did_resolver::{document::MAX_DID_DOCUMENT_BYTES, sign_did_document},
    issuer::oid4vci::{
        http::{wallet_routes_with_time, CredentialMaterial, RequestMaterial, TokenMaterial},
        AuthorizedDeviceApproval, CredentialOffer, DeviceApprovalRequest, InMemoryAccessTokenStore,
        InMemoryPreAuthCodeStore, OID4VCIError, OID4VCIIssuer, OID4VCIIssuerBuilder,
        RotationOfferGrant,
    },
    issuer::x_site_tc::encode_x_site_publication,
    local_time::{load_operator_time, OPERATOR_TIME_PATH},
    transparency::{CheckpointHistory, HttpContentLog, MemorySTHCache, PinnedContentLog},
    verifier::{
        admission_snapshot::build_file_status_provider, HttpsStatusProvider, StatusBucketProvider,
        StatusHistory, StatusHistoryId,
    },
};
use prudent_core::{
    capability::ScopeSet,
    clock::{
        Clock, ContinuityCheckedClock, DecisionTimeSource, ElapsedClock, RegressionCheckedClock,
        SystemClock,
    },
    credentials::{
        x_site_trust_bundle::{MAX_BUNDLE_PAYLOAD, MAX_TCS_PER_BUNDLE, MAX_TC_BYTES},
        AdmissionAudience, DeviceApproval, DeviceApprovalAction, DidUri, MemberCredentialDigest,
        MemberVC, StatusListRef, MAX_PRESENTED_CREDENTIAL_BYTES,
    },
    identity::{keyfile::load_keyset, KeySetBytes, PubkeyThumbprint},
    status_list::{MAX_BUCKET_SIZE, MAX_BUCKET_VALIDITY_MS},
    transparency::{AnchorEntropy, CommitmentOpening, LoggedEnvelope44},
};
use serde::{
    de::{DeserializeOwned, Visitor},
    Deserialize, Deserializer, Serialize,
};
use sha2::{Digest, Sha256};
use tokio::net::UnixListener;
use zeroize::{Zeroize, Zeroizing};

use prudent_admission::authenticated_time;
#[path = "federation.rs"]
mod federation;
#[path = "reservations.rs"]
mod reservations;
use reservations::{Reservation, RotationReservation, RotationState, SlotReservations};
#[cfg(target_os = "linux")]
#[path = "receiver_time.rs"]
mod receiver_time;

const MAX_CONFIG_BYTES: usize = 16 * 1024;
const MAX_APPROVER_BYTES: usize = MAX_PRESENTED_CREDENTIAL_BYTES;
const MAX_DEVICE_APPROVAL_BYTES: usize =
    prudent_core::credentials::device_approval::MAX_DEVICE_APPROVAL_BYTES;
const MAX_OPERATOR_BODY_BYTES: usize =
    (MAX_APPROVER_BYTES + MAX_DEVICE_APPROVAL_BYTES).div_ceil(3) * 4 + 1024;
const MAX_OFFER_BYTES: usize = 8 * 1024;
const MAX_PIN_BYTES: usize = 64;
const MAX_VALIDITY_HOURS: u64 = 366 * 24;
const STATUS_REFRESH_PERIOD: Duration = Duration::from_secs(15);
const HOUR_MS: u64 = 3_600_000;
type Failure = Box<dyn std::error::Error + Send + Sync>;

#[derive(Parser)]
#[command(about = "Serve Prudent Site enrollment or authenticated time")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Serve the public wallet and private operator Unix sockets.
    Serve {
        #[arg(long)]
        config: PathBuf,
        /// Require the independently retained issuer state after a supervised restore.
        #[arg(long, value_parser = parse_fingerprint)]
        expected_state_fingerprint: Option<[u8; 32]>,
    },
    /// Read or compare status history and slot reservations without serving enrollment.
    EnrollmentStateFingerprint {
        #[arg(long)]
        config: PathBuf,
        #[arg(long, value_parser = parse_fingerprint)]
        expected: Option<[u8; 32]>,
    },
    /// Export the exact device's reserved status slots from a stopped Site service.
    DeviceReservations {
        #[arg(long)]
        config: PathBuf,
        /// Full thumbprint confirmed by the Site operator.
        #[arg(long)]
        device: String,
        /// New file in an absolute private directory.
        #[arg(long)]
        out: PathBuf,
    },
    /// Inspect the last authenticated observation for the configured issuer bucket.
    StatusHistoryInspect {
        #[arg(long)]
        config: PathBuf,
    },
    /// Stage a signed companion for the Site's exact DID document.
    SignDidDocument {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        document: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Stage a verified X-Site Trust Bundle for the Site's HTTPS publisher.
    FederationBundle {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        checkpoint_history: PathBuf,
        /// Exact retained logged trust credential. Repeat for each current link.
        #[arg(long = "carrier")]
        carriers: Vec<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Prepare a private, retryable federation issuance request without contacting the log.
    FederationPrepare {
        #[arg(long)]
        config: PathBuf,
        #[arg(long, value_enum)]
        kind: federation::Kind,
        #[arg(long)]
        claim: PathBuf,
        /// Trusted parent capability scope for a cross-Site link. Repeat for each scope.
        #[arg(long = "parent-scope")]
        parent_scopes: Vec<String>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Submit a retained federation request and stage its logged credential.
    FederationSubmit {
        #[arg(long)]
        config: PathBuf,
        #[arg(long, value_enum)]
        kind: federation::Kind,
        #[arg(long)]
        pending: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Serve only authenticated time on a private Unix socket.
    ServeTime {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        socket: PathBuf,
    },
    /// Report receiver readiness to systemd while its authority clock is usable.
    #[cfg(target_os = "linux")]
    GuardReceiverTime {
        #[arg(long)]
        socket: PathBuf,
    },
    /// Sign approval for an additional device using the enrolled device's local keys.
    ApproveDeviceAddition(DeviceApprovalArgs),
    /// Sign approval for a planned replacement using the enrolled device's local keys.
    ApproveDeviceRotation(DeviceApprovalArgs),
    /// Reserve an exact planned rotation before withdrawing the preceding device.
    PrepareDeviceRotation {
        #[arg(long)]
        admin_socket: PathBuf,
        #[arg(long)]
        witnessed_device: String,
        #[arg(long)]
        status_index: u32,
        #[arg(long)]
        approving_credential: PathBuf,
        #[arg(long)]
        rotation_approval: PathBuf,
    },
    /// Cancel an exact prepared rotation and retire its unused reservation.
    CancelDeviceRotation {
        #[arg(long)]
        admin_socket: PathBuf,
        #[arg(long)]
        witnessed_device: String,
        #[arg(long)]
        status_index: u32,
    },
    /// Create an offer for the full thumbprint checked by the witness.
    Offer {
        #[arg(long)]
        admin_socket: PathBuf,
        #[arg(long)]
        witnessed_device: String,
        #[arg(long)]
        status_index: u32,
        /// Reserved slot of the device being replaced.
        #[arg(long, requires = "replaces_device")]
        replaces_status_index: Option<u32>,
        /// Full witnessed thumbprint of the withdrawn device.
        #[arg(long, requires = "replaces_status_index")]
        replaces_device: Option<String>,
        /// Logged credential for the existing device approving this addition.
        #[arg(
            long,
            requires = "addition_approval",
            conflicts_with = "replaces_device"
        )]
        approving_credential: Option<PathBuf>,
        /// Hybrid-signed device addition approval from the enrolled device.
        #[arg(long, requires = "approving_credential")]
        addition_approval: Option<PathBuf>,
        /// Complete the prepared rotation for this exact device and slot.
        #[arg(long, conflicts_with_all = ["replaces_device", "approving_credential"])]
        complete_rotation: bool,
        #[arg(long)]
        pin_file: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Args)]
struct DeviceApprovalArgs {
    #[arg(long)]
    member: PathBuf,
    #[arg(long)]
    device_keys: PathBuf,
    #[arg(long)]
    audience: String,
    #[arg(long)]
    new_device: String,
    #[arg(long)]
    status_url: String,
    #[arg(long)]
    status_bucket: u32,
    #[arg(long)]
    status_index: u32,
    #[arg(long)]
    out: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    issuer_did: String,
    issuer_url: String,
    admission_audience: String,
    site_keys: PathBuf,
    wallet_socket: PathBuf,
    admin_socket: PathBuf,
    slot_directory: PathBuf,
    member_scope: String,
    member_validity_hours: u64,
    max_clock_deviation_ms: Option<NonZeroU64>,
    authenticated_time: Option<authenticated_time::Config>,
    status_url: String,
    status_bucket: u32,
    status_capacity: u32,
    status_max_age_ms: Option<NonZeroU64>,
    status_snapshot: Option<PathBuf>,
    status_tls_root_der: Option<PathBuf>,
    status_history: PathBuf,
    status_history_id: String,
    log_submit_url: String,
    log_tls_root_der: PathBuf,
    log_origin: String,
    log_verifier_key: String,
    device_addition_checkpoint_history: Option<PathBuf>,
}

#[derive(Serialize)]
struct DeviceReservationReport<'a> {
    status_url: &'a str,
    status_bucket: u32,
    reserved_slots: Vec<u32>,
    successor_reserved: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    rotation_state: Option<RotationState>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TimeConfig {
    authenticated_time: authenticated_time::Config,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WitnessedOffer {
    device: [u8; 32],
    status_index: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    replaces: Option<ReplacesDevice>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    addition: Option<DeviceApprovalEvidence>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    complete_rotation: bool,
    #[serde(default, deserialize_with = "read_pin")]
    pin: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReplacesDevice {
    status_index: u32,
    device: [u8; 32],
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DeviceApprovalEvidence {
    #[serde(deserialize_with = "read_addition_text::<_, MAX_APPROVER_BYTES>")]
    member: String,
    #[serde(deserialize_with = "read_addition_text::<_, MAX_DEVICE_APPROVAL_BYTES>")]
    approval: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CancelRotation {
    device: [u8; 32],
    status_index: u32,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PrepareRotation {
    device: [u8; 32],
    status_index: u32,
    evidence: DeviceApprovalEvidence,
}

fn read_addition_text<'de, D: Deserializer<'de>, const MAX_BYTES: usize>(
    input: D,
) -> Result<String, D::Error> {
    struct BoundedText<const MAX_BYTES: usize>;

    impl<'de, const MAX_BYTES: usize> Visitor<'de> for BoundedText<MAX_BYTES> {
        type Value = String;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(formatter, "base64 for at most {MAX_BYTES} bytes")
        }

        fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<String, E> {
            if value.len() > MAX_BYTES.div_ceil(3) * 4 {
                return Err(E::invalid_length(value.len(), &self));
            }
            Ok(value.to_owned())
        }
    }

    input.deserialize_str(BoundedText::<MAX_BYTES>)
}

fn decode_addition_bytes(encoded: &str, limit: usize) -> Result<Vec<u8>, StatusCode> {
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    if bytes.len() > limit {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(bytes)
}

fn read_pin<'de, D: Deserializer<'de>>(input: D) -> Result<Option<String>, D::Error> {
    let pin = Option::<String>::deserialize(input)?;
    if pin.as_deref().is_some_and(|pin| !valid_pin(pin)) {
        return Err(serde::de::Error::custom("invalid enrollment PIN"));
    }
    Ok(pin)
}

fn valid_pin(pin: &str) -> bool {
    (6..=MAX_PIN_BYTES).contains(&pin.len()) && pin.bytes().all(|byte| byte.is_ascii_digit())
}

struct SystemMaterial;
impl RequestMaterial for SystemMaterial {
    fn token(&self) -> Option<TokenMaterial> {
        let mut token = TokenMaterial {
            access_token: [0; 32],
            nonce: [0; 32],
        };
        getrandom::fill(&mut token.access_token).ok()?;
        getrandom::fill(&mut token.nonce).ok()?;
        Some(token)
    }

    fn credential(&self) -> Option<CredentialMaterial> {
        Some(CredentialMaterial {
            vc_id: {
                let mut id = [0; 16];
                getrandom::fill(&mut id).ok()?;
                id
            },
            opening: CommitmentOpening::new(*entropy().ok()?),
            anchor_entropy: AnchorEntropy::new(*entropy().ok()?),
        })
    }
}

fn entropy() -> io::Result<Zeroizing<[u8; 32]>> {
    let mut bytes = Zeroizing::new([0; 32]);
    getrandom::fill(bytes.as_mut()).map_err(|_| io::Error::other("system entropy unavailable"))?;
    Ok(bytes)
}

struct OfferPolicy {
    issuer: Arc<OID4VCIIssuer>,
    clock: DecisionTimeSource,
    authenticated_clock: Option<Arc<authenticated_time::AuthenticatedClock>>,
    reservations: Mutex<SlotReservations>,
    _slot_lock: File,
    audience: AdmissionAudience,
    addition_checkpoints: Option<Arc<CheckpointHistory>>,
    scope: ScopeSet,
    rotation_policy: [u8; 32],
    lifetime_ms: u64,
    status_url: String,
    status_bucket: u32,
    status_capacity: u32,
}

fn operator_routes(policy: Arc<OfferPolicy>) -> Router {
    Router::new()
        .route(OPERATOR_TIME_PATH, get(operator_time))
        .route(
            "/offer",
            post(create_offer).layer(DefaultBodyLimit::max(MAX_OPERATOR_BODY_BYTES)),
        )
        .route(
            "/prepare-rotation",
            post(prepare_rotation).layer(DefaultBodyLimit::max(MAX_OPERATOR_BODY_BYTES)),
        )
        .route(
            "/cancel-rotation",
            post(cancel_rotation).layer(DefaultBodyLimit::max(512)),
        )
        .with_state(policy)
}

async fn operator_time(State(policy): State<Arc<OfferPolicy>>) -> Response {
    time_response(policy.authenticated_clock.as_deref())
}

fn time_response(clock: Option<&authenticated_time::AuthenticatedClock>) -> Response {
    match clock.and_then(|clock| clock.observation().ok()) {
        Some(observation) => {
            ([(header::CACHE_CONTROL, "no-store")], Json(observation)).into_response()
        }
        None => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn create_offer(
    State(policy): State<Arc<OfferPolicy>>,
    request: Result<Json<WitnessedOffer>, JsonRejection>,
) -> Response {
    let Ok(Json(request)) = request else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let outcome = tokio::task::spawn_blocking(move || policy.issue(request)).await;
    match outcome {
        Ok(Ok(offer)) => ([(header::CACHE_CONTROL, "no-store")], Json(offer)).into_response(),
        Ok(Err(status)) => status.into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn prepare_rotation(
    State(policy): State<Arc<OfferPolicy>>,
    request: Result<Json<PrepareRotation>, JsonRejection>,
) -> StatusCode {
    let Ok(Json(request)) = request else {
        return StatusCode::BAD_REQUEST;
    };
    match tokio::task::spawn_blocking(move || policy.prepare_rotation(request)).await {
        Ok(Ok(())) => StatusCode::NO_CONTENT,
        Ok(Err(status)) => status,
        Err(_) => StatusCode::SERVICE_UNAVAILABLE,
    }
}

async fn cancel_rotation(
    State(policy): State<Arc<OfferPolicy>>,
    request: Result<Json<CancelRotation>, JsonRejection>,
) -> StatusCode {
    let Ok(Json(request)) = request else {
        return StatusCode::BAD_REQUEST;
    };
    match tokio::task::spawn_blocking(move || policy.cancel_rotation(request)).await {
        Ok(Ok(())) => StatusCode::NO_CONTENT,
        Ok(Err(status)) => status,
        Err(_) => StatusCode::SERVICE_UNAVAILABLE,
    }
}

impl OfferPolicy {
    fn authorize_device(
        &self,
        action: DeviceApprovalAction,
        evidence: DeviceApprovalEvidence,
        device: [u8; 32],
        reference: &StatusListRef,
        reservations: &SlotReservations,
        time: &prudent_core::clock::DecisionTime,
    ) -> Result<AuthorizedDeviceApproval, StatusCode> {
        let checkpoints = self
            .addition_checkpoints
            .clone()
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        let member = decode_addition_bytes(&evidence.member, MAX_APPROVER_BYTES)?;
        let approval = decode_addition_bytes(&evidence.approval, MAX_DEVICE_APPROVAL_BYTES)?;
        let membership = LoggedEnvelope44::decode(&member).map_err(|_| StatusCode::BAD_REQUEST)?;
        let authorized = self
            .issuer
            .authorize_device_approval(
                action,
                DeviceApprovalRequest {
                    membership,
                    approval: &approval,
                    expected_device: PubkeyThumbprint(device),
                    status: reference.clone(),
                    capabilities: self.scope.clone(),
                },
                checkpoints,
                time,
            )
            .map_err(offer_status)?;
        let prior = authorized.approving_slot();
        let approver = authorized.approving_device();
        if prior.bucket_url != self.status_url
            || prior.bucket != self.status_bucket
            || !reservations.get(prior.bucket_index).is_some_and(|record| {
                record.device == approver.0 && record.audience == self.audience
            })
            || reservations.is_replaced_device(self.audience, approver.0)
            || reservations.has_unissued_rotation(self.audience, approver.0)
            || reservations.contains_device(self.audience, device)
        {
            return Err(StatusCode::CONFLICT);
        }
        Ok(authorized)
    }

    fn prepare_rotation(&self, request: PrepareRotation) -> Result<(), StatusCode> {
        let invalid = StatusCode::BAD_REQUEST;
        if request.status_index >= self.status_capacity {
            return Err(invalid);
        }
        let reference =
            StatusListRef::new(&self.status_url, self.status_bucket, request.status_index)
                .map_err(|_| invalid)?;
        let time = self.clock.decision();
        let mut reservations = self
            .reservations
            .lock()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let rotation = self.authorize_device(
            DeviceApprovalAction::Rotate,
            request.evidence,
            request.device,
            &reference,
            &reservations,
            &time,
        )?;
        self.issuer
            .check_offer_status(&reference, &time)
            .map_err(offer_status)?;
        time.check_interval_until(rotation.authority_deadline())
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        reservations
            .reserve(
                request.status_index,
                Reservation {
                    audience: self.audience,
                    device: request.device,
                    predecessor: Some(rotation.approving_slot().bucket_index),
                    rotation: Some(RotationReservation {
                        deadline: rotation.authority_deadline(),
                        member_valid_until: rotation.member_valid_until(),
                        policy: self.rotation_policy,
                        state: RotationState::Prepared,
                    }),
                },
            )
            .map_err(reservation_error)
    }

    fn cancel_rotation(&self, request: CancelRotation) -> Result<(), StatusCode> {
        if request.status_index >= self.status_capacity {
            return Err(StatusCode::BAD_REQUEST);
        }
        let mut reservations = self
            .reservations
            .lock()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if !reservations
            .get(request.status_index)
            .is_some_and(|record| {
                record.audience == self.audience && record.device == request.device
            })
        {
            return Err(StatusCode::CONFLICT);
        }
        reservations
            .cancel_rotation(request.status_index)
            .map_err(reservation_error)
    }

    fn complete_rotation(
        &self,
        reservations: &mut SlotReservations,
        request: &WitnessedOffer,
        reference: StatusListRef,
        expires: u64,
        pin: Option<String>,
        time: prudent_core::clock::DecisionTime,
    ) -> Result<CredentialOffer, StatusCode> {
        let conflict = StatusCode::CONFLICT;
        let unavailable = StatusCode::SERVICE_UNAVAILABLE;
        let record = reservations.get(request.status_index).ok_or(conflict)?;
        if record.audience != self.audience || record.device != request.device {
            return Err(conflict);
        }
        let rotation = record
            .rotation
            .filter(|rotation| {
                rotation.state == RotationState::Prepared && rotation.policy == self.rotation_policy
            })
            .ok_or(conflict)?;
        let prior = record.predecessor.ok_or(unavailable)?;
        let old = reservations.get(prior).ok_or(unavailable)?;
        let old_ref = StatusListRef::new(&self.status_url, self.status_bucket, prior)
            .map_err(|_| unavailable)?;
        let slots = reservations
            .device_slots(self.audience, old.device)
            .ok_or(unavailable)?;
        time.check_interval_until(rotation.deadline)
            .map_err(|_| StatusCode::FORBIDDEN)?;
        self.issuer
            .check_replacement_status(&old_ref, slots, &time)
            .map_err(offer_status)?;
        let code = entropy().map_err(|_| unavailable)?;
        let offer = self
            .issuer
            .generate_rotation_offer(
                *code,
                RotationOfferGrant {
                    device: PubkeyThumbprint(request.device),
                    capabilities: self.scope.clone(),
                    status: reference,
                    valid_until: expires.min(rotation.member_valid_until),
                    deadline: rotation.deadline,
                },
                pin,
                time.clone(),
            )
            .map_err(offer_status)?;
        reservations
            .commit_rotation(request.status_index)
            .map_err(reservation_error)?;
        time.check_interval_until(rotation.deadline)
            .map_err(|_| unavailable)?;
        Ok(offer)
    }

    fn issue(&self, mut request: WitnessedOffer) -> Result<CredentialOffer, StatusCode> {
        let unavailable = StatusCode::SERVICE_UNAVAILABLE;
        let invalid = StatusCode::BAD_REQUEST;
        let pin = Zeroizing::new(request.pin.take());
        if request.status_index >= self.status_capacity
            || (request.replaces.is_some() && request.addition.is_some())
            || (request.complete_rotation
                && (request.replaces.is_some() || request.addition.is_some()))
        {
            return Err(invalid);
        }
        let reference =
            StatusListRef::new(&self.status_url, self.status_bucket, request.status_index)
                .map_err(|_| invalid)?;
        let time = self.clock.decision();
        let now = time
            .started_interval()
            .map_err(|_| unavailable)?
            .earliest_ms();
        let expires = now.checked_add(self.lifetime_ms).ok_or(unavailable)?;
        let mut reservations = self.reservations.lock().map_err(|_| unavailable)?;
        if request.complete_rotation {
            return self.complete_rotation(
                &mut reservations,
                &request,
                reference,
                expires,
                pin.as_ref().cloned(),
                time,
            );
        }
        if reservations.is_replaced_device(self.audience, request.device)
            || reservations.has_unissued_rotation(self.audience, request.device)
        {
            return Err(StatusCode::CONFLICT);
        }
        let addition = request
            .addition
            .map(|evidence| {
                self.authorize_device(
                    DeviceApprovalAction::Add,
                    evidence,
                    request.device,
                    &reference,
                    &reservations,
                    &time,
                )
            })
            .transpose()?;
        let predecessor = if let Some(prior) = request.replaces {
            if prior.status_index == request.status_index
                || prior.device == request.device
                || prior.status_index >= self.status_capacity
            {
                return Err(invalid);
            }
            let reserved = reservations
                .get(prior.status_index)
                .ok_or(StatusCode::CONFLICT)?;
            if reserved.audience != self.audience
                || reserved.device != prior.device
                || reservations.contains_device(self.audience, request.device)
                || reservations.is_replaced_device(self.audience, prior.device)
                || reservations.has_unissued_rotation(self.audience, prior.device)
            {
                return Err(StatusCode::CONFLICT);
            }
            let old = StatusListRef::new(&self.status_url, self.status_bucket, prior.status_index)
                .map_err(|_| invalid)?;
            let device_slots = reservations
                .device_slots(self.audience, prior.device)
                .ok_or(unavailable)?;
            self.issuer
                .check_replacement_status(&old, device_slots, &time)
                .map_err(offer_status)?;
            Some(prior.status_index)
        } else {
            None
        };
        self.issuer
            .check_offer_status(&reference, &time)
            .map_err(offer_status)?;
        let code = entropy().map_err(|_| unavailable)?;
        reservations
            .reserve(
                request.status_index,
                Reservation {
                    audience: self.audience,
                    device: request.device,
                    predecessor,
                    rotation: None,
                },
            )
            .map_err(reservation_error)?;
        let pin = pin.as_ref().cloned();
        if let Some(addition) = addition {
            self.issuer
                .generate_device_addition_offer(*code, addition, expires, pin, time)
        } else {
            self.issuer.generate_offer(
                *code,
                PubkeyThumbprint(request.device),
                self.scope.clone(),
                reference,
                now,
                expires,
                pin,
                time,
            )
        }
        .map_err(offer_status)
    }
}

fn reservation_error(error: io::Error) -> StatusCode {
    if error.kind() == io::ErrorKind::AlreadyExists {
        StatusCode::CONFLICT
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

fn offer_status(error: OID4VCIError) -> StatusCode {
    match error {
        OID4VCIError::StatusSlotRevoked
        | OID4VCIError::StatusBucketFrozen
        | OID4VCIError::PredecessorNotRevoked => StatusCode::CONFLICT,
        OID4VCIError::DeviceAdditionScope
        | OID4VCIError::DeviceAdditionProof(_)
        | OID4VCIError::DeviceAdditionMembership(_) => StatusCode::FORBIDDEN,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}

fn slot_namespace(
    root: &Path,
    issuer: &DidUri,
    url: &str,
    bucket: u32,
    initialize: bool,
) -> Result<(PathBuf, [u8; 32]), Failure> {
    require_directory(root, 0o077)?;
    let scope = serde_json::to_vec(&(issuer.as_str(), url, bucket))?;
    let namespace: [u8; 32] = Sha256::digest(scope).into();
    let directory = root.join(hex::encode(namespace));
    if initialize {
        match fs::create_dir(&directory) {
            Ok(()) => {
                fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
                File::open(root)?.sync_all()?;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
    }
    require_directory(&directory, 0o077)?;
    Ok((directory, namespace))
}

/// Hold the namespace lock through service startup and until all offer
/// workers have dropped their shared policy. The inspection command takes
/// the same lock before opening either store.
fn lock_slot_namespace(directory: &Path) -> io::Result<File> {
    let lock = File::open(directory)?;
    match lock.try_lock() {
        Ok(()) => Ok(lock),
        Err(TryLockError::WouldBlock) => Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "enrollment slot namespace is already in use",
        )),
        Err(error) => Err(error.into()),
    }
}

fn require_directory(path: &Path, forbidden: u32) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !path.is_absolute() || !metadata.is_dir() || metadata.permissions().mode() & forbidden != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "socket and state paths require protected absolute directories",
        ));
    }
    Ok(())
}

struct SocketPath(PathBuf);
impl Drop for SocketPath {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn bind_socket(
    path: PathBuf,
    mode: u32,
    parent_forbidden: u32,
) -> io::Result<(UnixListener, SocketPath)> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("socket path requires a parent directory"))?;
    require_directory(parent, parent_forbidden)?;
    let listener = UnixListener::bind(&path)?;
    let guard = SocketPath(path);
    fs::set_permissions(&guard.0, fs::Permissions::from_mode(mode))?;
    Ok((listener, guard))
}

async fn serve_time(config: TimeConfig, path: PathBuf) -> Result<(), Failure> {
    let poller = authenticated_time::Poller::new(config.authenticated_time)?;
    let clock = poller.clock();
    let router = Router::new()
        .route(
            OPERATOR_TIME_PATH,
            get(
                |State(clock): State<Arc<authenticated_time::AuthenticatedClock>>| async move {
                    time_response(Some(clock.as_ref()))
                },
            ),
        )
        .with_state(clock);
    let (listener, _guard) = bind_socket(path, 0o600, 0o077)?;
    tokio::try_join!(
        axum::serve(listener, router).into_future(),
        authenticated_time::run(Some(poller)),
    )?;
    Ok(())
}

fn parse_fingerprint(input: &str) -> Result<[u8; 32], &'static str> {
    let mut fingerprint = [0; 32];
    hex::decode_to_slice(input, &mut fingerprint)
        .map_err(|_| "expected a 32-byte enrollment state fingerprint")?;
    Ok(fingerprint)
}

fn open_status_history(
    config: &Config,
    issuer: DidUri,
    key: ed25519_dalek::VerifyingKey,
) -> Result<StatusHistory, Failure> {
    let mut id = [0; 32];
    hex::decode_to_slice(&config.status_history_id, &mut id)
        .map_err(|_| "invalid enrollment status history identifier")?;
    Ok(StatusHistory::open_existing(
        &config.status_history,
        StatusHistoryId::new(id)?,
        HashMap::from([(issuer, key)]),
    )?)
}

/// Compare the issuer's exact status history and reservations with a copy held
/// independently. Operators quiesce other writers while recording or restoring it.
fn checked_state_fingerprint(
    history: &StatusHistory,
    reservations: &SlotReservations,
    namespace: [u8; 32],
    issuer_key: PubkeyThumbprint,
    audience: AdmissionAudience,
    capacity: u32,
    expected: Option<[u8; 32]>,
) -> Result<[u8; 32], Failure> {
    let mut digest = Sha256::new();
    digest.update(b"prudent-enrollment-state-v4\0");
    digest.update(namespace);
    digest.update(issuer_key.0);
    digest.update(audience.as_bytes());
    digest.update(capacity.to_be_bytes());
    digest.update(history.durable_fingerprint()?);
    reservations.hash_into(&mut digest);
    let fingerprint = digest.finalize().into();
    if expected.is_some_and(|expected| fingerprint != expected) {
        return Err("enrollment state differs from the independently retained fingerprint".into());
    }
    Ok(fingerprint)
}

fn approved_audience(value: &str) -> Result<AdmissionAudience, Failure> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(value, &mut bytes)
        .map_err(|_| "expected a 64-character hexadecimal admission audience")?;
    Ok(AdmissionAudience::new(bytes)?)
}

async fn serve(
    config: Config,
    expected_state_fingerprint: Option<[u8; 32]>,
) -> Result<(), Failure> {
    let issuer = DidUri::new(&config.issuer_did)?;
    let audience = approved_audience(&config.admission_audience)?;
    let scope = ScopeSet::from_strings([&config.member_scope])?;
    if !(1..=MAX_VALIDITY_HOURS).contains(&config.member_validity_hours)
        || !(1..=MAX_BUCKET_SIZE).contains(&config.status_capacity)
    {
        return Err("invalid member lifetime or status capacity".into());
    }
    if config
        .status_max_age_ms
        .is_some_and(|age| age.get() > MAX_BUCKET_VALIDITY_MS)
    {
        return Err("status maximum age exceeds the signed status lifetime limit".into());
    }
    https_url(&config.status_url)?;
    let status_reference = StatusListRef::new(&config.status_url, config.status_bucket, 0)?;
    let (slot_directory, slot_namespace) = slot_namespace(
        &config.slot_directory,
        &issuer,
        &config.status_url,
        config.status_bucket,
        expected_state_fingerprint.is_none(),
    )?;
    let slot_lock = lock_slot_namespace(&slot_directory)?;
    let reservations = SlotReservations::open(&slot_directory, config.status_capacity)?;
    require_directory(&config.site_keys, 0o077)?;
    let site_keys = load_keyset(&config.site_keys)?;
    let mut rotation_policy = Sha256::new();
    rotation_policy.update(b"prudent-enrollment-rotation-policy-v1\0");
    rotation_policy.update(site_keys.public_keys().thumbprint().as_bytes());
    rotation_policy.update(config.member_scope.as_bytes());
    let rotation_policy = rotation_policy.finalize().into();
    let history = open_status_history(&config, issuer.clone(), site_keys.ed25519.verifying_key())?;
    if let Some(expected) = expected_state_fingerprint {
        checked_state_fingerprint(
            &history,
            &reservations,
            slot_namespace,
            site_keys.public_keys().thumbprint(),
            audience,
            config.status_capacity,
            Some(expected),
        )?;
    }
    let time_poller = config
        .authenticated_time
        .map(authenticated_time::Poller::new)
        .transpose()?;
    let clock = match (time_poller.as_ref(), config.max_clock_deviation_ms) {
        (Some(poller), None) => DecisionTimeSource::Interval(poller.clock()),
        (Some(_), Some(_)) => return Err("configure one enrollment authority clock".into()),
        (None, tolerance) => {
            let wall: Arc<dyn Clock> = Arc::new(SystemClock);
            let source: Arc<dyn Clock> = match tolerance {
                Some(tolerance) => Arc::new(ContinuityCheckedClock::new(
                    wall,
                    Arc::new(ProcessElapsed(Instant::now())),
                    tolerance,
                )?),
                None => wall,
            };
            DecisionTimeSource::Point(Arc::new(RegressionCheckedClock::new(source)))
        }
    };
    let (status_provider, online): (Arc<dyn StatusBucketProvider>, _) =
        match (&config.status_snapshot, &config.status_tls_root_der) {
            (Some(path), None) if path.is_absolute() => {
                (build_file_status_provider(path, history)?, None)
            }
            (None, Some(path)) if path.is_absolute() => {
                let root = reqwest::Certificate::from_der(&read_bounded(path, MAX_CONFIG_BYTES)?)?;
                let source = Arc::new(HttpsStatusProvider::for_pinned_bucket(
                    issuer.clone(),
                    status_reference,
                    history,
                    clock.clone(),
                    root,
                )?);
                (source.clone(), Some(source))
            }
            _ => return Err("configure exactly one absolute enrollment status source path".into()),
        };
    let pins = PinnedContentLog::new(config.log_origin, config.log_verifier_key)?;
    let addition_checkpoints = config
        .device_addition_checkpoint_history
        .as_deref()
        .map(|path| CheckpointHistory::open_existing(path, pins.clone()).map(Arc::new))
        .transpose()?;
    let tls_root =
        reqwest::Certificate::from_der(&read_bounded(&config.log_tls_root_der, MAX_CONFIG_BYTES)?)?;
    let submitter = HttpContentLog::new_with_tls_root(
        https_url(&config.log_submit_url)?,
        pins,
        Arc::new(MemorySTHCache::new()),
        tls_root,
    )?;
    let mut issuer_builder = OID4VCIIssuerBuilder::new(
        issuer,
        audience,
        site_keys,
        Arc::new(InMemoryPreAuthCodeStore::new()),
        Arc::new(InMemoryAccessTokenStore::new()),
        Arc::new(submitter),
    )
    .credential_issuer(https_url(&config.issuer_url)?)?
    .status_provider(status_provider);
    if let Some(age) = config.status_max_age_ms {
        issuer_builder = issuer_builder.status_max_age(age);
    }
    let issuer = Arc::new(issuer_builder.build());
    let wallet = wallet_routes_with_time(issuer.clone(), Arc::new(SystemMaterial), clock.clone());
    let admin = operator_routes(Arc::new(OfferPolicy {
        issuer,
        clock: clock.clone(),
        authenticated_clock: time_poller.as_ref().map(authenticated_time::Poller::clock),
        reservations: Mutex::new(reservations),
        _slot_lock: slot_lock,
        audience,
        addition_checkpoints,
        scope,
        rotation_policy,
        lifetime_ms: config.member_validity_hours * HOUR_MS,
        status_url: config.status_url,
        status_bucket: config.status_bucket,
        status_capacity: config.status_capacity,
    }));
    let (admin_socket, _admin_guard) = bind_socket(config.admin_socket, 0o600, 0o077)?;
    let (wallet_socket, _wallet_guard) = bind_socket(config.wallet_socket, 0o660, 0o022)?;
    tokio::try_join!(
        axum::serve(wallet_socket, wallet).into_future(),
        axum::serve(admin_socket, admin).into_future(),
        refresh_status(online, clock),
        authenticated_time::run(time_poller),
    )?;
    Ok(())
}

#[derive(Debug)]
struct ProcessElapsed(Instant);

impl ElapsedClock for ProcessElapsed {
    fn elapsed_ms(&self) -> Option<u64> {
        Instant::now()
            .checked_duration_since(self.0)?
            .as_millis()
            .try_into()
            .ok()
    }
}

async fn refresh_status(
    source: Option<Arc<HttpsStatusProvider>>,
    clock: DecisionTimeSource,
) -> io::Result<()> {
    let Some(source) = source else {
        return Ok(());
    };
    let mut was_unavailable = false;
    loop {
        // The authenticated clock starts empty and can lose holdover. Wait
        // locally for usable time without spending an HTTPS refresh period.
        // The provider still checks time before and after each request.
        let waiting_for_time =
            matches!(&clock, DecisionTimeSource::Interval(_)) && clock.sample().is_err();
        let unavailable = waiting_for_time || source.refresh().await.unavailable != 0;
        if unavailable != was_unavailable {
            eprintln!(
                "enrollment status refresh {}",
                if unavailable {
                    "unavailable"
                } else {
                    "recovered"
                }
            );
            was_unavailable = unavailable;
        }
        tokio::time::sleep(if waiting_for_time {
            Duration::from_secs(1)
        } else {
            STATUS_REFRESH_PERIOD
        })
        .await;
    }
}

fn https_url(value: &str) -> Result<url::Url, Failure> {
    let parsed = url::Url::parse(value)?;
    if parsed.as_str() != value
        || parsed.scheme() != "https"
        || parsed.host().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err("configured endpoints require canonical HTTPS URLs".into());
    }
    Ok(parsed)
}

fn read_bounded(path: &Path, limit: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    File::open(path)?
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::other("input file exceeds its size limit"));
    }
    Ok(bytes)
}

async fn operator_request(
    socket: PathBuf,
    url: &'static str,
    body: Vec<u8>,
    expected: StatusCode,
) -> Result<reqwest::Response, Failure> {
    let client = reqwest::Client::builder()
        .unix_socket(socket)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()?;
    let response = client
        .post(url)
        .header(header::CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await?;
    if response.status() != expected {
        return Err(format!(
            "operator request failed with HTTP {}",
            response.status().as_u16()
        )
        .into());
    }
    Ok(response)
}

fn approval_evidence(member: &Path, approval: &Path) -> Result<DeviceApprovalEvidence, Failure> {
    Ok(DeviceApprovalEvidence {
        member: URL_SAFE_NO_PAD.encode(read_bounded(member, MAX_APPROVER_BYTES)?),
        approval: URL_SAFE_NO_PAD.encode(read_bounded(approval, MAX_DEVICE_APPROVAL_BYTES)?),
    })
}

async fn write_offer(
    socket: PathBuf,
    mut request: WitnessedOffer,
    pin_file: Option<PathBuf>,
    out: PathBuf,
) -> Result<(), Failure> {
    request.pin = pin_file
        .as_deref()
        .map(|path| -> Result<String, Failure> {
            let bytes = read_bounded(path, MAX_PIN_BYTES + 2)?;
            let pin = std::str::from_utf8(&bytes)?.trim_end_matches(['\r', '\n']);
            if !valid_pin(pin) {
                return Err("invalid enrollment PIN file".into());
            }
            Ok(pin.to_owned())
        })
        .transpose()?;
    let body = Zeroizing::new(serde_json::to_vec(&request)?);
    request.pin.zeroize();
    let directory = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if out.exists() {
        return Err("offer output already exists".into());
    }
    let mut output = tempfile::NamedTempFile::new_in(directory)?;
    let response = operator_request(
        socket,
        "http://localhost/offer",
        body.to_vec(),
        StatusCode::OK,
    )
    .await?;
    let mut bytes = Zeroizing::new(Vec::new());
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if chunk.len() > MAX_OFFER_BYTES - bytes.len() {
            return Err("offer response exceeds its size limit".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    let _: CredentialOffer = serde_json::from_slice(&bytes)?;
    output.write_all(&bytes)?;
    output.as_file().sync_all()?;
    output.persist_noclobber(&out)?;
    File::open(directory)?.sync_all()?;
    Ok(())
}

async fn stage_federation_bundle(
    config: Config,
    checkpoint_history: &Path,
    carrier_paths: &[PathBuf],
    out: &Path,
) -> Result<(), Failure> {
    if carrier_paths.len() > MAX_TCS_PER_BUNDLE {
        return Err("too many X-Site Trust Bundle carriers".into());
    }
    if out.exists() {
        return Err("federation bundle output already exists".into());
    }

    let issuer = DidUri::new(&config.issuer_did)?;
    let audience = approved_audience(&config.admission_audience)?;
    require_directory(&config.site_keys, 0o077)?;
    let issuer_keys = KeySetBytes::from(&load_keyset(&config.site_keys)?.public_keys());
    let pin = PinnedContentLog::new(config.log_origin, config.log_verifier_key)?;
    let log = pin.id();
    let checkpoints = CheckpointHistory::open_existing(checkpoint_history, pin)?;
    let mut remaining_bytes = MAX_BUNDLE_PAYLOAD;
    let mut carriers = Vec::with_capacity(carrier_paths.len());
    for path in carrier_paths {
        let mut bytes = read_bounded(path, remaining_bytes.min(MAX_TC_BYTES))?;
        remaining_bytes -= bytes.len();
        carriers.push(std::mem::take(&mut *bytes));
    }
    let published_at = if config.authenticated_time.is_some() {
        load_operator_time(&config.admin_socket)
            .await?
            .decision()
            .interval()?
            .latest_ms()
    } else {
        SystemClock.now_ms()
    };
    let bundle = encode_x_site_publication(
        &issuer,
        &issuer_keys,
        &audience,
        log,
        &checkpoints,
        published_at,
        &carriers,
    )?;
    stage_publication(out, &bundle)
}

fn export_device_reservations(config: Config, device: [u8; 32], out: &Path) -> Result<(), Failure> {
    let audience = approved_audience(&config.admission_audience)?;
    let issuer = DidUri::new(&config.issuer_did)?;
    https_url(&config.status_url)?;
    StatusListRef::new(&config.status_url, config.status_bucket, 0)?;
    let parent = out
        .parent()
        .ok_or("reservation output requires a private directory")?;
    require_directory(parent, 0o077)?;
    let (directory, _) = slot_namespace(
        &config.slot_directory,
        &issuer,
        &config.status_url,
        config.status_bucket,
        false,
    )?;
    let _slot_lock = lock_slot_namespace(&directory)?;
    let reservations = SlotReservations::open(&directory, config.status_capacity)?;
    let mut reserved_slots = reservations
        .device_slots(audience, device)
        .ok_or("no reservation for the device in the configured deployment")?
        .to_vec();
    reserved_slots.sort_unstable();
    let report = DeviceReservationReport {
        status_url: &config.status_url,
        status_bucket: config.status_bucket,
        reserved_slots,
        successor_reserved: reservations.is_replaced_device(audience, device),
        rotation_state: reservations.rotation_state(audience, device),
    };
    stage_publication(out, &serde_json::to_vec(&report)?)
}

fn stage_publication(out: &Path, bytes: &[u8]) -> Result<(), Failure> {
    let directory = out
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut output = tempfile::NamedTempFile::new_in(directory)?;
    output.write_all(bytes)?;
    output.as_file().sync_all()?;
    output.persist_noclobber(out)?;
    File::open(directory)?.sync_all()?;
    Ok(())
}

fn read_config<T: DeserializeOwned>(path: &Path) -> Result<T, Failure> {
    let bytes = read_bounded(path, MAX_CONFIG_BYTES)?;
    Ok(toml::from_str(std::str::from_utf8(&bytes)?)?)
}

fn sign_device_approval(
    args: DeviceApprovalArgs,
    action: DeviceApprovalAction,
) -> Result<(), Failure> {
    let DeviceApprovalArgs {
        member,
        device_keys,
        audience,
        new_device,
        status_url,
        status_bucket,
        status_index,
        out,
    } = args;
    let audience = approved_audience(&audience)?;
    require_directory(&device_keys, 0o077)?;
    let keys = load_keyset(&device_keys)?;
    let member = LoggedEnvelope44::decode(&read_bounded(&member, MAX_APPROVER_BYTES)?)?;
    let claim = MemberVC::decode_from_envelope(&member.envelope)?;
    if claim.subject_pubkey_thumbprint != keys.public_keys().thumbprint() {
        return Err("member credential does not identify the local approving keys".into());
    }
    let mut new_thumbprint = [0; 32];
    hex::decode_to_slice(&new_device, &mut new_thumbprint)?;
    if PubkeyThumbprint(new_thumbprint) == claim.subject_pubkey_thumbprint {
        return Err("the successor device must have different keys".into());
    }
    https_url(&status_url)?;
    let issued_at = SystemClock.now_ms();
    let valid_until = issued_at
        .checked_add(prudent_core::credentials::device_approval::MAX_DEVICE_APPROVAL_VALIDITY_MS)
        .ok_or("invalid approval time")?;
    let approval = DeviceApproval {
        member: MemberCredentialDigest::from_envelope(&member.envelope)?,
        device: PubkeyThumbprint(new_thumbprint),
        status: StatusListRef::new(status_url, status_bucket, status_index)?,
        issued_at,
        valid_until: valid_until.min(claim.valid_until),
    };
    stage_publication(&out, &approval.sign(action, audience, &keys)?)
}

pub async fn run() -> Result<(), Failure> {
    match Cli::parse().command {
        Command::Serve {
            config,
            expected_state_fingerprint,
        } => serve(read_config(&config)?, expected_state_fingerprint).await,
        Command::EnrollmentStateFingerprint { config, expected } => {
            let config: Config = read_config(&config)?;
            let issuer = DidUri::new(&config.issuer_did)?;
            let audience = approved_audience(&config.admission_audience)?;
            https_url(&config.status_url)?;
            let (directory, namespace) = slot_namespace(
                &config.slot_directory,
                &issuer,
                &config.status_url,
                config.status_bucket,
                false,
            )?;
            let _slot_lock = lock_slot_namespace(&directory)?;
            let reservations = SlotReservations::open(&directory, config.status_capacity)?;
            require_directory(&config.site_keys, 0o077)?;
            let keys = load_keyset(&config.site_keys)?;
            let history = open_status_history(&config, issuer, keys.ed25519.verifying_key())?;
            let fingerprint = checked_state_fingerprint(
                &history,
                &reservations,
                namespace,
                keys.public_keys().thumbprint(),
                audience,
                config.status_capacity,
                expected,
            )?;
            println!("{}", hex::encode(fingerprint));
            Ok(())
        }
        Command::DeviceReservations {
            config,
            device,
            out,
        } => {
            let mut thumbprint = [0; 32];
            hex::decode_to_slice(device, &mut thumbprint)?;
            export_device_reservations(read_config(&config)?, thumbprint, &out)
        }
        Command::StatusHistoryInspect { config } => {
            let config: Config = read_config(&config)?;
            let issuer = DidUri::new(&config.issuer_did)?;
            let reference = StatusListRef::new(&config.status_url, config.status_bucket, 0)?;
            require_directory(&config.site_keys, 0o077)?;
            let key = load_keyset(&config.site_keys)?.ed25519.verifying_key();
            let history = open_status_history(&config, issuer.clone(), key)?;
            println!(
                "{}",
                serde_json::to_string(&history.retained_summary(&issuer, &reference)?)?
            );
            Ok(())
        }
        Command::SignDidDocument {
            config,
            document,
            out,
        } => {
            let config: Config = read_config(&config)?;
            let issuer = DidUri::new(&config.issuer_did)?;
            require_directory(&config.site_keys, 0o077)?;
            let keys = load_keyset(&config.site_keys)?;
            let body = read_bounded(&document, MAX_DID_DOCUMENT_BYTES)?;
            stage_publication(&out, &sign_did_document(&body, &issuer, &keys)?)?;
            println!("{}", hex::encode(Sha256::digest(&body)));
            Ok(())
        }
        Command::FederationBundle {
            config,
            checkpoint_history,
            carriers,
            out,
        } => {
            stage_federation_bundle(read_config(&config)?, &checkpoint_history, &carriers, &out)
                .await
        }
        Command::FederationPrepare {
            config,
            kind,
            claim,
            parent_scopes,
            out,
        } => federation::prepare(read_config(&config)?, kind, &claim, &parent_scopes, &out).await,
        Command::FederationSubmit {
            config,
            kind,
            pending,
            out,
        } => federation::submit(read_config(&config)?, kind, &pending, &out).await,
        Command::ServeTime { config, socket } => serve_time(read_config(&config)?, socket).await,
        #[cfg(target_os = "linux")]
        Command::GuardReceiverTime { socket } => receiver_time::guard(&socket).await,
        Command::ApproveDeviceAddition(args) => {
            sign_device_approval(args, DeviceApprovalAction::Add)
        }
        Command::ApproveDeviceRotation(args) => {
            sign_device_approval(args, DeviceApprovalAction::Rotate)
        }
        Command::PrepareDeviceRotation {
            admin_socket,
            witnessed_device,
            status_index,
            approving_credential,
            rotation_approval,
        } => {
            let mut device = [0; 32];
            hex::decode_to_slice(witnessed_device, &mut device)?;
            let request = PrepareRotation {
                device,
                status_index,
                evidence: approval_evidence(&approving_credential, &rotation_approval)?,
            };
            operator_request(
                admin_socket,
                "http://localhost/prepare-rotation",
                serde_json::to_vec(&request)?,
                StatusCode::NO_CONTENT,
            )
            .await?;
            Ok(())
        }
        Command::CancelDeviceRotation {
            admin_socket,
            witnessed_device,
            status_index,
        } => {
            let mut device = [0; 32];
            hex::decode_to_slice(witnessed_device, &mut device)?;
            let request = CancelRotation {
                device,
                status_index,
            };
            operator_request(
                admin_socket,
                "http://localhost/cancel-rotation",
                serde_json::to_vec(&request)?,
                StatusCode::NO_CONTENT,
            )
            .await?;
            Ok(())
        }
        Command::Offer {
            admin_socket,
            witnessed_device,
            status_index,
            replaces_status_index,
            replaces_device,
            approving_credential,
            addition_approval,
            complete_rotation,
            pin_file,
            out,
        } => {
            let mut device = [0; 32];
            hex::decode_to_slice(witnessed_device, &mut device)?;
            let replaces = match (replaces_status_index, replaces_device) {
                (Some(status_index), Some(previous)) => {
                    let mut device = [0; 32];
                    hex::decode_to_slice(previous, &mut device)?;
                    Some(ReplacesDevice {
                        status_index,
                        device,
                    })
                }
                (None, None) => None,
                _ => return Err("supply the preceding slot and device together".into()),
            };
            let addition = match (approving_credential, addition_approval) {
                (Some(member), Some(approval)) => Some(approval_evidence(&member, &approval)?),
                (None, None) => None,
                _ => return Err("supply both the approving credential and its approval".into()),
            };
            let request = WitnessedOffer {
                device,
                status_index,
                replaces,
                addition,
                complete_rotation,
                pin: None,
            };
            write_offer(admin_socket, request, pin_file, out).await
        }
    }
}
