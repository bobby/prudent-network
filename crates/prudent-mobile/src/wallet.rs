//! The mobile wallet admits a credential through the normal Site verifier.

use std::{num::NonZeroU64, path::Path, sync::Arc};

use ed25519_dalek::VerifyingKey;
use prudent_admission::{
    issuer::oid4vci::{
        types::MAX_OID4VCI_SHORT_STRING_BYTES,
        wallet::{
            DeviceEnrollment, EnrollmentCheckpointError, EnrollmentResponseError, PendingEnrollment,
        },
        wallet_https::{WalletHttps, WalletHttpsError},
        CredentialOffer,
    },
    transparency::{CheckpointHistory, CheckpointTileSource, LogId, PinnedContentLog},
    verifier::{
        AdmissionSnapshot, HttpsStatusProvider, StatusHistory, StatusHistoryId, TrustedRoot,
        Verifier, VerifierError,
    },
};
use prudent_core::{
    capability::Scope,
    clock::{Clock, DecisionTime, RegressionCheckedClock, SystemClock},
    credentials::{
        device_approval::MAX_DEVICE_APPROVAL_VALIDITY_MS, AdmissionAudience, DeviceApproval,
        DeviceApprovalAction, DidUri, MemberCredentialDigest, MemberVC,
    },
    identity::{KeySetBytes, PubkeyThumbprint},
    status_list::{MAX_BUCKET_SIZE, MAX_BUCKET_VALIDITY_MS},
    transparency::LoggedEnvelope44,
};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::{EnrollmentPublicKeys, EnrollmentSigner};

const MAX_OFFER_BYTES: usize = 8 * 1024;
const MAX_TLS_ROOT_BYTES: usize = 16 * 1024;
const MAX_STATE_PATH_BYTES: usize = 4096;

/// This configuration comes from the approved app bundle. An offer or a
/// credential response never supplies any of these pins or destinations.
#[derive(uniffi::Record)]
pub struct EnrollmentSite {
    pub issuer_did: String,
    pub issuer_url: String,
    pub deployment_id: Vec<u8>,
    pub issuer_tls_root_der: Vec<u8>,
    pub root_keys: EnrollmentPublicKeys,
    pub required_capability: String,
    pub status_catalogue: Vec<u8>,
    pub status_tls_root_der: Vec<u8>,
    pub status_history_id: Vec<u8>,
    /// Approved maximum age from the signed status issue time.
    pub status_max_age_ms: u64,
    pub log_origin: String,
    pub log_verifier_key: String,
    pub log_tiles_url: String,
    pub log_tls_root_der: Vec<u8>,
}

#[derive(Debug, Error, uniffi::Error)]
pub enum EnrollmentWalletError {
    #[error("approved Site configuration is invalid")]
    Configuration,
    #[error("approved Site history could not be opened")]
    History,
    #[error("approved issuer rejected the offer or credential request")]
    OfferRejected,
    #[error("enrollment HTTPS request failed")]
    IssuerConnection,
    #[error("issuer response could not be bound to the selected Site and device")]
    IssuerResponse,
    #[error("could not refresh a current authenticated Site status or checkpoint")]
    AuthorityRefresh,
    #[error("the device clock is outside the retained decision window")]
    Clock,
    #[error("the device credential was not verified")]
    Verification,
    #[error("the requested device or status slot is invalid for approval")]
    DeviceApproval,
    #[error("the Site revoked this device credential")]
    Revoked,
}

/// The user selects whether to add a device or replace the current one.
#[derive(Clone, Copy, uniffi::Enum)]
pub enum EnrollmentDeviceApproval {
    Add,
    Rotate,
}

impl From<EnrollmentDeviceApproval> for DeviceApprovalAction {
    fn from(action: EnrollmentDeviceApproval) -> Self {
        match action {
            EnrollmentDeviceApproval::Add => Self::Add,
            EnrollmentDeviceApproval::Rotate => Self::Rotate,
        }
    }
}

/// Opaque device-bound credential response awaiting Site verification.
#[derive(uniffi::Object)]
pub struct PendingMobileEnrollment {
    response: PendingEnrollment,
    wallet_context: Arc<()>,
}

#[uniffi::export]
impl PendingMobileEnrollment {
    /// Encode the response for app-private retry storage.
    pub fn retry_bytes(&self) -> Result<Vec<u8>, EnrollmentWalletError> {
        self.response
            .retry_bytes()
            .map_err(|_| EnrollmentWalletError::IssuerResponse)
    }
}

/// Wallet for one operator-approved Site. Run its I/O methods on an app worker.
#[derive(uniffi::Object)]
pub struct EnrollmentWallet {
    context: Arc<()>,
    issuer: DidUri,
    wallet: WalletHttps,
    status: Arc<HttpsStatusProvider>,
    status_max_age_ms: NonZeroU64,
    checkpoints: CheckpointTileSource,
    trusted_root: TrustedRoot,
    log_id: LogId,
    audience: AdmissionAudience,
    scope: Scope,
    clock: Arc<dyn Clock>,
    runtime: tokio::runtime::Runtime,
}

#[uniffi::export]
impl EnrollmentWallet {
    /// Open existing protected history. This path never initializes or replaces
    /// histories. `state_directory` is the phone app's private local storage.
    #[uniffi::constructor]
    pub fn open(
        site: EnrollmentSite,
        state_directory: String,
    ) -> Result<Self, EnrollmentWalletError> {
        if state_directory.len() > MAX_STATE_PATH_BYTES {
            return Err(EnrollmentWalletError::History);
        }
        Self::open_with_clock(site, Path::new(&state_directory), Arc::new(SystemClock))
    }

    /// Exchange one witnessed offer using the retained device signer. A
    /// pending result can survive a transient verification failure in the app.
    pub fn redeem_offer(
        &self,
        signer: Arc<EnrollmentSigner>,
        offer_json: Vec<u8>,
        pin: Option<String>,
    ) -> Result<Arc<PendingMobileEnrollment>, EnrollmentWalletError> {
        let offer_json = Zeroizing::new(offer_json);
        let pin = Zeroizing::new(pin);
        if offer_json.len() > MAX_OFFER_BYTES {
            return Err(EnrollmentWalletError::OfferRejected);
        }
        let mut offer: CredentialOffer = serde_json::from_slice(&offer_json)
            .map_err(|_| EnrollmentWalletError::OfferRejected)?;
        let enrollment = DeviceEnrollment::new(&self.issuer, &signer.keys);
        let outcome = self.runtime.block_on(self.wallet.request_credential(
            &enrollment,
            &offer,
            pin.as_deref(),
        ));
        offer
            .grants
            .pre_authorized_code
            .pre_authorized_code
            .zeroize();
        let pending = outcome.map_err(|error| match error {
            WalletHttpsError::Offer | WalletHttpsError::Status(_) => {
                EnrollmentWalletError::OfferRejected
            }
            WalletHttpsError::Transport => EnrollmentWalletError::IssuerConnection,
            _ => EnrollmentWalletError::IssuerResponse,
        })?;
        self.bind_pending(pending)
    }

    /// Restore the original response using the selected Site and retained
    /// device signer. Perform all local binding checks before any refresh.
    pub fn restore_pending(
        &self,
        signer: Arc<EnrollmentSigner>,
        bytes: Vec<u8>,
    ) -> Result<Arc<PendingMobileEnrollment>, EnrollmentWalletError> {
        let enrollment = DeviceEnrollment::new(&self.issuer, &signer.keys);
        let pending = enrollment
            .restore_pending(&bytes)
            .map_err(|_| EnrollmentWalletError::IssuerResponse)?;
        self.bind_pending(pending)
    }

    /// Recheck the device, Site signature and log binding of a saved export
    /// without network I/O. The receiving issuer still checks freshness and
    /// access policy before projecting the credential.
    pub fn check_saved_credential(
        &self,
        signer: Arc<EnrollmentSigner>,
        credential: Vec<u8>,
    ) -> Result<(), EnrollmentWalletError> {
        self.restore_pending(signer, credential).map(|_| ())
    }

    /// Check this device's saved membership before a witnessed comparison.
    /// Refresh status and checkpoint evidence only after local binding succeeds.
    /// A successful result applies to this check alone. No correspondent data
    /// enters the wallet, and the caller keeps the original saved credential.
    pub fn recheck_membership(
        &self,
        signer: Arc<EnrollmentSigner>,
        credential: Vec<u8>,
    ) -> Result<(), EnrollmentWalletError> {
        let pending = self.restore_pending(signer, credential)?;
        self.verify_pending(pending).map(|_| ())
    }

    /// Sign the selected device approval with the existing device keys.
    /// The target slot belongs to the same status bucket as the saved member.
    /// This operation is local. The issuing Site checks current authorization.
    pub fn approve_device(
        &self,
        action: EnrollmentDeviceApproval,
        signer: Arc<EnrollmentSigner>,
        credential: Vec<u8>,
        new_device: Vec<u8>,
        status_index: u32,
    ) -> Result<Vec<u8>, EnrollmentWalletError> {
        let device = PubkeyThumbprint(
            new_device
                .try_into()
                .map_err(|_| EnrollmentWalletError::DeviceApproval)?,
        );
        if device.0 == signer.thumbprint || status_index >= MAX_BUCKET_SIZE {
            return Err(EnrollmentWalletError::DeviceApproval);
        }
        let enrollment = DeviceEnrollment::new(&self.issuer, &signer.keys);
        let pending = enrollment
            .restore_pending(&credential)
            .map_err(|_| EnrollmentWalletError::IssuerResponse)?;
        pending
            .check_retry_binding(&self.trusted_root, self.log_id, self.audience)
            .map_err(|_| EnrollmentWalletError::IssuerResponse)?;
        let credential = LoggedEnvelope44::decode(&credential)
            .map_err(|_| EnrollmentWalletError::IssuerResponse)?;
        let member = MemberVC::decode_from_envelope(&credential.envelope)
            .map_err(|_| EnrollmentWalletError::IssuerResponse)?;
        let mut status = member.status_list_ref;
        if status_index == status.bucket_index {
            return Err(EnrollmentWalletError::DeviceApproval);
        }
        status.bucket_index = status_index;
        let interval = DecisionTime::new(self.clock.clone())
            .interval()
            .map_err(|_| EnrollmentWalletError::Clock)?;
        let issued_at = interval.earliest_ms();
        let valid_until = issued_at
            .saturating_add(MAX_DEVICE_APPROVAL_VALIDITY_MS)
            .min(member.valid_until);
        if issued_at < member.valid_from || interval.latest_ms() >= valid_until {
            return Err(EnrollmentWalletError::Clock);
        }
        DeviceApproval {
            member: MemberCredentialDigest::from_envelope(&credential.envelope)
                .map_err(|_| EnrollmentWalletError::IssuerResponse)?,
            device,
            status,
            issued_at,
            valid_until,
        }
        .sign(action.into(), self.audience, &signer.keys)
        .map_err(|_| EnrollmentWalletError::DeviceApproval)
    }

    /// Refresh the two independently pinned sources and verify this response.
    /// Reusing `pending` on this wallet after a refresh error makes no new
    /// issuer request. After reopening the wallet, restore the saved response
    /// with the retained signer before refreshing either source.
    /// Returns the existing canonical logged member credential format.
    pub fn verify_pending(
        &self,
        pending: Arc<PendingMobileEnrollment>,
    ) -> Result<Vec<u8>, EnrollmentWalletError> {
        if !Arc::ptr_eq(&self.context, &pending.wallet_context) {
            return Err(EnrollmentWalletError::IssuerResponse);
        }
        let time = DecisionTime::new(self.clock.clone());
        time.interval().map_err(|_| EnrollmentWalletError::Clock)?;
        self.runtime.block_on(async {
            let (status, checkpoint) = tokio::join!(
                self.status.refresh(),
                pending.response.refresh_checkpoint(
                    &self.checkpoints,
                    &self.trusted_root,
                    self.log_id,
                    self.audience,
                    time.clone()
                )
            );
            let checkpoint = checkpoint.map_err(|error| match error {
                EnrollmentCheckpointError::Binding => EnrollmentWalletError::Verification,
                EnrollmentCheckpointError::Refresh(_) => EnrollmentWalletError::AuthorityRefresh,
            })?;
            if status.observed == 0 || status.unavailable != 0 {
                return Err(EnrollmentWalletError::AuthorityRefresh);
            }
            let verifier = Verifier::new(
                vec![self.trusted_root.clone()],
                self.status.clone(),
                checkpoint,
                self.log_id,
            )
            .with_admission_audience(self.audience)
            .with_status_max_age(self.status_max_age_ms);
            let (credential, _) = pending
                .response
                .verify(&verifier, self.scope.clone(), time)
                .await
                .map_err(|error| match error {
                    EnrollmentResponseError::Verification(VerifierError::Revoked { .. }) => {
                        EnrollmentWalletError::Revoked
                    }
                    _ => EnrollmentWalletError::Verification,
                })?;
            credential
                .encode()
                .map_err(|_| EnrollmentWalletError::Verification)
        })
    }
}

impl EnrollmentWallet {
    fn bind_pending(
        &self,
        pending: PendingEnrollment,
    ) -> Result<Arc<PendingMobileEnrollment>, EnrollmentWalletError> {
        pending
            .check_retry_binding(&self.trusted_root, self.log_id, self.audience)
            .map_err(|_| EnrollmentWalletError::IssuerResponse)?;
        Ok(Arc::new(PendingMobileEnrollment {
            response: pending,
            wallet_context: self.context.clone(),
        }))
    }

    fn open_with_clock(
        site: EnrollmentSite,
        state_directory: &Path,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, EnrollmentWalletError> {
        if !state_directory.is_absolute() {
            return Err(EnrollmentWalletError::History);
        }
        let status_max_age_ms = NonZeroU64::new(site.status_max_age_ms)
            .filter(|age| age.get() <= MAX_BUCKET_VALIDITY_MS)
            .ok_or(EnrollmentWalletError::Configuration)?;
        let issuer =
            DidUri::new(site.issuer_did).map_err(|_| EnrollmentWalletError::Configuration)?;
        let deployment = site
            .deployment_id
            .try_into()
            .map_err(|_| EnrollmentWalletError::Configuration)?;
        let audience =
            AdmissionAudience::new(deployment).map_err(|_| EnrollmentWalletError::Configuration)?;
        let scope = site
            .required_capability
            .parse()
            .map_err(|_| EnrollmentWalletError::Configuration)?;
        if site.issuer_url.len() > MAX_OID4VCI_SHORT_STRING_BYTES {
            return Err(EnrollmentWalletError::Configuration);
        }
        let issuer_url =
            url::Url::parse(&site.issuer_url).map_err(|_| EnrollmentWalletError::Configuration)?;
        let issuer_root = tls_root(&site.issuer_tls_root_der)?;
        let wallet = WalletHttps::new(issuer_url, issuer_root, audience)
            .map_err(|_| EnrollmentWalletError::Configuration)?;
        let pin = PinnedContentLog::new(site.log_origin, site.log_verifier_key)
            .map_err(|_| EnrollmentWalletError::Configuration)?;
        let snapshot = AdmissionSnapshot::decode(&site.status_catalogue)
            .map_err(|_| EnrollmentWalletError::Configuration)?;
        if snapshot.log_id != pin.id().0 || snapshot.buckets.is_empty() {
            return Err(EnrollmentWalletError::Configuration);
        }
        let root_keys = KeySetBytes {
            ed25519: site
                .root_keys
                .ed25519
                .try_into()
                .map_err(|_| EnrollmentWalletError::Configuration)?,
            mldsa: site.root_keys.mldsa,
            x25519: site
                .root_keys
                .x25519
                .try_into()
                .map_err(|_| EnrollmentWalletError::Configuration)?,
            mlkem: site.root_keys.mlkem,
        };
        root_keys
            .thumbprint()
            .map_err(|_| EnrollmentWalletError::Configuration)?;
        let status_key = VerifyingKey::from_bytes(&root_keys.ed25519)
            .map_err(|_| EnrollmentWalletError::Configuration)?;
        let history_id = site
            .status_history_id
            .try_into()
            .map_err(|_| EnrollmentWalletError::Configuration)?;
        let history_id =
            StatusHistoryId::new(history_id).map_err(|_| EnrollmentWalletError::Configuration)?;
        let history = StatusHistory::open_existing(
            &state_directory.join("status-history.sqlite"),
            history_id,
            [(issuer.clone(), status_key)].into(),
        )
        .map_err(|_| EnrollmentWalletError::History)?;
        let checkpoint_history = Arc::new(
            CheckpointHistory::open_existing(
                &state_directory.join("checkpoint.sqlite"),
                pin.clone(),
            )
            .map_err(|_| EnrollmentWalletError::History)?,
        );
        let clock: Arc<dyn Clock> = Arc::new(RegressionCheckedClock::new(clock));
        let time = DecisionTime::new(clock.clone());
        let now = time.now_ms().map_err(|_| EnrollmentWalletError::Clock)?;
        let status_floor = history
            .observation_time_floor()
            .map_err(|_| EnrollmentWalletError::History)?;
        let checkpoint_floor = checkpoint_history
            .current()
            .map_err(|_| EnrollmentWalletError::History)?
            .observed_at;
        if now < status_floor || now / 1_000 < checkpoint_floor {
            return Err(EnrollmentWalletError::Clock);
        }
        let status = Arc::new(
            HttpsStatusProvider::new_with_tls_root(
                &snapshot.buckets,
                history,
                clock.clone(),
                tls_root(&site.status_tls_root_der)?,
            )
            .map_err(|_| EnrollmentWalletError::Configuration)?,
        );
        let log_id = LogId(snapshot.log_id);
        let checkpoints = CheckpointTileSource::new_with_tls_root(
            &site.log_tiles_url,
            pin,
            checkpoint_history,
            tls_root(&site.log_tls_root_der)?,
        )
        .map_err(|_| EnrollmentWalletError::Configuration)?;
        let trusted_root = TrustedRoot {
            site: issuer.clone(),
            root_pubkeys: root_keys,
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| EnrollmentWalletError::IssuerConnection)?;
        Ok(Self {
            context: Arc::new(()),
            issuer,
            wallet,
            status,
            status_max_age_ms,
            checkpoints,
            trusted_root,
            log_id,
            audience,
            scope,
            clock,
            runtime,
        })
    }
}

fn tls_root(der: &[u8]) -> Result<reqwest::Certificate, EnrollmentWalletError> {
    if der.is_empty() || der.len() > MAX_TLS_ROOT_BYTES {
        return Err(EnrollmentWalletError::Configuration);
    }
    reqwest::Certificate::from_der(der).map_err(|_| EnrollmentWalletError::Configuration)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use prudent_admission::verifier::{SnapshotBucket, ADMISSION_SNAPSHOT_VERSION};
    use prudent_core::{
        clock::FixedClock,
        codec::{cose_sign1::Ed25519Envelope, CosePurpose},
        status_list::StatusListBucket,
    };
    use std::io::Write as _;

    const NOW: u64 = 1_750_000_000_000;
    const STATUS_ID: [u8; 32] = [0xc3; 32];
    const ISSUER: &str = "did:web:issuer.example";
    const LOG: &str = "log.example/pilot";

    fn site() -> (EnrollmentSite, PinnedContentLog, Vec<u8>) {
        let issuer_signer = EnrollmentSigner::new(vec![0xc1; 32]).expect("issuer key");
        let log_signer = EnrollmentSigner::new(vec![0xc2; 32]).expect("log key");
        let name = signed_note::KeyName::new(LOG.to_owned()).expect("log name");
        let verifier_key = signed_note::new_encoded_ed25519_verifier_key(
            &name,
            &log_signer.keys.ed25519.verifying_key(),
        );
        let signer = signed_note::Ed25519NoteSigner::new(name, log_signer.keys.ed25519.clone());
        let pin = PinnedContentLog::new(LOG.into(), verifier_key.clone()).expect("valid log pin");
        let mut payload = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        payload.write_all(&[0]).expect("mask bits");
        let status = StatusListBucket {
            bucket: 0,
            bucket_url: "https://issuer.example/status/0.cbor".into(),
            issuer_did: DidUri::new(ISSUER).expect("issuer DID"),
            size: 8,
            frozen: false,
            issued_at: NOW,
            valid_until: NOW + 60_000,
            generation: 0,
            bitstring: payload.finish().expect("compressed mask"),
        };
        let signed_status = Ed25519Envelope::sign(
            status.encode_payload(),
            CosePurpose::StatusBucket,
            &issuer_signer.keys.ed25519,
        )
        .expect("catalogue signature");
        let catalogue = AdmissionSnapshot {
            version: ADMISSION_SNAPSHOT_VERSION,
            log_id: pin.id().0,
            captured_at_ms: NOW,
            buckets: vec![SnapshotBucket {
                url: status.bucket_url,
                envelope_bytes: signed_status.encode().expect("encoded signed catalogue"),
            }],
        };
        let note_body = format!("{LOG}\n1\n{}\n", STANDARD.encode([0xc4; 32]));
        let mut note = signed_note::Note::new(note_body.as_bytes(), &[]).expect("checkpoint note");
        note.add_sigs(&[&signer]).expect("checkpoint signature");
        let tls_root = rcgen::generate_simple_self_signed(vec!["issuer.example".into()])
            .expect("fixture TLS root");
        let site = EnrollmentSite {
            issuer_did: ISSUER.into(),
            issuer_url: "https://issuer.example/enroll/".into(),
            deployment_id: vec![0x21; 32],
            issuer_tls_root_der: tls_root.cert.der().to_vec(),
            root_keys: issuer_signer.public_keys(),
            required_capability: "mesh.peer".into(),
            status_catalogue: catalogue.encode(),
            status_tls_root_der: tls_root.cert.der().to_vec(),
            status_history_id: STATUS_ID.to_vec(),
            status_max_age_ms: MAX_BUCKET_VALIDITY_MS,
            log_origin: LOG.into(),
            log_verifier_key: verifier_key,
            log_tiles_url: "https://log.example/pilot/".into(),
            log_tls_root_der: tls_root.cert.der().to_vec(),
        };
        (site, pin, note.to_bytes())
    }

    #[test]
    fn wallet_opens_only_with_approved_durable_floors() {
        let directory = tempfile::tempdir().expect("app state directory");
        let (unprovisioned, pin, note) = site();
        let open = |site, now| {
            EnrollmentWallet::open_with_clock(
                site,
                directory.path(),
                Arc::new(FixedClock::new(now)),
            )
        };
        assert!(matches!(
            open(unprovisioned, NOW),
            Err(EnrollmentWalletError::History)
        ));
        for age in [0, MAX_BUCKET_VALIDITY_MS + 1] {
            let mut invalid = site().0;
            invalid.status_max_age_ms = age;
            assert!(matches!(
                open(invalid, NOW),
                Err(EnrollmentWalletError::Configuration)
            ));
        }
        let (mut zero_audience, _, _) = site();
        zero_audience.deployment_id.fill(0);
        assert!(matches!(
            open(zero_audience, NOW),
            Err(EnrollmentWalletError::Configuration)
        ));
        assert_eq!(directory.path().read_dir().expect("state files").count(), 0);
        StatusHistory::initialize(
            &directory.path().join("status-history.sqlite"),
            StatusHistoryId::new(STATUS_ID).expect("status history ID"),
        )
        .expect("provision status history");
        CheckpointHistory::initialize(
            &directory.path().join("checkpoint.sqlite"),
            &pin,
            &note,
            NOW / 1_000,
        )
        .expect("provision checkpoint history");
        let mut wrong_issuer = site().0;
        wrong_issuer.issuer_did = "did:web:other.example".into();
        assert!(matches!(
            open(wrong_issuer, NOW),
            Err(EnrollmentWalletError::Configuration)
        ));
        let mut wrong_history = site().0;
        wrong_history.status_history_id[0] ^= 1;
        assert!(matches!(
            open(wrong_history, NOW),
            Err(EnrollmentWalletError::History)
        ));
        assert!(matches!(
            open(site().0, NOW - 1),
            Err(EnrollmentWalletError::Clock)
        ));
        open(site().0, NOW).expect("open pinned Site wallet");
    }
}

#[cfg(test)]
#[path = "wallet_test.rs"]
mod live_test;
