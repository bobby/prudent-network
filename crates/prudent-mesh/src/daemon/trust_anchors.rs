//! Daemon-side trust-anchor loaders (3-D.3c.0b onward).
//!
//! `prudent-meshd` reads three trust-relevant artifacts at startup
//! per ADR-0068 §4:
//!
//! 1. Site root pubkey envelope (`cfg.site_root_pubkey_path`,
//!    CBOR per ADR-0071) — handled by [`load_site_root_pubkey`]
//!    here.
//! 2. Signed bootstrap list (`cfg.bootstrap_list_path`, CBOR per
//!    ADR-0064) — handled by `run_daemon` directly (already wired
//!    in Wave C; the `network_gid` extraction lives there too).
//! 3. Member VC(s) (`cfg.member_vc_paths`, CBOR per ADR-0059) —
//!    handled by `load_member_vc` (lands in 3-D.3c.0c).
//!
//! All three loads are fatal-on-failure at daemon startup per
//! ADR-0068 §4: "if any are missing or fail signature verification,
//! the daemon refuses to start with a discriminated error pointing
//! at the failed path." That posture also drives the
//! `handle_sighup_reload` upgrade from a metadata-only probe to a
//! full decode — operators get the same hard rejection at SIGHUP
//! time that they would on a fresh restart, before they discover
//! the breakage by restarting.

#![cfg(all(unix, not(madsim)))]

use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

#[cfg(feature = "admission-trust")]
use std::{collections::HashMap, sync::Arc};

#[cfg(feature = "admission-trust")]
use crate::trust::VcPresentation;
#[cfg(feature = "admission-trust")]
use prudent_core::identity::PubkeyThumbprint;

use prudent_core::credentials::MAX_PRESENTED_CREDENTIAL_BYTES;
use prudent_core::transparency::{BundleError, LoggedEnvelope44};

use crate::trust::{SiteRootPubkey, TrustMode};

#[cfg(feature = "admission-trust")]
use prudent_core::clock::DecisionTimeError;
use prudent_core::clock::{DecisionTime, DecisionTimeSource};

use super::config::{CheckpointHistoryConfig, StatusHistoryConfig, StatusSourceKind};
use super::DaemonError;

pub(crate) struct StartupTrust {
    pub(crate) mode: TrustMode,
    #[cfg(feature = "admission-trust")]
    pub(crate) status_provider: Option<Arc<dyn prudent_admission::verifier::StatusBucketProvider>>,
    #[cfg(feature = "admission-trust")]
    pub(crate) checkpoint_refresh: Option<(
        prudent_admission::transparency::CheckpointTileSource,
        std::time::Duration,
    )>,
    #[cfg(feature = "admission-trust")]
    pub(crate) status_refresh: Option<Arc<prudent_admission::verifier::HttpsStatusProvider>>,
}

/// L7 cap on an on-disk receipted member credential.
pub const MAX_MEMBER_VC_BYTES: usize = MAX_PRESENTED_CREDENTIAL_BYTES;

/// Read + decode the [`SiteRootPubkey`] at `path`. Wraps
/// [`SiteRootPubkey::load_from_file`] into the daemon's
/// path-bearing error type so journald entries point at the offending
/// file when the operator typos a config path.
///
/// Synchronous — the file is bounded at < 8 KiB
/// ([`crate::trust::MAX_SITE_ROOT_PUBKEY_BYTES`]) so the blocking
/// window is negligible. Callers inside an async runtime that want
/// to be strict about no-blocking-IO-in-async (the
/// `handle_sighup_reload` discipline) wrap in
/// `tokio::task::spawn_blocking`.
pub fn load_site_root_pubkey(path: &Path) -> Result<SiteRootPubkey, DaemonError> {
    SiteRootPubkey::load_from_file(path).map_err(|source| DaemonError::SiteRootLoad {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(feature = "admission-trust")]
struct LoadedLineage {
    store: Arc<std::sync::Mutex<prudent_admission::verifier::root_lineage::SiteRootLineage>>,
    floor: prudent_admission::verifier::root_lineage::SiteRootLineageFloor,
}

pub(crate) struct SiteAuthority {
    pub(crate) root: SiteRootPubkey,
    #[cfg(feature = "admission-trust")]
    lineage: Option<LoadedLineage>,
}

impl SiteAuthority {
    fn pinned(root: SiteRootPubkey) -> Self {
        Self {
            root,
            #[cfg(feature = "admission-trust")]
            lineage: None,
        }
    }
}

#[cfg(feature = "admission-trust")]
fn lineage_inputs(
    cfg: &super::DaemonConfig,
    genesis_root: SiteRootPubkey,
    config: &super::config::SiteRootLineageConfig,
) -> Result<
    (
        prudent_admission::verifier::root_transition::SiteRootTransitionState,
        prudent_admission::verifier::root_lineage::SiteRootLineageFloor,
    ),
    DaemonError,
> {
    use prudent_admission::verifier::{
        root_lineage::SiteRootLineageFloor,
        root_transition::{SiteRootRecoveryPolicy, SiteRootTransitionState},
    };
    let checkpoint = cfg
        .checkpoint_history
        .as_ref()
        .ok_or(super::config::ConfigError::MissingCheckpointHistory)?;
    let keys = config
        .recovery_key_paths
        .iter()
        .map(|path| load_site_root_pubkey(path).map(|root| root.root_keyset))
        .collect::<Result<_, _>>()?;
    let recovery =
        SiteRootRecoveryPolicy::new(config.recovery_threshold, keys).map_err(|source| {
            DaemonError::SiteRootLineage {
                path: config.path.clone(),
                source: Box::new(source.into()),
            }
        })?;
    Ok((
        SiteRootTransitionState {
            issuer: genesis_root.site_did,
            root: genesis_root.root_keyset,
            scope: config.scope,
            epoch: config.genesis_epoch,
            event_id: config.genesis_event,
            recovery,
            log: checkpoint.pin()?.id(),
        },
        SiteRootLineageFloor {
            epoch: config.active_epoch,
            event_id: config.active_event,
            time_floor_ms: config.time_floor_ms,
            conflicting_event: None,
        },
    ))
}

pub(crate) fn load_site_authority(
    cfg: &super::DaemonConfig,
    time: &DecisionTime,
) -> Result<SiteAuthority, DaemonError> {
    load_site_authority_at(cfg, Some(time))
}

/// Use the independently pinned retained authority to read denials without a live clock.
#[cfg(feature = "nebula-enrollment")]
pub(super) fn load_site_authority_for_retained_denials(
    cfg: &super::DaemonConfig,
) -> Result<SiteAuthority, DaemonError> {
    load_site_authority_at(cfg, None)
}

fn load_site_authority_at(
    cfg: &super::DaemonConfig,
    time: Option<&DecisionTime>,
) -> Result<SiteAuthority, DaemonError> {
    let genesis = load_site_root_pubkey(&cfg.site_root_pubkey_path)?;
    #[cfg(feature = "admission-trust")]
    if let Some(config) = &cfg.site_root_lineage {
        use prudent_admission::verifier::root_lineage::{SiteRootLineage, SiteRootLineageError};
        let (genesis, floor) = lineage_inputs(cfg, genesis, config)?;
        let map_error = |source| DaemonError::SiteRootLineage {
            path: config.path.clone(),
            source: Box::new(source),
        };
        let mut store =
            SiteRootLineage::open_existing(&config.path, genesis, &floor).map_err(map_error)?;
        let active = store.active_state(&floor).map_err(map_error)?;
        if let Some(time) = time {
            if time.interval()?.earliest_ms() < floor.time_floor_ms {
                return Err(map_error(SiteRootLineageError::ClockRollback));
            }
        }
        return Ok(SiteAuthority {
            root: SiteRootPubkey::new(active.issuer, active.root),
            lineage: Some(LoadedLineage {
                store: Arc::new(std::sync::Mutex::new(store)),
                floor,
            }),
        });
    }
    let _ = time;
    Ok(SiteAuthority::pinned(genesis))
}

/// Provision the configured genesis. Normal startup only opens existing state.
#[cfg(feature = "admission-trust")]
pub fn initialize_site_root_lineage(cfg: &super::DaemonConfig) -> Result<(), DaemonError> {
    use prudent_admission::verifier::root_lineage::{SiteRootLineage, SiteRootLineageError};

    let config = cfg
        .site_root_lineage
        .as_ref()
        .ok_or(super::config::ConfigError::MissingSiteRootLineage)?;
    let genesis_root = load_site_root_pubkey(&cfg.site_root_pubkey_path)?;
    let (genesis, floor) = lineage_inputs(cfg, genesis_root, config)?;
    let map_error = |source| DaemonError::SiteRootLineage {
        path: config.path.clone(),
        source: Box::new(source),
    };
    if floor.epoch != genesis.epoch
        || floor.event_id != genesis.event_id
        || floor.time_floor_ms != 0
    {
        return Err(map_error(SiteRootLineageError::Continuity));
    }
    SiteRootLineage::initialize(&config.path, &genesis).map_err(map_error)
}

/// Commit a verified proof to the configured lineage and return its new floor.
/// The caller must retain the result independently before activating the new root.
#[cfg(feature = "admission-trust")]
pub fn apply_site_root_transition(
    cfg: &super::DaemonConfig,
    proof_path: &Path,
    time: DecisionTime,
) -> Result<prudent_admission::verifier::root_lineage::SiteRootLineageFloor, DaemonError> {
    use prudent_admission::verifier::root_lineage::{SiteRootLineageCommit, SiteRootLineageError};
    use prudent_core::credentials::MAX_SITE_ROOT_TRANSITION_BUNDLE_BYTES;

    let config = cfg
        .site_root_lineage
        .as_ref()
        .ok_or(super::config::ConfigError::MissingSiteRootLineage)?;
    let checkpoint = super::checkpoint::configured_history(cfg)?;
    let checkpoints = super::checkpoint::open(checkpoint)?;
    let authority = load_site_authority(cfg, &time)?;
    let lineage = authority
        .lineage
        .ok_or(super::config::ConfigError::MissingSiteRootLineage)?;
    let io_error = |source| DaemonError::SiteRootProofIo {
        path: proof_path.to_path_buf(),
        source,
    };
    let mut bytes = Vec::new();
    File::open(proof_path)
        .map_err(io_error)?
        .take(MAX_SITE_ROOT_TRANSITION_BUNDLE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(io_error)?;
    let map_error = |source| DaemonError::SiteRootLineage {
        path: config.path.clone(),
        source: Box::new(source),
    };
    let mut store = lineage
        .store
        .lock()
        .map_err(|_| map_error(SiteRootLineageError::Format("lineage lock unavailable")))?;
    let outcome = store
        .verify_and_commit_bundle(&bytes, &checkpoints, time)
        .map_err(map_error)?;
    let floor = store.floor().map_err(map_error)?;
    if outcome == SiteRootLineageCommit::Quarantined || floor.conflicting_event.is_some() {
        return Err(map_error(SiteRootLineageError::Quarantined));
    }
    Ok(floor)
}

/// Validate-only variant: load + decode + discard. Used by
/// `handle_sighup_reload` to surface a corrupted file as a `warn!`
/// without disturbing the running runtime's already-loaded copy.
pub fn validate_site_root_pubkey(path: &Path) -> Result<(), DaemonError> {
    load_site_root_pubkey(path).map(|_| ())
}

// ---- Member VC loaders (3-D.3c.0c) ---------------------------------------

/// Discriminated reasons a Member VC file on disk can fail to load.
#[derive(Debug, thiserror::Error)]
pub enum MemberVcError {
    /// File I/O failure.
    #[error("read member_vc file: {0}")]
    Io(#[from] std::io::Error),
    /// File body exceeded [`MAX_MEMBER_VC_BYTES`] before the codec
    /// layer ran. Surfaced explicitly so the operator's journald
    /// entry distinguishes "your file is huge" from "your file is
    /// malformed CBOR".
    #[error("body size {got} exceeds cap {max}", max = MAX_MEMBER_VC_BYTES)]
    TooLarge { got: usize },
    /// The receipted credential failed strict structural decoding.
    #[error("logged member VC decode: {0}")]
    Envelope(#[from] BundleError),
}

/// Read and structurally decode the same receipted VC that admission peers
/// expect. Signature, identity, status and inclusion checks belong to the
/// admission verifier.
pub fn load_member_vc(path: &Path) -> Result<LoggedEnvelope44, DaemonError> {
    let with_path = |source| DaemonError::MemberVcLoad {
        path: path.to_path_buf(),
        source,
    };
    let file = File::open(path).map_err(|source| with_path(MemberVcError::Io(source)))?;
    let mut bytes = Vec::new();
    file.take(MAX_MEMBER_VC_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| with_path(MemberVcError::Io(source)))?;
    if bytes.len() > MAX_MEMBER_VC_BYTES {
        return Err(DaemonError::MemberVcLoad {
            path: path.to_path_buf(),
            source: MemberVcError::TooLarge { got: bytes.len() },
        });
    }
    LoggedEnvelope44::decode(&bytes).map_err(|source| with_path(MemberVcError::Envelope(source)))
}

/// Load each logged member credential in configuration order.
pub fn load_member_vcs(paths: &[PathBuf]) -> Result<Vec<LoggedEnvelope44>, DaemonError> {
    paths.iter().map(|p| load_member_vc(p)).collect()
}

/// Validate-only variant: load + decode + discard. Used by
/// `handle_sighup_reload` to surface per-VC file corruption as
/// a `warn!` without disturbing the running runtime's already-
/// loaded copies.
pub fn validate_member_vc(path: &Path) -> Result<(), DaemonError> {
    load_member_vc(path).map(|_| ())
}

/// Load-time errors for locally provisioned recipient evidence.
#[cfg(feature = "admission-trust")]
#[derive(Debug, thiserror::Error)]
pub enum CredentialPresentationError {
    #[error("read presentation: {0}")]
    Io(#[from] std::io::Error),
    #[error("presentation exceeds the trust path or federation Group count cap")]
    TooManyEntries,
    #[error("presentation exceeds the per-file or aggregate byte limit")]
    TooLarge,
    #[error(transparent)]
    Codec(#[from] crate::trust::TrustError),
    #[error(transparent)]
    Envelope(#[from] BundleError),
    #[error(transparent)]
    Claim(#[from] prudent_core::credentials::CredentialError),
    #[error("presentation uses a different signed member credential")]
    MemberMismatch,
    #[error("presentation trust path is discontinuous or does not end at the member issuer")]
    PathMismatch,
    #[error("the presentation mixes receipts from different logs")]
    LogMismatch,
}

#[cfg(feature = "admission-trust")]
pub(super) fn load_recipient_presentations(
    paths: &HashMap<PubkeyThumbprint, PathBuf>,
    member: &LoggedEnvelope44,
) -> Result<HashMap<PubkeyThumbprint, VcPresentation>, DaemonError> {
    use crate::trust::vc_present::MAX_VC_PRESENTATION_BYTES;

    // The TOML decoder bounds the entry count. This separate cap limits
    // the retained bytes across provisioned presentations.
    const MAX_RECIPIENT_PRESENTATION_BYTES: usize = 16 * 1024 * 1024;
    let mut remaining = MAX_RECIPIENT_PRESENTATION_BYTES;
    let mut presentations = HashMap::with_capacity(paths.len());
    if paths.is_empty() {
        return Ok(presentations);
    }
    let signed_member = member
        .envelope
        .encode()
        .map_err(|error| DaemonError::MemberVcEncode(error.into()))?;
    for (&recipient, path) in paths {
        let limit = remaining.min(MAX_VC_PRESENTATION_BYTES);
        let (presentation, size) = load_recipient_presentation(path, limit, &signed_member)
            .map_err(|source| DaemonError::CredentialPresentationLoad {
                path: path.clone(),
                source,
            })?;
        remaining -= size;
        presentations.insert(recipient, presentation);
    }
    Ok(presentations)
}

#[cfg(feature = "admission-trust")]
fn load_recipient_presentation(
    path: &Path,
    limit: usize,
    signed_member: &[u8],
) -> Result<(VcPresentation, usize), CredentialPresentationError> {
    let bytes = read_presentation_bytes(path, limit)?;
    let presentation = VcPresentation::decode(&bytes)?;
    let member = LoggedEnvelope44::decode(&presentation.vc_cbor)?;
    if member.envelope.encode().map_err(BundleError::from)? != signed_member {
        return Err(CredentialPresentationError::MemberMismatch);
    }
    validate_presentation_evidence(&presentation, &member)?;
    Ok((presentation, bytes.len()))
}

#[cfg(feature = "admission-trust")]
fn read_presentation_bytes(
    path: &Path,
    limit: usize,
) -> Result<Vec<u8>, CredentialPresentationError> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(CredentialPresentationError::TooLarge);
    }
    Ok(bytes)
}

#[cfg(feature = "admission-trust")]
fn validate_presentation_evidence(
    presentation: &VcPresentation,
    member: &LoggedEnvelope44,
) -> Result<(), CredentialPresentationError> {
    use prudent_core::credentials::{FederationGroup, MemberVC, XSiteTC};

    let claim = MemberVC::decode_from_envelope(&member.envelope)?;
    let log_id = member.receipt.inclusion.log_id;
    let mut previous_subject = None;
    for entry in &presentation.chain_cbor {
        let link = LoggedEnvelope44::decode(entry)?;
        if link.receipt.inclusion.log_id != log_id {
            return Err(CredentialPresentationError::LogMismatch);
        }
        let tc = XSiteTC::decode_from_envelope(&link.envelope)?;
        if previous_subject.is_some_and(|subject| subject != tc.issuer) {
            return Err(CredentialPresentationError::PathMismatch);
        }
        previous_subject = Some(tc.subject);
    }
    if previous_subject.is_some_and(|subject| subject != claim.issuer) {
        return Err(CredentialPresentationError::PathMismatch);
    }
    for entry in &presentation.federation_groups_cbor {
        let group = LoggedEnvelope44::decode(entry)?;
        if group.receipt.inclusion.log_id != log_id {
            return Err(CredentialPresentationError::LogMismatch);
        }
        FederationGroup::decode_from_envelope(&group.envelope)?;
    }
    Ok(())
}

/// Build a canonical on-disk presentation from existing logged bundles.
/// This checks the file and evidence shape. The receiving peer authorizes it.
#[cfg(feature = "admission-trust")]
pub fn build_credential_presentation(
    member_path: &Path,
    chain_paths: &[PathBuf],
    group_paths: &[PathBuf],
) -> Result<Vec<u8>, DaemonError> {
    use crate::trust::vc_present::MAX_VC_PRESENTATION_BYTES;
    use prudent_admission::verifier::chain::MAX_CHAIN_HOPS;
    use prudent_core::credentials::MAX_PRESENTED_GROUPS;

    let assemble_error = |source| DaemonError::CredentialPresentationLoad {
        path: member_path.to_path_buf(),
        source,
    };
    if chain_paths.len() > MAX_CHAIN_HOPS || group_paths.len() > MAX_PRESENTED_GROUPS {
        return Err(assemble_error(CredentialPresentationError::TooManyEntries));
    }

    let member = load_member_vc(member_path)?;
    let vc_cbor = member.encode().map_err(DaemonError::MemberVcEncode)?;
    let mut remaining = MAX_VC_PRESENTATION_BYTES
        .checked_sub(vc_cbor.len())
        .ok_or_else(|| assemble_error(CredentialPresentationError::TooLarge))?;
    let mut load_entries = |paths: &[PathBuf]| {
        paths
            .iter()
            .map(|path| {
                let entry = read_presentation_bytes(path, remaining.min(MAX_MEMBER_VC_BYTES))
                    .map_err(|source| DaemonError::CredentialPresentationLoad {
                        path: path.clone(),
                        source,
                    })?;
                remaining -= entry.len();
                Ok(entry)
            })
            .collect::<Result<Vec<_>, DaemonError>>()
    };
    let presentation = VcPresentation {
        vc_cbor,
        chain_cbor: load_entries(chain_paths)?,
        federation_groups_cbor: load_entries(group_paths)?,
    };
    validate_presentation_evidence(&presentation, &member).map_err(assemble_error)?;
    presentation
        .encode()
        .map_err(|error| assemble_error(error.into()))
}

// ---- Admission Verifier construction (3-D.3c.1) --------------------------

/// Open existing history with local and explicitly configured publisher pins.
/// Missing or invalid state fails closed; this function never initializes it.
#[cfg(feature = "admission-trust")]
pub fn open_status_history(
    site_root: &SiteRootPubkey,
    config: Option<&super::config::StatusHistoryConfig>,
) -> Result<prudent_admission::verifier::StatusHistory, DaemonError> {
    let config = config.ok_or(super::config::ConfigError::MissingStatusHistory)?;
    config.validate()?;
    let mut pins =
        crate::trust::admission_snapshot::pinned_site_key(site_root).map_err(|source| {
            DaemonError::AdmissionSnapshotLoad {
                path: config.path.clone(),
                source,
            }
        })?;
    for path in &config.issuer_key_paths {
        let issuer = load_site_root_pubkey(path)?;
        let key =
            crate::trust::admission_snapshot::status_verifying_key(&issuer).map_err(|source| {
                DaemonError::AdmissionSnapshotLoad {
                    path: path.clone(),
                    source,
                }
            })?;
        if pins.insert(issuer.site_did.clone(), key).is_some() {
            return Err(DaemonError::DuplicateStatusIssuer {
                path: path.clone(),
                issuer: issuer.site_did,
            });
        }
    }
    let id = config
        .id
        .parse()
        .map_err(|e: prudent_admission::verifier::StatusHistoryError| {
            DaemonError::StatusHistory {
                path: config.path.clone(),
                source: Box::new(e.into()),
            }
        })?;
    prudent_admission::verifier::StatusHistory::open_existing(&config.path, id, pins).map_err(
        |source| DaemonError::StatusHistory {
            path: config.path.clone(),
            source: Box::new(source),
        },
    )
}

/// Fingerprint the exact authenticated status state with the configured issuer pins.
#[cfg(feature = "admission-trust")]
pub fn status_history_fingerprint(cfg: &super::DaemonConfig) -> Result<[u8; 32], DaemonError> {
    with_configured_status_history(cfg, |history| history.durable_fingerprint())
}

/// Read operator metadata for one retained bucket using the configured issuer pins.
#[cfg(feature = "admission-trust")]
pub fn retained_status_summary(
    cfg: &super::DaemonConfig,
    issuer: &prudent_core::credentials::DidUri,
    reference: &prudent_core::credentials::StatusListRef,
) -> Result<Option<prudent_admission::verifier::RetainedStatusSummary>, DaemonError> {
    with_configured_status_history(cfg, |history| history.retained_summary(issuer, reference))
}

#[cfg(feature = "admission-trust")]
fn with_configured_status_history<T>(
    cfg: &super::DaemonConfig,
    read: impl FnOnce(
        &prudent_admission::verifier::StatusHistory,
    ) -> Result<T, prudent_admission::verifier::StatusError>,
) -> Result<T, DaemonError> {
    let config = cfg
        .status_history
        .as_ref()
        .ok_or(super::config::ConfigError::MissingStatusHistory)?;
    let authority = load_site_authority_at(cfg, None)?;
    let history = open_status_history(&authority.root, Some(config))?;
    read(&history).map_err(|source| DaemonError::StatusHistory {
        path: config.path.clone(),
        source: Box::new(source),
    })
}

/// Exact admission state independently retained for one supervised restore.
pub struct ExpectedHistoryFingerprints {
    pub status: [u8; 32],
    pub checkpoint: [u8; 32],
}

/// Build and validate one status provider for admission and session polling.
#[cfg(feature = "admission-trust")]
fn build_admission(
    authority: &SiteAuthority,
    snapshot_path: Option<&Path>,
    status_history: Option<&StatusHistoryConfig>,
    checkpoint_history: Option<&CheckpointHistoryConfig>,
    time: DecisionTime,
    https: Option<DecisionTimeSource>,
    expected: Option<ExpectedHistoryFingerprints>,
) -> Result<StartupTrust, DaemonError> {
    use prudent_admission::{
        transparency::{LogId, STHCache},
        verifier::{HttpsStatusProvider, StatusBucketProvider, Verifier},
    };
    let site_root = &authority.root;
    let Some(path) = snapshot_path else {
        if expected.is_some() {
            return Err(DaemonError::HistoryRestoreWithoutAdmissionSnapshot);
        }
        if https.is_some() {
            return Err(super::config::ConfigError::HttpsStatusNeedsAdmissionSnapshot.into());
        }
        return Ok(StartupTrust {
            mode: admission_mode(build_stub_verifier(site_root)),
            status_provider: None,
            checkpoint_refresh: None,
            status_refresh: None,
        });
    };
    let snapshot = load_admission_snapshot(path)?;
    let status_config = status_history.ok_or(super::config::ConfigError::MissingStatusHistory)?;
    let history = open_status_history(site_root, Some(status_config))?;
    let status_floor =
        history
            .observation_time_floor()
            .map_err(|source| DaemonError::StatusHistory {
                path: status_config.path.clone(),
                source: Box::new(source),
            })?;
    let checkpoint_config =
        checkpoint_history.ok_or(super::config::ConfigError::MissingCheckpointHistory)?;
    super::checkpoint::check_log(checkpoint_config, snapshot.log_id)?;
    let checkpoints = Arc::new(super::checkpoint::open(checkpoint_config)?);
    if let Some(expected) = expected {
        let status =
            history
                .durable_fingerprint()
                .map_err(|source| DaemonError::StatusHistory {
                    path: status_config.path.clone(),
                    source: Box::new(source),
                })?;
        if status != expected.status {
            return Err(DaemonError::StatusHistoryFingerprintMismatch);
        }
        let checkpoint =
            checkpoints
                .durable_fingerprint()
                .map_err(|source| DaemonError::CheckpointHistory {
                    path: checkpoint_config.path.clone(),
                    source: Box::new(source),
                })?;
        if checkpoint != expected.checkpoint {
            return Err(DaemonError::CheckpointHistoryFingerprintMismatch);
        }
    }
    let checkpoint_floor = checkpoints
        .current()
        .map_err(|source| DaemonError::CheckpointHistory {
            path: checkpoint_config.path.clone(),
            source: Box::new(source),
        })?
        .observed_at;
    let interval = time.interval()?;
    let now_ms = interval.earliest_ms();
    if now_ms / 1_000 < checkpoint_floor {
        return Err(DaemonError::CheckpointObservationInFuture);
    }
    if now_ms < status_floor {
        return Err(DecisionTimeError::Regression {
            now: now_ms,
            last: status_floor,
        }
        .into());
    }
    let checkpoint_refresh = checkpoint_config
        .refresh_url
        .as_deref()
        .map(|url| {
            super::checkpoint::tile_source_with_history(checkpoint_config, url, checkpoints.clone())
                .map(|source| (source, checkpoint_config.refresh_interval()))
        })
        .transpose()?;
    let (provider, status_refresh): (Arc<dyn StatusBucketProvider>, _) = match https {
        Some(clock) => {
            let source = Arc::new(
                HttpsStatusProvider::with_time_source(&snapshot.buckets, history, clock).map_err(
                    |source| DaemonError::HttpsStatus {
                        source: Box::new(source),
                    },
                )?,
            );
            // A cold boot may lack connectivity. Missing observations deny admission.
            (source.clone(), Some(source))
        }
        None => {
            let snapshot_error = |source| DaemonError::AdmissionSnapshotLoad {
                path: path.to_path_buf(),
                source,
            };
            let provider =
                crate::trust::admission_snapshot::build_file_status_provider(path, history)
                    .map_err(snapshot_error)?;
            snapshot
                .validate_status_seeds_at_interval(provider.as_ref(), interval)
                .map_err(snapshot_error)?;
            (provider, None)
        }
    };
    let verifier = match &authority.lineage {
        Some(lineage) => Verifier::from_site_root_lineage(
            lineage.store.clone(),
            lineage.floor.clone(),
            provider.clone(),
            checkpoints as Arc<dyn STHCache>,
        )
        .map_err(|source| DaemonError::RootAdmission(Box::new(source)))?,
        None => Verifier::new(
            vec![site_root.to_trusted_root()],
            provider.clone(),
            checkpoints,
            LogId(snapshot.log_id),
        ),
    };
    time.interval()?;
    Ok(StartupTrust {
        mode: admission_mode(Arc::new(verifier)),
        status_provider: Some(provider),
        checkpoint_refresh,
        status_refresh,
    })
}

#[cfg(feature = "admission-trust")]
fn admission_mode(verifier: Arc<prudent_admission::verifier::Verifier>) -> TrustMode {
    TrustMode::AdmissionGated {
        verifier,
        required_scope: prudent_core::capability::Scope::admission("mesh.peer")
            .expect("mesh.peer is a valid admission scope"),
    }
}

/// Load + decode the seeded [`AdmissionSnapshot`](crate::trust::AdmissionSnapshot)
/// at `path`, wrapping any failure in the path-bearing
/// [`DaemonError::AdmissionSnapshotLoad`] for journald visibility. Bounded
/// I/O (≤ [`crate::trust::MAX_ADMISSION_SNAPSHOT_BYTES`]).
#[cfg(feature = "admission-trust")]
pub fn load_admission_snapshot(
    path: &Path,
) -> Result<crate::trust::AdmissionSnapshot, DaemonError> {
    crate::trust::AdmissionSnapshot::load_from_file(path).map_err(|source| {
        DaemonError::AdmissionSnapshotLoad {
            path: path.to_path_buf(),
            source,
        }
    })
}

/// The historical fail-closed stub: a real `Verifier` seeded with an empty
/// status provider, an empty STH cache, and an all-zero `LogId`. It admits
/// nothing (fails at the status-list / Rekor step on every credential). Used
/// when no `admission_snapshot_path` is configured. See ADR-0080 for why
/// this is retained (backward-compatible TOFU-adjacent boots) rather than
/// made a hard error.
#[cfg(feature = "admission-trust")]
fn build_stub_verifier(
    site_root: &SiteRootPubkey,
) -> std::sync::Arc<prudent_admission::verifier::Verifier> {
    use prudent_admission::transparency::{LogId, MemorySTHCache, STHCache};
    use prudent_admission::verifier::{InMemoryStatusProvider, StatusBucketProvider, Verifier};
    use std::sync::Arc;

    tracing::warn!(
        site_did = %site_root.site_did.as_str(),
        "build_admission: no admission_snapshot_path configured — \
         verifier uses the fail-closed stub (empty status/STH + all-zero LogId) \
         and will admit NOBODY. Seed cfg.admission_snapshot_path (ADR-0080) to \
         enable admission."
    );

    let trusted_roots = vec![site_root.to_trusted_root()];
    let status_provider: Arc<dyn StatusBucketProvider> = Arc::new(InMemoryStatusProvider::new());
    let sth_cache: Arc<dyn STHCache> = Arc::new(MemorySTHCache::new());
    Arc::new(Verifier::new(
        trusted_roots,
        status_provider,
        sth_cache,
        LogId::new([0u8; 32]),
    ))
}

// ---- TrustMode selection (3-D.3c.2) -------------------------------------

/// Build the startup trust state on the blocking I/O pool.
pub(crate) async fn build_trust_mode_async(
    authority: SiteAuthority,
    snapshot: Option<std::path::PathBuf>,
    history: Option<StatusHistoryConfig>,
    checkpoint_history: Option<CheckpointHistoryConfig>,
    source: StatusSourceKind,
    clock: DecisionTimeSource,
    expected: Option<ExpectedHistoryFingerprints>,
) -> Result<StartupTrust, DaemonError> {
    let time = clock.decision();
    let https = (source == StatusSourceKind::Https).then_some(clock);
    tokio::task::spawn_blocking(move || {
        build_trust_mode(
            &authority,
            snapshot.as_deref(),
            history.as_ref(),
            checkpoint_history.as_ref(),
            time,
            https,
            expected,
        )
    })
    .await
    .map_err(|_| DaemonError::BlockingStartup("build admission trust mode"))?
}

/// Select Cargo-feature trust mode and validate its configured source.
fn build_trust_mode(
    authority: &SiteAuthority,
    snapshot: Option<&Path>,
    history: Option<&StatusHistoryConfig>,
    checkpoint_history: Option<&CheckpointHistoryConfig>,
    time: DecisionTime,
    https: Option<DecisionTimeSource>,
    expected: Option<ExpectedHistoryFingerprints>,
) -> Result<StartupTrust, DaemonError> {
    #[cfg(feature = "admission-trust")]
    {
        build_admission(
            authority,
            snapshot,
            history,
            checkpoint_history,
            time,
            https,
            expected,
        )
    }
    #[cfg(not(feature = "admission-trust"))]
    {
        let _ = (authority, snapshot, history, checkpoint_history, time);
        if expected.is_some() {
            return Err(DaemonError::HistoryRestoreWithoutAdmissionSnapshot);
        }
        if https.is_some() {
            return Err(super::config::ConfigError::HttpsStatusNeedsAdmissionSnapshot.into());
        }
        Ok(StartupTrust {
            mode: TrustMode::TofuOpen,
        })
    }
}

/// The issuing Site's bounded, ordered Delta files for one projection.
#[cfg(feature = "nebula-enrollment")]
pub struct NebulaDeltaSet {
    pub issued_at_ms: u64,
    pub valid_until_ms: u64,
    pub paths: Vec<PathBuf>,
}

#[cfg(feature = "nebula-enrollment")]
impl NebulaDeltaSet {
    /// Operator provisioning fingerprint (ADR-0168). Full authorization runs at projection.
    pub fn fingerprint(
        &self,
        deployment: [u8; 32],
        member: &Path,
    ) -> Result<[u8; 32], DaemonError> {
        let member = load_member_vc(member)?
            .encode()
            .map_err(DaemonError::MemberVcEncode)?;
        self.load(deployment, &member).map(|(digest, _)| digest)
    }

    // Hash and decode the same bounded reads. Never reopen a file after comparing its digest.
    fn load(
        &self,
        deployment: [u8; 32],
        member: &[u8],
    ) -> Result<([u8; 32], Vec<LoggedEnvelope44>), DaemonError> {
        use prudent_admission::verifier::{
            MAX_MEMBERSHIP_ARTIFACT_BYTES, MAX_MEMBERSHIP_EVIDENCE_BYTES, MAX_PRESENTED_DELTAS,
        };
        use prudent_core::{credentials::CapabilityDelta, status_list::MAX_BUCKET_VALIDITY_MS};
        use sha2::{Digest, Sha256};

        let invalid = || DaemonError::NebulaEnrollment("invalid or unavailable issuer Delta set");
        if deployment == [0; 32]
            || self.paths.len() > MAX_PRESENTED_DELTAS
            || member.len() > MAX_MEMBERSHIP_ARTIFACT_BYTES
            || !matches!(
                self.valid_until_ms.checked_sub(self.issued_at_ms),
                Some(1..=MAX_BUCKET_VALIDITY_MS)
            )
        {
            return Err(invalid());
        }
        let mut hash = Sha256::new();
        hash.update(b"prudent-nebula-delta-set-v1\0");
        let mut field = |bytes: &[u8]| {
            hash.update((bytes.len() as u32).to_be_bytes());
            hash.update(bytes);
        };
        field(&deployment);
        field(member);
        field(&self.issued_at_ms.to_be_bytes());
        field(&self.valid_until_ms.to_be_bytes());
        let mut remaining = MAX_MEMBERSHIP_EVIDENCE_BYTES - member.len();
        let mut deltas = Vec::with_capacity(self.paths.len());
        let mut ids = std::collections::BTreeSet::new();
        for path in &self.paths {
            let bytes = read_presentation_bytes(path, remaining.min(MAX_MEMBERSHIP_ARTIFACT_BYTES))
                .map_err(|_| invalid())?;
            remaining -= bytes.len();
            field(&bytes);
            let logged = LoggedEnvelope44::decode(&bytes).map_err(|_| invalid())?;
            let claim =
                CapabilityDelta::decode_from_envelope(&logged.envelope).map_err(|_| invalid())?;
            if !ids.insert(claim.delta_id) {
                return Err(invalid());
            }
            deltas.push(logged);
        }
        Ok((hash.finalize().into(), deltas))
    }
}

/// The locally witnessed device and its authorization for one Nebula deployment.
#[cfg(feature = "nebula-enrollment")]
pub struct WitnessedNebulaHost {
    pub device: PubkeyThumbprint,
    pub deployment: [u8; 32],
    pub authorization: Vec<u8>,
    pub deltas: NebulaDeltaSet,
    pub expected_delta_fingerprint: [u8; 32],
}

/// Verify the witnessed device's host-key authorization before contacting
/// the configured Site's status, checkpoint, or federation sources.
#[cfg(feature = "nebula-enrollment")]
pub async fn verify_nebula_enrollment(
    config: super::DaemonConfig,
    path: std::path::PathBuf,
    host: WitnessedNebulaHost,
    clock: DecisionTimeSource,
    expected: Option<ExpectedHistoryFingerprints>,
    federation_publication_sites: &[prudent_core::credentials::DidUri],
    status_max_age_ms: Option<std::num::NonZeroU64>,
) -> Result<(prudent_admission::verifier::VerifiedClaim, [u8; 32]), DaemonError> {
    use crate::trust::vc_present::{peer_verifier_input, MAX_VC_PRESENTATION_BYTES};
    use prudent_admission::{discovery::HttpsBundleFetcher, verifier::VerifierError};
    use prudent_core::{
        credentials::{AdmissionAudience, MemberVC},
        nebula_host_key,
    };

    if config.admission_snapshot_path.is_none() {
        return Err(DaemonError::NebulaEnrollment(
            "configure an admission source",
        ));
    }
    let audience = AdmissionAudience::new(host.deployment)
        .map_err(|_| DaemonError::NebulaEnrollment("invalid deployment audience"))?;
    let time = clock.decision();
    let enrollment_time = time.clone();
    // The local retention limit also covers an approved empty set. A fresh
    // status observation cannot renew the issuer's earlier completeness claim.
    let delta_deadline = status_max_age_ms.map_or(host.deltas.valid_until_ms, |age| {
        host.deltas
            .valid_until_ms
            .min(host.deltas.issued_at_ms.saturating_add(age.get()))
    });
    let (config, authority, presentation, host_key, deltas) =
        tokio::task::spawn_blocking(move || {
            let bytes =
                read_presentation_bytes(&path, MAX_VC_PRESENTATION_BYTES).map_err(|_| {
                    DaemonError::NebulaEnrollment("could not read the bounded presentation")
                })?;
            let presentation = VcPresentation::decode(&bytes)
                .map_err(|_| DaemonError::NebulaEnrollment("invalid presentation"))?;
            let envelope = LoggedEnvelope44::decode(&presentation.vc_cbor)
                .map_err(|_| DaemonError::NebulaEnrollment("invalid member credential"))?;
            let member = MemberVC::decode_from_envelope(&envelope.envelope)
                .map_err(|_| DaemonError::NebulaEnrollment("invalid member credential"))?;
            if member.subject_pubkey_thumbprint != host.device {
                return Err(DaemonError::NebulaEnrollment(
                    "presentation does not match the witnessed device",
                ));
            }
            // Decoding binds the full witnessed thumbprint to the presented keys.
            // The issuer's signature and membership authority are checked below.
            let host_key = nebula_host_key::verify(
                &host.authorization,
                &host.deployment,
                &member.subject_keys,
            )
            .map_err(|_| {
                DaemonError::NebulaEnrollment(
                    "host key is not authorized for this member and deployment",
                )
            })?;
            let (actual, deltas) = host.deltas.load(host.deployment, &presentation.vc_cbor)?;
            if actual != host.expected_delta_fingerprint {
                return Err(DaemonError::NebulaEnrollment(
                    "issuer Delta set fingerprint mismatch",
                ));
            }
            let interval = time
                .check_interval_until(delta_deadline)
                .map_err(DaemonError::AuthorityTime)?;
            if interval.earliest_ms() < host.deltas.issued_at_ms {
                return Err(DaemonError::NebulaEnrollment(
                    "issuer Delta set is not yet current",
                ));
            }
            let authority = load_site_authority(&config, &time)?;
            Ok::<_, DaemonError>((config, authority, presentation, host_key, deltas))
        })
        .await
        .map_err(|_| DaemonError::BlockingStartup("load Nebula enrollment inputs"))??;
    if !presentation.chain_cbor.is_empty() && federation_publication_sites.is_empty() {
        return Err(DaemonError::NebulaEnrollment(
            "configure the federation publication Sites for this enrollment",
        ));
    }
    let publications = HttpsBundleFetcher::for_configured_sites(federation_publication_sites)
        .map_err(|_| {
            DaemonError::NebulaEnrollment("invalid federation publication configuration")
        })?;
    let startup = build_trust_mode_async(
        authority,
        config.admission_snapshot_path,
        config.status_history,
        config.checkpoint_history,
        config.status_source,
        clock.clone(),
        expected,
    )
    .await?;
    let TrustMode::AdmissionGated {
        verifier,
        required_scope,
    } = startup.mode
    else {
        return Err(DaemonError::NebulaEnrollment(
            "admission verification is required",
        ));
    };
    let mut input = peer_verifier_input(&presentation, &required_scope, enrollment_time)
        .map_err(|_| DaemonError::NebulaEnrollment("invalid presentation"))?;
    input.evidence.active_deltas = deltas;
    let verifier = verifier.with_admission_audience(audience);
    let verifier = if let Some(age) = status_max_age_ms {
        verifier.with_status_max_age(age)
    } else {
        verifier
    };
    let observations = match startup.status_refresh {
        Some(source) => Some(
            verifier
                .refresh_enrollment_status(&input, &source)
                .await
                .map_err(|_| DaemonError::NebulaEnrollment("membership was not authorized"))?,
        ),
        None => None,
    };
    verifier
        .verify_enrollment_with_sources(
            input,
            observations.as_ref(),
            startup
                .checkpoint_refresh
                .as_ref()
                .map(|(source, _)| source),
            &publications,
        )
        .await
        .and_then(|claim| claim.restrict_valid_until(delta_deadline))
        .map(|claim| (claim, host_key))
        .map_err(|error| match error {
            VerifierError::ReceiptCheckpointRefresh(_) => DaemonError::NebulaEnrollment(
                "could not authenticate enrollment receipt checkpoints",
            ),
            VerifierError::EnrollmentStatusNotObserved => DaemonError::NebulaEnrollment(
                "live status refresh did not cover enrollment authority",
            ),
            VerifierError::ChainPublicationFetch { .. } => {
                DaemonError::NebulaEnrollment("could not verify a federation publication")
            }
            VerifierError::ChainPublicationMismatch { .. } => DaemonError::NebulaEnrollment(
                "a trust link is absent from its current Site publication",
            ),
            _ => DaemonError::NebulaEnrollment("membership was not authorized"),
        })
}

/// Short label for a [`TrustMode`] suitable for the boot log line.
/// Kept separate from `TrustMode`'s `Debug` impl because the boot
/// log wants a single bare word, not the debug-struct shape the
/// runner uses elsewhere.
pub fn trust_mode_label(mode: &TrustMode) -> &'static str {
    match mode {
        TrustMode::TofuOpen => "TofuOpen",
        #[cfg(feature = "admission-trust")]
        TrustMode::AdmissionGated { .. } => "AdmissionGated",
        #[cfg(feature = "admission-trust")]
        TrustMode::Disaster { .. } => "Disaster",
    }
}

// ---- Helpers re-exported for the test fixtures ---------------------------

/// Resolve a `SiteRootError` to its triggering path for tests +
/// future operator log formatting. Keeps the test-side pattern
/// matching one level shallower than reaching into the boxed
/// `DaemonError`.
pub fn site_root_load_path(err: &DaemonError) -> Option<&PathBuf> {
    match err {
        DaemonError::SiteRootLoad { path, .. } => Some(path),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::SiteRootError;
    use prudent_core::credentials::DidUri;
    use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes};

    fn build_trust_mode_at(
        site_root: &SiteRootPubkey,
        snapshot: Option<&Path>,
        history: Option<&StatusHistoryConfig>,
        checkpoint_history: Option<&CheckpointHistoryConfig>,
        now_ms: u64,
        https: Option<Arc<dyn prudent_core::clock::Clock>>,
    ) -> Result<StartupTrust, DaemonError> {
        let clock = https
            .clone()
            .unwrap_or_else(|| Arc::new(prudent_core::clock::FixedClock::new(now_ms)));
        build_trust_mode(
            &SiteAuthority::pinned(site_root.clone()),
            snapshot,
            history,
            checkpoint_history,
            DecisionTime::new(clock),
            https.map(DecisionTimeSource::Point),
            None,
        )
    }

    fn write_valid_site_root(dir: &Path) -> PathBuf {
        let path = dir.join("site-root.cbor");
        let (typed, _) = derive_keyset_from_seed([0xAB; 32]);
        let sr = SiteRootPubkey::new(
            DidUri::new("did:web:test.example.com").unwrap(),
            KeySetBytes::from(&typed),
        );
        std::fs::write(&path, sr.encode()).expect("write site-root");
        path
    }

    #[cfg(feature = "admission-trust")]
    #[test]
    fn recipient_file_loads_only_the_configured_member_and_ordered_evidence() {
        let fixture = include_bytes!(
            "../../../../spec/vectors/admission-carriers/positive/vc-presentation-multihop.cbor"
        );
        let mut presentation = VcPresentation::decode(fixture).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("recipient.cbor");
        std::fs::write(&path, fixture).unwrap();
        let member = LoggedEnvelope44::decode(&presentation.vc_cbor).unwrap();
        let signed_member = member.envelope.encode().unwrap();

        let (loaded, _) =
            load_recipient_presentation(&path, fixture.len(), &signed_member).unwrap();
        assert_eq!(loaded.encode().unwrap(), fixture);
        assert!(matches!(
            load_recipient_presentation(&path, fixture.len() - 1, &signed_member),
            Err(CredentialPresentationError::TooLarge)
        ));
        assert!(matches!(
            load_recipient_presentation(&path, fixture.len(), &[0]),
            Err(CredentialPresentationError::MemberMismatch)
        ));

        presentation.chain_cbor.swap(0, 1);
        let wrong_order = presentation.encode().unwrap();
        std::fs::write(&path, &wrong_order).unwrap();
        assert!(matches!(
            load_recipient_presentation(&path, wrong_order.len(), &signed_member),
            Err(CredentialPresentationError::PathMismatch)
        ));
    }

    #[test]
    fn load_site_root_pubkey_round_trips() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = write_valid_site_root(dir.path());
        let sr = load_site_root_pubkey(&path).expect("load");
        assert_eq!(sr.site_did.as_str(), "did:web:test.example.com");
    }

    #[test]
    fn load_site_root_pubkey_missing_file_surfaces_path() {
        let bogus = std::path::PathBuf::from("/nonexistent/site-root.cbor");
        let err = load_site_root_pubkey(&bogus).unwrap_err();
        match &err {
            DaemonError::SiteRootLoad {
                path,
                source: SiteRootError::Io(_),
            } => {
                assert_eq!(path, &bogus);
            }
            other => panic!("expected SiteRootLoad(Io), got {other:?}"),
        }
        assert_eq!(site_root_load_path(&err), Some(&bogus));
    }

    #[test]
    fn load_site_root_pubkey_corrupted_bytes_surfaces_decode_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("site-root.cbor");
        std::fs::write(&path, b"\x00\x01\x02\x03 not cbor").expect("write garbage");
        let err = load_site_root_pubkey(&path).unwrap_err();
        match err {
            DaemonError::SiteRootLoad {
                source: SiteRootError::Codec(_) | SiteRootError::Structural(_),
                ..
            } => {}
            other => panic!("expected SiteRootLoad(Codec|Structural), got {other:?}"),
        }
    }

    #[test]
    fn validate_site_root_pubkey_is_a_thin_wrapper() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = write_valid_site_root(dir.path());
        validate_site_root_pubkey(&path).expect("validate ok");
    }

    const LOGGED_FIXTURE: &[u8] =
        include_bytes!("../../../../spec/vectors/transparency/positive/rust-logged44.cbor");

    fn write_member_vc_envelope(dir: &Path, filename: &str) -> PathBuf {
        let path = dir.join(filename);
        std::fs::write(&path, LOGGED_FIXTURE).expect("write member VC");
        path
    }

    #[test]
    fn load_member_vc_round_trips_logged_bundle() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = write_member_vc_envelope(dir.path(), "vc.cbor");
        let env = load_member_vc(&path).expect("load");
        assert_eq!(env.encode().unwrap(), LOGGED_FIXTURE);
        std::fs::write(&path, env.envelope.encode().unwrap()).unwrap();
        assert!(matches!(
            load_member_vc(&path),
            Err(DaemonError::MemberVcLoad {
                source: MemberVcError::Envelope(_),
                ..
            })
        ));
    }

    #[test]
    fn load_member_vc_missing_file_surfaces_path() {
        let bogus = std::path::PathBuf::from("/nonexistent/vc.cbor");
        let err = load_member_vc(&bogus).unwrap_err();
        match err {
            DaemonError::MemberVcLoad {
                path,
                source: MemberVcError::Io(_),
            } => assert_eq!(path, bogus),
            other => panic!("expected MemberVcLoad(Io), got {other:?}"),
        }
    }

    #[test]
    fn load_member_vc_oversize_rejected_before_codec() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vc.cbor");
        let huge = vec![0u8; MAX_MEMBER_VC_BYTES + 1];
        std::fs::write(&path, huge).expect("write huge");
        let err = load_member_vc(&path).unwrap_err();
        match err {
            DaemonError::MemberVcLoad {
                source: MemberVcError::TooLarge { got },
                ..
            } => assert_eq!(got, MAX_MEMBER_VC_BYTES + 1),
            other => panic!("expected MemberVcLoad(TooLarge), got {other:?}"),
        }
    }

    #[test]
    fn load_member_vc_corrupted_bytes_surfaces_envelope_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vc.cbor");
        std::fs::write(&path, b"not a valid COSE_Sign envelope").expect("write garbage");
        let err = load_member_vc(&path).unwrap_err();
        match err {
            DaemonError::MemberVcLoad {
                source: MemberVcError::Envelope(_),
                ..
            } => {}
            other => panic!("expected MemberVcLoad(Envelope), got {other:?}"),
        }
    }

    #[test]
    fn load_member_vcs_loads_all_paths_in_order() {
        let dir = tempfile::tempdir().expect("tempdir");
        let p1 = write_member_vc_envelope(dir.path(), "vc1.cbor");
        let p2 = write_member_vc_envelope(dir.path(), "vc2.cbor");
        let envs = load_member_vcs(&[p1, p2]).expect("load");
        assert_eq!(envs.len(), 2);
    }

    #[test]
    fn load_member_vcs_fails_fast_on_first_bad_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let good = write_member_vc_envelope(dir.path(), "good.cbor");
        let bad = std::path::PathBuf::from("/nonexistent/vc.cbor");
        // Good first, bad second — should fail on the second
        // entry (collect short-circuits).
        let err = load_member_vcs(&[good.clone(), bad.clone()]).unwrap_err();
        match err {
            DaemonError::MemberVcLoad { path, .. } => assert_eq!(path, bad),
            other => panic!("expected MemberVcLoad on bad path, got {other:?}"),
        }
    }

    #[test]
    fn validate_member_vc_is_a_thin_wrapper() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = write_member_vc_envelope(dir.path(), "vc.cbor");
        validate_member_vc(&path).expect("validate ok");
    }

    /// `build_admission_verifier` produces a `Verifier` carrying the
    /// loaded Site root in its trusted-roots set. The verifier's
    /// `verify()` call will fail-closed on the empty in-process
    /// status + STH stubs — 3-D.3c.4 will pre-seed those — but the
    /// shape of the build is verifiable here without driving any
    /// admission flow.
    #[cfg(feature = "admission-trust")]
    #[test]
    fn build_admission_verifier_stub_carries_the_loaded_site_root() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = write_valid_site_root(dir.path());
        let site_root = load_site_root_pubkey(&path).expect("load");
        // `None` snapshot path → fail-closed stub, but the loaded Site root
        // is still the sole trusted root.
        let verifier = build_stub_verifier(&site_root);
        let roots = verifier.trusted_roots();
        assert_eq!(roots.len(), 1, "single Site root deployment");
        assert_eq!(roots[0].site, site_root.site_did);
        assert_eq!(roots[0].root_pubkeys, site_root.root_keyset);
    }

    /// `build_trust_mode` returns `AdmissionGated` when the
    /// `admission-trust` feature is on, with the loaded Site root in
    /// the verifier's trusted-roots set and `mesh.peer` as the
    /// required scope. Negative invariant: must NOT return
    /// `TofuOpen` under this feature config (would silently open the
    /// daemon to unverified peers).
    #[cfg(feature = "admission-trust")]
    #[test]
    fn build_trust_mode_returns_admission_gated_under_feature() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = write_valid_site_root(dir.path());
        let site_root = load_site_root_pubkey(&path).expect("load");
        // `None` snapshot → fail-closed stub, but still AdmissionGated with
        // the loaded Site root + mesh.peer required scope.
        let mode = build_trust_mode_at(&site_root, None, None, None, 0, None)
            .expect("build_trust_mode")
            .mode;
        match &mode {
            TrustMode::AdmissionGated {
                verifier,
                required_scope,
            } => {
                let roots = verifier.trusted_roots();
                assert_eq!(roots.len(), 1, "single Site root deployment");
                assert_eq!(roots[0].site, site_root.site_did);
                assert_eq!(
                    required_scope.as_string(),
                    "mesh.peer",
                    "ADR-0069 §6: peer-connect scope"
                );
            }
            other => panic!("expected AdmissionGated under admission-trust feature; got {other:?}"),
        }
        assert_eq!(trust_mode_label(&mode), "AdmissionGated");
    }

    /// M4.1 (ADR-0080) headline: the daemon's OWN provisioning path admits.
    /// Writing a seeded snapshot to disk and building the trust mode through
    /// `build_trust_mode_at(Some(path))` yields a FUNCTIONAL verifier — one that
    /// admits a legitimately-issued member — not the fail-closed stub. This
    /// closes the gap `runtime_admission_e2e.rs` leaves open (it INJECTS a
    /// pre-seeded verifier); here the verifier is built by the daemon from
    /// its own on-disk provisioning.
    #[cfg(feature = "admission-trust")]
    fn provision_checkpoint(
        dir: &Path,
        snapshot: &mut crate::trust::AdmissionSnapshot,
        member: prudent_core::transparency::LoggedEnvelope44,
        root: &SiteRootPubkey,
        observed_at: u64,
    ) -> (
        CheckpointHistoryConfig,
        prudent_core::transparency::LoggedEnvelope44,
    ) {
        use prudent_core::codec::CosePurpose;

        provision_checkpoint_with(dir, snapshot, observed_at, |log_id| {
            let member = crate::trust::admission_snapshot::content_log::logged(
                member.envelope,
                CosePurpose::MemberVc,
                &root.root_keyset,
                log_id,
            );
            (member.receipt.inclusion.checkpoint.clone(), member)
        })
    }

    #[cfg(feature = "admission-trust")]
    fn provision_checkpoint_with<T>(
        dir: &Path,
        snapshot: &mut crate::trust::AdmissionSnapshot,
        observed_at: u64,
        entries: impl FnOnce(
            prudent_admission::transparency::LogId,
        ) -> (prudent_core::transparency::CheckpointRef, T),
    ) -> (CheckpointHistoryConfig, T) {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use prudent_admission::transparency::{CheckpointHistory, PinnedContentLog};

        let origin = "log.example/mesh";
        let name = signed_note::KeyName::new(origin.to_owned()).unwrap();
        let (_, signing) = derive_keyset_from_seed([0xa5; 32]);
        let verifier_key =
            signed_note::new_encoded_ed25519_verifier_key(&name, &signing.ed25519.verifying_key());
        let signer = signed_note::Ed25519NoteSigner::new(name, signing.ed25519.clone());
        let pin = PinnedContentLog::new(origin.into(), verifier_key.clone()).unwrap();
        let (cp, evidence) = entries(pin.id());
        snapshot.log_id = pin.id().0;
        let path = dir.join("checkpoint.sqlite");
        let body = format!(
            "{origin}\n{}\n{}\n",
            cp.tree_size,
            STANDARD.encode(cp.root_hash)
        );
        let mut note = signed_note::Note::new(body.as_bytes(), &[]).unwrap();
        note.add_sigs(&[&signer]).unwrap();
        CheckpointHistory::initialize(&path, &pin, &note.to_bytes(), observed_at).unwrap();
        let config = CheckpointHistoryConfig::for_test(path, origin.into(), verifier_key);
        (config, evidence)
    }

    #[cfg(feature = "admission-trust")]
    #[test]
    fn build_trust_mode_with_seeded_snapshot_admits_member() {
        use prudent_core::capability::Scope;

        let (mut snapshot, member_env, site_root, now_ms) =
            crate::trust::admission_snapshot::test_support::legit_member_setup();

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("admission-snapshot.cbor");
        let (mut checkpoint, member_env) = provision_checkpoint(
            dir.path(),
            &mut snapshot,
            member_env,
            &site_root,
            now_ms / 1_000,
        );
        checkpoint.refresh_url = Some("https://log.example/mesh/".into());
        std::fs::write(&path, snapshot.encode()).expect("write snapshot");

        let history_id = prudent_admission::verifier::StatusHistoryId::new([0xA2; 32]).unwrap();
        let history_path = dir.path().join("status.sqlite");
        prudent_admission::verifier::StatusHistory::initialize(&history_path, history_id).unwrap();
        let history = super::super::config::StatusHistoryConfig {
            path: history_path,
            id: history_id.to_string(),
            issuer_key_paths: Vec::new(),
        };
        let startup = build_trust_mode_at(
            &site_root,
            Some(&path),
            Some(&history),
            Some(&checkpoint),
            now_ms,
            None,
        )
        .expect("functional trust mode builds");
        assert!(startup.checkpoint_refresh.is_some());
        let verifier = match startup.mode {
            TrustMode::AdmissionGated { verifier, .. } => verifier,
            _ => panic!("expected AdmissionGated with a seeded snapshot"),
        };
        let member_path = dir.path().join("member.cbor");
        std::fs::write(&member_path, member_env.encode().unwrap()).unwrap();
        let input = prudent_admission::verifier::VerifierInput::new(
            load_member_vc(&member_path).unwrap(),
            Scope::admission("mesh.peer").expect("scope"),
            prudent_core::clock::FixedClock::new(now_ms).decision(),
        );
        verifier
            .verify(input)
            .expect("daemon-provisioned verifier admits the legitimate member");
    }

    #[cfg(feature = "admission-trust")]
    #[test]
    fn daemon_activates_only_the_independently_retained_successor() {
        use crate::trust::admission_snapshot::{content_log, test_support};
        use prudent_admission::verifier::{
            root_lineage::SiteRootLineageError, root_transition::SiteRootRecoveryPolicy,
            StatusHistory, StatusHistoryId, VerifierInput,
        };
        use prudent_core::{
            capability::Scope,
            clock::FixedClock,
            codec::{cose::HybridEnvelope44, CoseContext, CosePurpose},
            credentials::{
                SiteRootRecoveryApproval, SiteRootTransition, SiteRootTransitionKind,
                SiteRootTransitionProofs,
            },
        };

        let dir = tempfile::tempdir().unwrap();
        let (mut snapshot, member, successor, now) = test_support::legit_member_setup();
        let (_, successor_secret) = derive_keyset_from_seed([0x40; 32]);
        let (genesis_keys, _) = derive_keyset_from_seed([0x46; 32]);
        let (officer_keys, officer_secret) = derive_keyset_from_seed([0x47; 32]);
        let officer_keyset = KeySetBytes::from(&officer_keys);
        let policy = SiteRootRecoveryPolicy::new(1, vec![officer_keyset.clone()]).unwrap();
        let genesis =
            SiteRootPubkey::new(successor.site_did.clone(), KeySetBytes::from(&genesis_keys));
        let scope = [0x18; 32];
        let genesis_event = [0x19; 32];
        let claim = SiteRootTransition {
            issuer: genesis.site_did.clone(),
            scope,
            prior_epoch: 1,
            prior_event: genesis_event,
            successor_epoch: 2,
            successor_keys: successor.root_keyset.clone(),
            recovery_policy: policy.id(),
            kind: SiteRootTransitionKind::Recovery,
            cutover_ms: now,
            valid_until_ms: now + 120_000,
        };
        let binding = |purpose| CoseContext::with_binding(purpose, &scope).unwrap();
        let (checkpoint, (proof, member)) =
            provision_checkpoint_with(dir.path(), &mut snapshot, now / 1000, |log| {
                let mut member = content_log::logged(
                    member.envelope,
                    CosePurpose::MemberVc,
                    &successor.root_keyset,
                    log,
                );
                let context = binding(CosePurpose::SiteRootSuccessor);
                let successor_proof = HybridEnvelope44::sign(
                    claim.encode_payload().unwrap(),
                    context,
                    &successor_secret.ed25519,
                    &successor_secret.mldsa,
                )
                .unwrap();
                let mut logged =
                    content_log::logged(successor_proof, context, &successor.root_keyset, log);
                let checkpoint = content_log::checkpoint(&mut [&mut logged, &mut member]);
                (checkpoint, (logged, member))
            });
        let event = claim.event_id().unwrap();
        let proof = SiteRootTransitionProofs {
            successor: proof,
            predecessor: None,
            recovery: vec![SiteRootRecoveryApproval {
                approver_index: 1,
                envelope: HybridEnvelope44::sign(
                    SiteRootTransition::approval_payload(&event),
                    binding(CosePurpose::SiteRootRecovery),
                    &officer_secret.ed25519,
                    &officer_secret.mldsa,
                )
                .unwrap(),
            }],
        };
        let mut cfg = super::super::config::parse_config_str(
            "site_root_pubkey_path='/genesis.cbor'\nbootstrap_list_path='/bootstrap.cbor'\nmember_vc_paths=[]",
        ).unwrap();
        cfg.site_root_pubkey_path = dir.path().join("genesis.cbor");
        let officer_path = dir.path().join("officer.cbor");
        std::fs::write(&cfg.site_root_pubkey_path, genesis.encode()).unwrap();
        std::fs::write(
            &officer_path,
            SiteRootPubkey::new(
                DidUri::new("did:web:officer.example").unwrap(),
                officer_keyset,
            )
            .encode(),
        )
        .unwrap();
        let snapshot_path = dir.path().join("snapshot.cbor");
        std::fs::write(&snapshot_path, snapshot.encode()).unwrap();
        let id = StatusHistoryId::new([0x25; 32]).unwrap();
        let status_path = dir.path().join("status.sqlite");
        StatusHistory::initialize(&status_path, id).unwrap();
        let proof_path = dir.path().join("transition.cbor");
        std::fs::write(&proof_path, proof.encode().unwrap()).unwrap();
        cfg.admission_snapshot_path = Some(snapshot_path.clone());
        cfg.status_history = Some(StatusHistoryConfig {
            path: status_path,
            id: id.to_string(),
            issuer_key_paths: Vec::new(),
        });
        cfg.checkpoint_history = Some(checkpoint);
        cfg.site_root_lineage = Some(super::super::config::SiteRootLineageConfig {
            path: dir.path().join("lineage.sqlite"),
            scope,
            genesis_epoch: 1,
            genesis_event,
            recovery_threshold: 1,
            recovery_key_paths: vec![officer_path],
            active_epoch: 1,
            active_event: genesis_event,
            time_floor_ms: 0,
        });
        let clock = Arc::new(FixedClock::new(now));
        let decision = clock.decision();
        assert!(load_site_authority(&cfg, &decision).is_err());
        initialize_site_root_lineage(&cfg).unwrap();
        assert!(initialize_site_root_lineage(&cfg).is_err());
        assert_eq!(load_site_authority(&cfg, &decision).unwrap().root, genesis);
        let floor = apply_site_root_transition(&cfg, &proof_path, clock.decision()).unwrap();
        assert_eq!(floor.epoch, 2);
        assert_eq!(floor.event_id, event);
        assert!(matches!(
            load_site_authority(&cfg, &decision),
            Err(DaemonError::SiteRootLineage { source, .. })
                if matches!(*source, SiteRootLineageError::Continuity)
        ));
        let lineage = cfg.site_root_lineage.as_mut().unwrap();
        lineage.active_epoch = floor.epoch;
        lineage.active_event = floor.event_id;
        lineage.time_floor_ms = floor.time_floor_ms;
        assert!(load_site_authority(&cfg, &FixedClock::new(now - 1).decision()).is_err());

        // The file-backed boot commits the new status observation. HTTPS boot
        // can then use the same observation locally without a network refresh.
        for https in [None, Some(DecisionTimeSource::Point(clock.clone()))] {
            let authority = load_site_authority(&cfg, &decision).unwrap();
            assert_eq!(authority.root, successor);
            let trust = build_trust_mode(
                &authority,
                Some(&snapshot_path),
                cfg.status_history.as_ref(),
                cfg.checkpoint_history.as_ref(),
                clock.decision(),
                https,
                None,
            )
            .unwrap();
            let TrustMode::AdmissionGated { verifier, .. } = trust.mode else {
                panic!("expected admission-gated trust");
            };
            assert_eq!(
                verifier.trusted_roots()[0].root_pubkeys,
                successor.root_keyset
            );
            verifier
                .verify(VerifierInput::new(
                    member.clone(),
                    Scope::admission("mesh.peer").unwrap(),
                    clock.decision(),
                ))
                .unwrap();
        }
    }

    #[cfg(feature = "admission-trust")]
    #[test]
    fn daemon_status_pin_preserves_federation_chain_requirement() {
        use crate::trust::admission_snapshot::{content_log, SnapshotBucket};
        use prudent_admission::verifier::{
            chain::ChainLink, StatusHistory, StatusHistoryId, VerifierError, VerifierInput,
        };
        use prudent_core::{
            capability::{Scope, ScopeSet},
            clock::FixedClock,
            codec::{cose::HybridEnvelope44, cose_sign1::Ed25519Envelope, CosePurpose},
            credentials::{StatusListRef, XSiteTC},
            status_list::StatusListBucket,
        };

        let dir = tempfile::tempdir().unwrap();
        let local_path = write_valid_site_root(dir.path());
        let local = load_site_root_pubkey(&local_path).unwrap();
        let (_, local_signer) = derive_keyset_from_seed([0xab; 32]);
        let (mut snapshot, member, remote, now) =
            crate::trust::admission_snapshot::test_support::legit_member_setup();
        let remote_path = dir.path().join("remote.cbor");
        std::fs::write(&remote_path, remote.encode()).unwrap();

        let remote_bucket = Ed25519Envelope::decode(&snapshot.buckets[0].envelope_bytes).unwrap();
        let mut local_bucket = StatusListBucket::decode_payload(&remote_bucket.payload).unwrap();
        local_bucket.issuer_did = local.site_did.clone();
        local_bucket.bucket_url = "https://test.example.com/status/0.cbor".into();
        let envelope = Ed25519Envelope::sign(
            local_bucket.encode_payload(),
            CosePurpose::StatusBucket,
            &local_signer.ed25519,
        )
        .unwrap();
        snapshot.buckets.push(SnapshotBucket {
            url: local_bucket.bucket_url.clone(),
            envelope_bytes: envelope.encode().unwrap(),
        });
        let scope = Scope::admission("mesh.peer").unwrap();
        let tc = XSiteTC {
            tc_id: [0x19; 16],
            issuer: local.site_did.clone(),
            subject: remote.site_did.clone(),
            subject_root_pubkeys: remote.root_keyset.clone(),
            recognised_capabilities: ScopeSet::from_strings(["mesh.peer"]).unwrap(),
            valid_from: now - 1,
            valid_until: now + 3_600_000,
            status_list_ref: StatusListRef::new(local_bucket.bucket_url, 0, 0).unwrap(),
        };
        let link = HybridEnvelope44::sign(
            tc.encode_payload(),
            CosePurpose::XSiteTrust,
            &local_signer.ed25519,
            &local_signer.mldsa,
        )
        .unwrap();

        let (checkpoint, (member, link)) =
            provision_checkpoint_with(dir.path(), &mut snapshot, now / 1_000, |log_id| {
                let mut member = content_log::logged(
                    member.envelope,
                    CosePurpose::MemberVc,
                    &remote.root_keyset,
                    log_id,
                );
                let mut link =
                    content_log::logged(link, CosePurpose::XSiteTrust, &local.root_keyset, log_id);
                let cp = content_log::checkpoint(&mut [&mut member, &mut link]);
                (cp, (member, link))
            });
        let snapshot_path = dir.path().join("snapshot.cbor");
        std::fs::write(&snapshot_path, snapshot.encode()).unwrap();
        let id = StatusHistoryId::new([0xc9; 32]).unwrap();
        let mut history = StatusHistoryConfig {
            path: dir.path().join("status.sqlite"),
            id: id.to_string(),
            issuer_key_paths: vec![remote_path.clone()],
        };
        StatusHistory::initialize(&history.path, id).unwrap();

        let start = |history: &StatusHistoryConfig| {
            build_trust_mode_at(
                &local,
                Some(&snapshot_path),
                Some(history),
                Some(&checkpoint),
                now,
                None,
            )
        };
        let startup = start(&history).unwrap();
        let TrustMode::AdmissionGated { verifier, .. } = startup.mode else {
            panic!("expected admission gate");
        };
        let input = || {
            VerifierInput::new(
                member.clone(),
                scope.clone(),
                FixedClock::new(now).decision(),
            )
        };
        assert!(matches!(
            verifier.verify(input()),
            Err(VerifierError::ChainBreak(_))
        ));
        let with_chain = || {
            let mut input = input();
            input.evidence.chain.push(ChainLink {
                envelope: link.clone(),
            });
            input
        };
        verifier
            .verify(with_chain())
            .expect("logged cross-Site delegation through the snapshot provider");

        let https_startup = build_trust_mode_at(
            &local,
            Some(&snapshot_path),
            Some(&history),
            Some(&checkpoint),
            now,
            Some(Arc::new(FixedClock::new(now))),
        )
        .unwrap();
        let TrustMode::AdmissionGated { verifier, .. } = https_startup.mode else {
            panic!("expected admission gate");
        };
        verifier
            .verify(with_chain())
            .expect("HTTPS provider uses retained publisher evidence before the first sweep");

        history.issuer_key_paths.push(local_path);
        assert!(matches!(
            start(&history),
            Err(DaemonError::DuplicateStatusIssuer { issuer, .. }) if issuer == local.site_did
        ));
        history.issuer_key_paths.clear();
        assert!(matches!(
            start(&history),
            Err(DaemonError::StatusHistory { .. })
        ));
    }

    #[cfg(feature = "admission-trust")]
    #[tokio::test]
    async fn https_startup_rejects_unapproved_scheme_without_file_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let (mut snapshot, member, site_root, now_ms) =
            crate::trust::admission_snapshot::test_support::legit_member_setup();
        let (checkpoint, _) = provision_checkpoint(
            dir.path(),
            &mut snapshot,
            member,
            &site_root,
            now_ms / 1_000,
        );
        snapshot.buckets[0].url = "http://127.0.0.1/bucket".into();
        let snapshot_path = dir.path().join("snapshot.cbor");
        std::fs::write(&snapshot_path, snapshot.encode()).unwrap();
        let id = prudent_admission::verifier::StatusHistoryId::new([0xa4; 32]).unwrap();
        let history_path = dir.path().join("history.sqlite");
        prudent_admission::verifier::StatusHistory::initialize(&history_path, id).unwrap();
        let result = build_trust_mode_async(
            SiteAuthority::pinned(site_root),
            Some(snapshot_path),
            Some(StatusHistoryConfig {
                path: history_path,
                id: id.to_string(),
                issuer_key_paths: Vec::new(),
            }),
            Some(checkpoint),
            StatusSourceKind::Https,
            DecisionTimeSource::Point(Arc::new(prudent_core::clock::FixedClock::new(now_ms))),
            None,
        )
        .await;
        assert!(matches!(result, Err(DaemonError::HttpsStatus { .. })));
    }

    #[cfg(feature = "admission-trust")]
    #[tokio::test]
    async fn https_cold_start_uses_retained_status_without_publisher_connectivity() {
        use prudent_admission::verifier::{StatusHistory, StatusHistoryId, VerifierInput};
        use prudent_core::{capability::Scope, clock::FixedClock};

        let dir = tempfile::tempdir().unwrap();
        let (mut snapshot, member, root, now) =
            crate::trust::admission_snapshot::test_support::legit_member_setup();
        let (checkpoint, member) =
            provision_checkpoint(dir.path(), &mut snapshot, member, &root, now / 1_000);
        let snapshot_path = dir.path().join("snapshot.cbor");
        std::fs::write(&snapshot_path, snapshot.encode()).unwrap();
        let id = StatusHistoryId::new([0xb4; 32]).unwrap();
        let history = StatusHistoryConfig {
            path: dir.path().join("history.sqlite"),
            id: id.to_string(),
            issuer_key_paths: Vec::new(),
        };
        StatusHistory::initialize(&history.path, id).unwrap();
        let clock = Arc::new(FixedClock::new(now));

        let start = || {
            build_trust_mode_async(
                SiteAuthority::pinned(root.clone()),
                Some(snapshot_path.clone()),
                Some(history.clone()),
                Some(checkpoint.clone()),
                StatusSourceKind::Https,
                DecisionTimeSource::Point(clock.clone()),
                None,
            )
        };
        let input = || {
            VerifierInput::new(
                member.clone(),
                Scope::admission("mesh.peer").unwrap(),
                clock.decision(),
            )
        };
        // An empty status history does not override a retained checkpoint
        // observed after this boot's local time.
        clock.set((now / 1_000) * 1_000 - 1);
        assert!(matches!(
            start().await,
            Err(DaemonError::CheckpointObservationInFuture)
        ));
        clock.set(now);
        let cold = start().await.unwrap();
        assert!(cold.status_refresh.is_some());
        let TrustMode::AdmissionGated { verifier, .. } = cold.mode else {
            panic!("expected admission gate");
        };
        assert!(verifier.verify(input()).is_err());
        drop(verifier);
        drop(cold.status_provider);
        drop(cold.status_refresh);

        // Simulate a previously committed publication via the normal signed
        // provider. The HTTPS worker is not started in this test.
        let file_provider = crate::trust::admission_snapshot::build_file_status_provider(
            &snapshot_path,
            open_status_history(&root, Some(&history)).unwrap(),
        )
        .unwrap();
        let vc =
            prudent_core::credentials::MemberVC::decode_from_envelope(&member.envelope).unwrap();
        let retained = file_provider
            .fetch(&vc.issuer, &vc.status_list_ref, now + 1)
            .unwrap();
        drop(file_provider);
        assert!(matches!(
            start().await,
            Err(DaemonError::AuthorityTime(DecisionTimeError::Regression { now: actual, last }))
            if actual == now && last == now + 1
        ));
        clock.set(now + 1);
        let resumed = start().await.unwrap();
        let TrustMode::AdmissionGated { verifier, .. } = resumed.mode else {
            panic!("expected admission gate");
        };
        verifier.verify(input()).unwrap();
        clock.set(retained.valid_until);
        assert!(resumed
            .status_provider
            .unwrap()
            .fetch(&vc.issuer, &vc.status_list_ref, retained.valid_until)
            .is_err());
        assert!(verifier.verify(input()).is_err());
    }

    /// A corrupt snapshot file is fatal at boot (ADR-0068 §4): the daemon
    /// refuses to start with a path-attributed error rather than silently
    /// falling back to the fail-closed stub.
    #[cfg(feature = "admission-trust")]
    #[test]
    fn build_trust_mode_with_corrupt_snapshot_is_fatal() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sr_path = write_valid_site_root(dir.path());
        let site_root = load_site_root_pubkey(&sr_path).expect("load");

        let snap_path = dir.path().join("admission-snapshot.cbor");
        std::fs::write(&snap_path, b"\x00 not a valid snapshot").expect("write garbage");

        // `expect_err` would require `TrustMode: Debug` (it isn't), so match.
        let err = match build_trust_mode_at(&site_root, Some(&snap_path), None, None, 0, None) {
            Ok(_) => panic!("corrupt snapshot must be fatal at boot"),
            Err(e) => e,
        };
        assert!(
            matches!(
                err,
                DaemonError::AdmissionSnapshotLoad { ref path, .. } if path == &snap_path
            ),
            "expected path-attributed AdmissionSnapshotLoad, got {err:?}"
        );
    }

    /// Without the `admission-trust` feature, `build_trust_mode`
    /// must return `TofuOpen`. The negative invariant is enforced
    /// at the type level (the `AdmissionGated` variant doesn't
    /// exist in this build), but the explicit assertion guards
    /// against a future variant being mis-routed here.
    #[cfg(not(feature = "admission-trust"))]
    #[test]
    fn build_trust_mode_returns_tofu_open_without_feature() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = write_valid_site_root(dir.path());
        let site_root = load_site_root_pubkey(&path).expect("load");
        let mode = build_trust_mode_at(&site_root, None, None, None, 0, None)
            .expect("build_trust_mode")
            .mode;
        assert!(matches!(mode, TrustMode::TofuOpen));
        assert_eq!(trust_mode_label(&mode), "TofuOpen");
    }
    #[cfg(feature = "admission-trust")]
    #[test]
    fn restarted_stock_provisioning_cannot_replay_a_pre_revocation_seed() {
        use prudent_admission::verifier::{
            StatusHistory, StatusHistoryId, VerifierError, VerifierInput,
        };
        use prudent_core::{
            capability::Scope,
            codec::{cose_sign1::Ed25519Envelope, CosePurpose},
            status_list::StatusListBucket,
        };
        use std::io::Write as _;
        let (mut snapshot, member, root, now) =
            crate::trust::admission_snapshot::test_support::legit_member_setup();
        let dir = tempfile::tempdir().unwrap();
        let (checkpoint, member) =
            provision_checkpoint(dir.path(), &mut snapshot, member, &root, now / 1_000);
        let original = snapshot.encode();
        let path = dir.path().join("admission.cbor");
        let history_path = dir.path().join("status.sqlite");
        let id = StatusHistoryId::new([0xB2; 32]).unwrap();
        StatusHistory::initialize(&history_path, id).unwrap();
        let config = super::super::config::StatusHistoryConfig {
            path: history_path,
            id: id.to_string(),
            issuer_key_paths: Vec::new(),
        };
        std::fs::write(&path, &original).unwrap();
        let mode = build_trust_mode_at(
            &root,
            Some(&path),
            Some(&config),
            Some(&checkpoint),
            now,
            None,
        )
        .unwrap()
        .mode;
        let TrustMode::AdmissionGated { verifier, .. } = mode else {
            panic!("admission")
        };
        let input = || {
            VerifierInput::new(
                member.clone(),
                Scope::admission("mesh.peer").unwrap(),
                prudent_core::clock::FixedClock::new(now).decision(),
            )
        };
        verifier.verify(input()).unwrap();
        let env = Ed25519Envelope::decode(&snapshot.buckets[0].envelope_bytes).unwrap();
        let mut bucket = StatusListBucket::decode_payload(&env.payload).unwrap();
        let vc =
            prudent_core::credentials::MemberVC::decode_from_envelope(&member.envelope).unwrap();
        let mut bits = bucket.decompressed_bits().unwrap();
        let index = vc.status_list_ref.bucket_index as usize;
        bits[index / 8] |= 1 << (7 - index % 8);
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gzip.write_all(&bits).unwrap();
        bucket.bitstring = gzip.finish().unwrap();
        bucket.generation += 1;
        let (keys, secret) = prudent_core::identity::derive_keyset_from_seed([0x40; 32]);
        assert_eq!(keys.ed25519.as_bytes(), &root.root_keyset.ed25519);
        snapshot.buckets[0].envelope_bytes = Ed25519Envelope::sign(
            bucket.encode_payload(),
            CosePurpose::StatusBucket,
            &secret.ed25519,
        )
        .unwrap()
        .encode()
        .unwrap();
        std::fs::write(&path, snapshot.encode()).unwrap();
        assert!(matches!(
            verifier.verify(input()),
            Err(VerifierError::Revoked { .. })
        ));
        drop(verifier);
        std::fs::write(&path, original).unwrap();
        assert!(
            matches!(build_trust_mode_at(&root,Some(&path),Some(&config),Some(&checkpoint),now+1,None),Err(DaemonError::AdmissionSnapshotLoad {source:crate::trust::AdmissionSnapshotError::BucketVerify {reason,..},..}) if reason.contains("generation regressed"))
        );
    }
}
