//! Operator-held enrollment records and negative-only Nebula reconciliation.

use std::{
    collections::BTreeSet, fs::File, io::Read, os::unix::fs::PermissionsExt, path::Path, sync::Arc,
};

use prudent_admission::{
    agents::{
        common::AgentError,
        confirm_recorded_withdrawals,
        nebula::{deployment_certificate_name, NebulaAgent, NebulaAgentConfig},
    },
    verifier::{
        HttpsStatusProvider, KnownStatusRef, KnownStatusReferences, RawStatusBucketProvider,
        SignedStatusProvider, StatusBucketProvider, StatusError,
    },
};
use prudent_core::{
    clock::{DecisionTime, DecisionTimeSource, FixedClock},
    codec::cose_sign1::Ed25519Envelope,
    credentials::{DidUri, StatusListRef},
    identity::PubkeyThumbprint,
};
use serde::{Deserialize, Serialize};

use super::{config::StatusSourceKind, trust_anchors, DaemonConfig, DaemonError};

const WITHDRAWAL_RECORD_VERSION: u8 = 3;
const MAX_RECORD_BYTES: usize = 256 * 1024;
const MAX_DIRECTORY_ENTRIES: usize = 4_096;
const MAX_BATCH_BYTES: usize = 32 * 1024 * 1024;
const MAX_ROSTER_BYTES: usize = 512 * 1024;

pub enum RecordSource {
    File(std::path::PathBuf),
    Directory(std::path::PathBuf),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WithdrawalRecord {
    version: u8,
    deployment: [u8; 32],
    status_history_id: String,
    subject: [u8; 32],
    credential_id: [u8; 16],
    references: Vec<StatusReference>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusReference {
    issuer: String,
    url: String,
    bucket: u32,
    index: u32,
}

#[derive(Serialize)]
pub struct Reconciliation {
    pub withdrawal_confirmed: bool,
    pub unavailable_buckets: usize,
    pub invalid_references: usize,
    pub unavailable_refreshes: usize,
    pub https_catalogue_unavailable: bool,
    pub authority_time_unavailable: bool,
    pub invalid_catalogue_entries: usize,
    pub records_checked: usize,
    pub invalid_records: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub missing_credentials: Option<usize>,
    pub withdrawn_subjects: usize,
}

fn history_id(config: &DaemonConfig) -> Result<&str, DaemonError> {
    config
        .status_history
        .as_ref()
        .map(|history| history.id.as_str())
        .ok_or(DaemonError::NebulaEnrollment(
            "configure protected status history",
        ))
}

pub fn encode_record(
    config: &DaemonConfig,
    deployment: [u8; 32],
    verified: &prudent_admission::verifier::VerifiedClaim,
) -> Result<Vec<u8>, DaemonError> {
    let record = WithdrawalRecord {
        version: WITHDRAWAL_RECORD_VERSION,
        deployment,
        status_history_id: history_id(config)?.to_owned(),
        subject: verified.claim.subject_pubkey_thumbprint.0,
        credential_id: verified.claim.vc_id,
        references: verified
            .status_references()
            .as_slice()
            .iter()
            .map(|query| StatusReference {
                issuer: query.issuer.as_str().to_owned(),
                url: query.reference.bucket_url.clone(),
                bucket: query.reference.bucket,
                index: query.reference.bucket_index,
            })
            .collect(),
    };
    let bytes = serde_json::to_vec(&record)
        .map_err(|_| DaemonError::NebulaEnrollment("cannot encode the withdrawal record"))?;
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(DaemonError::NebulaEnrollment(
            "withdrawal record exceeds the byte limit",
        ));
    }
    Ok(bytes)
}

pub fn read_private_record(path: &Path) -> std::io::Result<Vec<u8>> {
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "withdrawal record must be a private file",
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_RECORD_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "withdrawal record exceeds the byte limit",
        ));
    }
    Ok(bytes)
}

type IssuanceIdentity = ([u8; 32], [u8; 16]);

struct Target {
    subject: PubkeyThumbprint,
    credential_id: [u8; 16],
    references: KnownStatusReferences,
}

/// Private inventory roster used only for a single reconciliation run.
pub struct EnrollmentRoster(BTreeSet<IssuanceIdentity>);

impl EnrollmentRoster {
    pub fn read(input: impl Read) -> Result<Self, DaemonError> {
        let invalid = || {
            DaemonError::NebulaEnrollment("invalid credential roster from the issuance inventory")
        };
        let mut bytes = Vec::new();
        input
            .take(MAX_ROSTER_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| invalid())?;
        if bytes.len() > MAX_ROSTER_BYTES {
            return Err(invalid());
        }
        let rows: Vec<(String, String)> = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        if rows.len() > MAX_DIRECTORY_ENTRIES {
            return Err(invalid());
        }
        let mut roster = BTreeSet::new();
        for (subject, credential) in rows {
            let mut certificate_name = [0; 32];
            let mut vc_id = [0; 16];
            hex::decode_to_slice(subject, &mut certificate_name).map_err(|_| invalid())?;
            hex::decode_to_slice(credential, &mut vc_id).map_err(|_| invalid())?;
            if !roster.insert((certificate_name, vc_id)) {
                return Err(invalid());
            }
        }
        Ok(Self(roster))
    }

    fn missing_from(&self, deployment: [u8; 32], targets: &[Target]) -> usize {
        let present: BTreeSet<_> = targets
            .iter()
            .map(|target| {
                (
                    deployment_certificate_name(deployment, target.subject),
                    target.credential_id,
                )
            })
            .collect();
        self.0.difference(&present).count()
    }
}

fn decode_record(
    bytes: &[u8],
    deployment: [u8; 32],
    expected_history: &str,
) -> Result<Target, DaemonError> {
    let record: WithdrawalRecord = serde_json::from_slice(bytes)
        .map_err(|_| DaemonError::NebulaEnrollment("invalid withdrawal record"))?;
    if record.version != WITHDRAWAL_RECORD_VERSION
        || record.deployment != deployment
        || record.status_history_id != expected_history
    {
        return Err(DaemonError::NebulaEnrollment(
            "withdrawal record does not match the deployment and history",
        ));
    }
    if record.references.len() > prudent_admission::verifier::MAX_KNOWN_STATUS_REFERENCES {
        return Err(DaemonError::NebulaEnrollment(
            "too many withdrawal references",
        ));
    }
    let references = KnownStatusReferences::new(
        record
            .references
            .into_iter()
            .map(|entry| {
                let issuer = DidUri::new(entry.issuer)
                    .map_err(|_| DaemonError::NebulaEnrollment("invalid withdrawal issuer"))?;
                let reference =
                    StatusListRef::new(entry.url, entry.bucket, entry.index).map_err(|_| {
                        DaemonError::NebulaEnrollment("invalid withdrawal bucket reference")
                    })?;
                Ok(KnownStatusRef { issuer, reference })
            })
            .collect::<Result<Vec<_>, DaemonError>>()?,
    )
    .map_err(|_| DaemonError::NebulaEnrollment("invalid withdrawal references"))?;
    Ok(Target {
        subject: PubkeyThumbprint(record.subject),
        credential_id: record.credential_id,
        references,
    })
}

fn load_directory(
    path: &Path,
    deployment: [u8; 32],
    expected_history: &str,
) -> Result<(Vec<Target>, usize), DaemonError> {
    let directory_error =
        || DaemonError::NebulaEnrollment("cannot read private withdrawal record directory");
    let metadata = path.symlink_metadata().map_err(|_| directory_error())?;
    if !metadata.is_dir() || metadata.permissions().mode() & 0o077 != 0 {
        return Err(directory_error());
    }
    let mut targets = Vec::new();
    let mut invalid = 0;
    let mut bytes_read = 0;
    for (index, entry) in std::fs::read_dir(path)
        .map_err(|_| directory_error())?
        .enumerate()
    {
        if index >= MAX_DIRECTORY_ENTRIES {
            return Err(DaemonError::NebulaEnrollment(
                "withdrawal record directory exceeds entry limit",
            ));
        }
        let entry = entry.map_err(|_| directory_error())?;
        let path = entry.path();
        if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
            continue;
        }
        if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
            invalid += 1;
            continue;
        }
        let Ok(bytes) = read_private_record(&path) else {
            invalid += 1;
            continue;
        };
        bytes_read += bytes.len();
        if bytes_read > MAX_BATCH_BYTES {
            return Err(DaemonError::NebulaEnrollment(
                "withdrawal batch exceeds byte limit",
            ));
        }
        match decode_record(&bytes, deployment, expected_history) {
            Ok(target) => targets.push(target),
            Err(_) => invalid += 1,
        }
    }
    Ok((targets, invalid))
}

// SignedStatusProvider can still read authenticated denials from history.
// Its live fetch always fails while the HTTPS catalogue is unavailable.
struct UnavailableCatalogue;

impl RawStatusBucketProvider for UnavailableCatalogue {
    fn fetch_envelope(&self, _url: &str) -> Result<Ed25519Envelope, StatusError> {
        Err(StatusError::Transport(
            "HTTPS status catalogue unavailable".into(),
        ))
    }
}

pub async fn reconcile(
    config: DaemonConfig,
    deployment: [u8; 32],
    records: RecordSource,
    roster: Option<EnrollmentRoster>,
    spool: std::path::PathBuf,
    clock: Option<DecisionTimeSource>,
) -> Result<Reconciliation, DaemonError> {
    let inputs = tokio::task::spawn_blocking(move || {
        let (targets, invalid_records) = match records {
            RecordSource::File(path) => {
                let bytes = read_private_record(&path).map_err(|_| {
                    DaemonError::NebulaEnrollment("could not read the private withdrawal record")
                })?;
                (
                    vec![decode_record(&bytes, deployment, history_id(&config)?)?],
                    0,
                )
            }
            RecordSource::Directory(path) => {
                load_directory(&path, deployment, history_id(&config)?)?
            }
        };
        let mut clock = clock.filter(|source| source.sample().is_ok());
        let live_authority = clock
            .as_ref()
            .map(|source| trust_anchors::load_site_authority(&config, &source.decision()));
        let authority = match live_authority {
            Some(Ok(authority)) => authority,
            Some(Err(DaemonError::AuthorityTime(_))) | None => {
                clock = None;
                trust_anchors::load_site_authority_for_retained_denials(&config)?
            }
            Some(Err(error)) => return Err(error),
        };
        let history =
            trust_anchors::open_status_history(&authority.root, config.status_history.as_ref())?;
        let snapshot_path =
            config
                .admission_snapshot_path
                .as_deref()
                .ok_or(DaemonError::NebulaEnrollment(
                    "configure an admission source",
                ))?;
        let (provider, refresh, https_catalogue_unavailable, invalid_catalogue_entries): (
            Option<Arc<dyn StatusBucketProvider>>,
            _,
            _,
            _,
        ) = match (&clock, config.status_source) {
            (None, _) => (None, None, false, 0),
            (Some(source_clock), StatusSourceKind::Https) => {
                let source = trust_anchors::load_admission_snapshot(snapshot_path)
                    .ok()
                    .and_then(|snapshot| {
                        HttpsStatusProvider::for_withdrawal_reconciliation(
                            &snapshot.buckets,
                            history.clone(),
                            source_clock.clone(),
                        )
                        .ok()
                    });
                match source {
                    Some((source, invalid)) => {
                        let source = Arc::new(source);
                        (Some(source.clone()), Some(source), false, invalid)
                    }
                    None => (
                        Some(Arc::new(SignedStatusProvider::new(
                            UnavailableCatalogue,
                            history.clone(),
                        ))),
                        None,
                        true,
                        0,
                    ),
                }
            }
            (Some(_), StatusSourceKind::Snapshot) => {
                let provider = crate::trust::admission_snapshot::build_file_status_provider(
                    snapshot_path,
                    history.clone(),
                )
                .map_err(|source| DaemonError::AdmissionSnapshotLoad {
                    path: snapshot_path.to_path_buf(),
                    source,
                })?;
                (Some(provider), None, false, 0)
            }
        };
        Ok::<_, DaemonError>((
            targets,
            invalid_records,
            provider,
            refresh,
            https_catalogue_unavailable,
            invalid_catalogue_entries,
            history,
            clock,
        ))
    })
    .await
    .map_err(|_| DaemonError::BlockingStartup("load Nebula withdrawal record"))??;
    let (
        targets,
        invalid_records,
        provider,
        refresh,
        https_catalogue_unavailable,
        invalid_catalogue_entries,
        history,
        clock,
    ) = inputs;
    let unavailable_refreshes = match refresh {
        Some(source) => source.refresh().await.unavailable,
        None => 0,
    };
    tokio::task::spawn_blocking(move || {
        let missing_credentials =
            roster.map(|expected| expected.missing_from(deployment, &targets));
        let queries: Vec<_> = targets
            .into_iter()
            .map(|target| (target.subject, target.references))
            .collect();
        let live = provider.zip(clock).map(|(provider, clock)| {
            confirm_recorded_withdrawals(provider.as_ref(), &queries, clock.decision())
        });
        let (outcome, authority_time_unavailable) = match live {
            Some(Ok(outcome)) => (outcome, false),
            None | Some(Err(AgentError::DecisionTime(_))) => {
                // Use the authenticated retained observation time only for
                // negative evidence. This provider cannot fetch or adopt status.
                let retained_time = history.observation_time_floor().map_err(|_| {
                    DaemonError::NebulaEnrollment("could not read the retained withdrawal history")
                })?;
                let provider = SignedStatusProvider::new(UnavailableCatalogue, history);
                let time = DecisionTime::new(Arc::new(FixedClock::new(retained_time)));
                (
                    confirm_recorded_withdrawals(&provider, &queries, time).map_err(|_| {
                        DaemonError::NebulaEnrollment("could not verify retained withdrawals")
                    })?,
                    true,
                )
            }
            Some(Err(_)) => {
                return Err(DaemonError::NebulaEnrollment(
                    "could not verify withdrawal status",
                ))
            }
        };
        let withdrawal_confirmed = !outcome.revoked.is_empty();
        if withdrawal_confirmed {
            let private_spool = spool.symlink_metadata().is_ok_and(|metadata| {
                metadata.is_dir() && metadata.permissions().mode() & 0o077 == 0
            });
            if !private_spool {
                return Err(DaemonError::NebulaEnrollment(
                    "configure a private withdrawal spool directory",
                ));
            }
            NebulaAgent::for_deployment(NebulaAgentConfig::new(spool), deployment)
                .apply_confirmed_withdrawals(&outcome)
                .map_err(|_| {
                    DaemonError::NebulaEnrollment("could not write the withdrawal marker")
                })?;
        }
        Ok(Reconciliation {
            withdrawal_confirmed,
            unavailable_buckets: outcome.unavailable_buckets,
            invalid_references: outcome.invalid_references,
            unavailable_refreshes,
            https_catalogue_unavailable,
            authority_time_unavailable,
            invalid_catalogue_entries,
            records_checked: queries.len(),
            invalid_records,
            missing_credentials,
            withdrawn_subjects: outcome.revoked.len(),
        })
    })
    .await
    .map_err(|_| DaemonError::BlockingStartup("reconcile Nebula withdrawal"))?
}
