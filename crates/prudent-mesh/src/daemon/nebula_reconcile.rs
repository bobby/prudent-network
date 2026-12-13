//! Operator-held enrollment records and negative-only Nebula reconciliation.

use std::{fs::File, io::Read, os::unix::fs::PermissionsExt, path::Path, sync::Arc};

use prudent_admission::{
    agents::{
        confirm_subject_withdrawal,
        nebula::{NebulaAgent, NebulaAgentConfig},
    },
    verifier::{HttpsStatusProvider, KnownStatusRef, KnownStatusReferences, StatusBucketProvider},
};
use prudent_core::{
    clock::{Clock, DecisionTime},
    credentials::{DidUri, StatusListRef},
    identity::PubkeyThumbprint,
};
use serde::{Deserialize, Serialize};

use super::{config::StatusSourceKind, trust_anchors, DaemonConfig, DaemonError};

const MAX_RECORD_BYTES: usize = 256 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WithdrawalRecord {
    version: u8,
    deployment: [u8; 32],
    status_history_id: String,
    subject: [u8; 32],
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
        version: 1,
        deployment,
        status_history_id: history_id(config)?.to_owned(),
        subject: verified.claim.subject_pubkey_thumbprint.0,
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

pub async fn reconcile(
    config: DaemonConfig,
    deployment: [u8; 32],
    record_path: std::path::PathBuf,
    spool: std::path::PathBuf,
    clock: Arc<dyn Clock>,
) -> Result<Reconciliation, DaemonError> {
    let source_clock = clock.clone();
    let (subject, references, provider, refresh) = tokio::task::spawn_blocking(move || {
        let bytes = read_private_record(&record_path).map_err(|_| {
            DaemonError::NebulaEnrollment("could not read the private withdrawal record")
        })?;
        let record: WithdrawalRecord = serde_json::from_slice(&bytes)
            .map_err(|_| DaemonError::NebulaEnrollment("invalid withdrawal record"))?;
        if record.version != 1
            || record.deployment != deployment
            || record.status_history_id != history_id(&config)?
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
                    let reference = StatusListRef::new(entry.url, entry.bucket, entry.index)
                        .map_err(|_| {
                            DaemonError::NebulaEnrollment("invalid withdrawal bucket reference")
                        })?;
                    Ok(KnownStatusRef { issuer, reference })
                })
                .collect::<Result<Vec<_>, DaemonError>>()?,
        )
        .map_err(|_| DaemonError::NebulaEnrollment("invalid withdrawal references"))?;
        let time = DecisionTime::new(source_clock.clone());
        let authority = trust_anchors::load_site_authority(&config, &time)?;
        let history =
            trust_anchors::open_status_history(&authority.root, config.status_history.as_ref())?;
        let snapshot_path =
            config
                .admission_snapshot_path
                .as_deref()
                .ok_or(DaemonError::NebulaEnrollment(
                    "configure an admission source",
                ))?;
        let (provider, refresh): (Arc<dyn StatusBucketProvider>, _) = match config.status_source {
            StatusSourceKind::Https => {
                let snapshot = trust_anchors::load_admission_snapshot(snapshot_path)?;
                let source = Arc::new(
                    HttpsStatusProvider::new(&snapshot.buckets, history, source_clock).map_err(
                        |source| DaemonError::HttpsStatus {
                            source: Box::new(source),
                        },
                    )?,
                );
                (source.clone(), Some(source))
            }
            StatusSourceKind::Snapshot => {
                let provider = crate::trust::admission_snapshot::build_file_status_provider(
                    snapshot_path,
                    history,
                )
                .map_err(|source| DaemonError::AdmissionSnapshotLoad {
                    path: snapshot_path.to_path_buf(),
                    source,
                })?;
                (provider, None)
            }
        };
        Ok((
            PubkeyThumbprint(record.subject),
            references,
            provider,
            refresh,
        ))
    })
    .await
    .map_err(|_| DaemonError::BlockingStartup("load Nebula withdrawal record"))??;
    let unavailable_refreshes = match refresh {
        Some(source) => source.refresh().await.unavailable,
        None => 0,
    };
    tokio::task::spawn_blocking(move || {
        let outcome = confirm_subject_withdrawal(
            provider.as_ref(),
            subject,
            &references,
            DecisionTime::new(clock),
        )
        .map_err(|_| DaemonError::NebulaEnrollment("could not verify withdrawal status"))?;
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
            NebulaAgent::new(NebulaAgentConfig::new(spool))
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
        })
    })
    .await
    .map_err(|_| DaemonError::BlockingStartup("reconcile Nebula withdrawal"))?
}
