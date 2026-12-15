//! Operator provisioning for the daemon's pinned checkpoint history.

use std::{
    fs::File,
    io::{self, Read},
    path::Path,
};

use prudent_admission::transparency::{
    proof::MAX_CHECKPOINT_BYTES, CheckpointHistory, CheckpointHistoryError, SignedCheckpoint,
    MAX_CONSISTENCY_HASHES,
};
use prudent_core::clock::DecisionTime;

use super::{config::CheckpointHistoryConfig, DaemonError};

/// Resolve the configured history and ensure it belongs to the expected log.
pub fn configured_history(
    config: &super::config::DaemonConfig,
) -> Result<&CheckpointHistoryConfig, DaemonError> {
    use super::config::ConfigError;
    let history = config
        .checkpoint_history
        .as_ref()
        .ok_or(ConfigError::MissingCheckpointHistory)?;
    let path = config
        .admission_snapshot_path
        .as_ref()
        .ok_or(ConfigError::CheckpointHistoryNeedsSnapshot)?;
    let snapshot =
        prudent_admission::verifier::AdmissionSnapshot::load_from_file(path).map_err(|source| {
            DaemonError::AdmissionSnapshotLoad {
                path: path.clone(),
                source,
            }
        })?;
    check_log(history, snapshot.log_id)?;
    Ok(history)
}

pub(super) fn check_log(
    config: &CheckpointHistoryConfig,
    log_id: [u8; 32],
) -> Result<(), DaemonError> {
    if config.pin()?.id().0 != log_id {
        return Err(DaemonError::CheckpointLogMismatch);
    }
    Ok(())
}

/// Open the configured history and bind a C2SP HTTPS source to its pin.
#[cfg(all(unix, not(madsim)))]
pub fn tile_source(
    config: &CheckpointHistoryConfig,
    log_url: &str,
) -> Result<prudent_admission::transparency::CheckpointTileSource, DaemonError> {
    tile_source_with_history(config, log_url, std::sync::Arc::new(open(config)?))
}

#[cfg(all(unix, not(madsim)))]
pub(super) fn tile_source_with_history(
    config: &CheckpointHistoryConfig,
    log_url: &str,
    history: std::sync::Arc<CheckpointHistory>,
) -> Result<prudent_admission::transparency::CheckpointTileSource, DaemonError> {
    prudent_admission::transparency::CheckpointTileSource::new(log_url, config.pin()?, history)
        .map_err(|source| DaemonError::CheckpointRefresh(Box::new(source)))
}

/// Fingerprint the authenticated history for an operator's recovery comparison.
pub fn fingerprint(config: &CheckpointHistoryConfig) -> Result<[u8; 32], DaemonError> {
    open(config)?
        .durable_fingerprint()
        .map_err(|source| store_error(config, source))
}

pub(super) fn open(config: &CheckpointHistoryConfig) -> Result<CheckpointHistory, DaemonError> {
    CheckpointHistory::open_existing(&config.path, config.pin()?)
        .map_err(|source| store_error(config, source))
}

/// Initialize a new history using a separately acquired checkpoint and its
/// trusted observation time. The initial note must authenticate to the pin.
pub fn initialize(
    config: &CheckpointHistoryConfig,
    note: &Path,
    observed_at_seconds: u64,
    time: DecisionTime,
) -> Result<(), DaemonError> {
    let pin = config.pin()?;
    let note = read_bounded(note, MAX_CHECKPOINT_BYTES)?;
    if observed_at_seconds > time.interval()?.earliest_ms() / 1_000 {
        return Err(DaemonError::CheckpointObservationInFuture);
    }
    CheckpointHistory::initialize(&config.path, &pin, &note, observed_at_seconds)
        .map_err(|source| store_error(config, source))
}

/// Advance an existing history. The proof file contains ordered, consecutive
/// 32-byte hashes of an RFC 6962 consistency path, with no framing.
pub fn advance(
    config: &CheckpointHistoryConfig,
    note: &Path,
    proof_path: &Path,
    time: DecisionTime,
) -> Result<SignedCheckpoint, DaemonError> {
    let note = read_bounded(note, MAX_CHECKPOINT_BYTES)?;
    let proof = read_bounded(proof_path, MAX_CONSISTENCY_HASHES * 32)?;
    let (hashes, remainder) = proof.as_chunks::<32>();
    if !remainder.is_empty() {
        return Err(input_error(
            proof_path,
            io::Error::new(
                io::ErrorKind::InvalidData,
                "expected consecutive 32-byte hashes",
            ),
        ));
    }
    open(config)?
        .observe(&note, hashes, time)
        .map_err(|source| store_error(config, source))
}

fn read_bounded(path: &Path, cap: usize) -> Result<Vec<u8>, DaemonError> {
    let file = File::open(path).map_err(|source| input_error(path, source))?;
    let mut bytes = Vec::new();
    file.take(cap as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| input_error(path, source))?;
    if bytes.len() > cap {
        return Err(input_error(
            path,
            io::Error::new(
                io::ErrorKind::InvalidData,
                "checkpoint input exceeds size limit",
            ),
        ));
    }
    Ok(bytes)
}

fn input_error(path: &Path, source: io::Error) -> DaemonError {
    DaemonError::CheckpointInput {
        path: path.to_path_buf(),
        source,
    }
}

fn store_error(config: &CheckpointHistoryConfig, source: CheckpointHistoryError) -> DaemonError {
    DaemonError::CheckpointHistory {
        path: config.path.clone(),
        source: Box::new(source),
    }
}
