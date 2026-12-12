use std::{fs::File, io::Read, path::Path};

use prudent_core::{
    identity::KeySetBytes,
    nebula_withdrawals::{
        WithdrawalSnapshot, MAX_NEBULA_FINGERPRINTS, MAX_SIGNED_NEBULA_WITHDRAWALS_BYTES,
    },
};
use prudent_mesh::daemon::{load_keyset, trust_anchors::load_site_root_pubkey, DaemonError};
use serde::{Deserialize, Serialize};

const MAX_INVENTORY_JSON_BYTES: usize = 5 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("could not read or publish the Nebula withdrawal artifact: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid inventory JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Snapshot(#[from] prudent_core::nebula_withdrawals::WithdrawalSnapshotError),
    #[error("invalid 32-byte lowercase hexadecimal deployment ID or fingerprint")]
    Hex,
    #[error("artifact exceeds its Nebula withdrawal size limit")]
    TooLarge,
    #[error("publisher pin does not match the configured signing keyset")]
    WrongPublisher,
}

fn cmd_error(error: impl Into<Error>) -> DaemonError {
    DaemonError::NebulaWithdrawalTool(error.into().to_string())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct InventoryOutput {
    generation: u64,
    pki: Blocklist,
    withdrawn_subjects_without_records: u32,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Blocklist {
    blocklist: Vec<String>,
}

fn parse_identifier(value: &str) -> Result<[u8; 32], Error> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(value, &mut bytes).map_err(|_| Error::Hex)?;
    if value.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Err(Error::Hex);
    }
    Ok(bytes)
}

fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err(Error::TooLarge);
    }
    Ok(bytes)
}

pub fn sign(
    snapshot: &Path,
    deployment: &str,
    publisher: &Path,
    keys: &Path,
    out: &Path,
) -> Result<(), DaemonError> {
    let keys = load_keyset(keys)?;
    let publisher = load_site_root_pubkey(publisher)?;
    if KeySetBytes::from(&keys.public_keys()) != publisher.root_keyset {
        return Err(cmd_error(Error::WrongPublisher));
    }
    let bytes = read_bounded(snapshot, MAX_INVENTORY_JSON_BYTES).map_err(cmd_error)?;
    let raw: InventoryOutput = serde_json::from_slice(&bytes).map_err(cmd_error)?;
    if raw.pki.blocklist.len() > MAX_NEBULA_FINGERPRINTS {
        return Err(cmd_error(Error::TooLarge));
    }
    let snapshot = WithdrawalSnapshot {
        deployment_id: parse_identifier(deployment).map_err(cmd_error)?,
        generation: raw.generation,
        withdrawn_subjects_without_records: raw.withdrawn_subjects_without_records,
        fingerprints: raw
            .pki
            .blocklist
            .iter()
            .map(|value| parse_identifier(value))
            .collect::<Result<_, _>>()
            .map_err(cmd_error)?,
    };
    let signed = snapshot.sign(&keys).map_err(cmd_error)?;
    super::publish_new_file(out, &signed).map_err(cmd_error)
}

pub fn verify(signed: &Path, deployment: &str, publisher: &Path) -> Result<(), DaemonError> {
    let publisher = load_site_root_pubkey(publisher)?;
    let deployment = parse_identifier(deployment).map_err(cmd_error)?;
    let signed = read_bounded(signed, MAX_SIGNED_NEBULA_WITHDRAWALS_BYTES).map_err(cmd_error)?;
    let snapshot = WithdrawalSnapshot::verify(&signed, &deployment, &publisher.root_keyset)
        .map_err(cmd_error)?;
    let output = InventoryOutput {
        generation: snapshot.generation,
        pki: Blocklist {
            blocklist: snapshot.fingerprints.into_iter().map(hex::encode).collect(),
        },
        withdrawn_subjects_without_records: snapshot.withdrawn_subjects_without_records,
    };
    let json = serde_json::to_string(&output).map_err(cmd_error)?;
    println!("{json}");
    Ok(())
}
