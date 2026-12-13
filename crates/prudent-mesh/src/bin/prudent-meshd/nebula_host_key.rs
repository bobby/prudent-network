//! Device-side host key authorization and issuer-side bounded input.
use std::{fs::File, io::Read, path::Path};

use base64::{engine::general_purpose::STANDARD, Engine};
use prudent_core::{
    identity::KeySetBytes,
    nebula_host_key::{self, MAX_NEBULA_HOST_AUTHORIZATION_BYTES},
};
use prudent_mesh::daemon::{load_keyset, DaemonError};

use super::{nebula_deployment, publish_new_file};

const MAX_PUBLIC_KEY_FILE_BYTES: usize = 192;

fn read(path: &Path, limit: usize) -> Result<Vec<u8>, DaemonError> {
    let invalid = || DaemonError::NebulaEnrollment("could not read bounded host key input");
    if !path.symlink_metadata().map_err(|_| invalid())?.is_file() {
        return Err(invalid());
    }
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|_| invalid())?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid())?;
    if bytes.is_empty() || bytes.len() > limit {
        return Err(invalid());
    }
    Ok(bytes)
}

fn read_nebula_public_key(path: &Path) -> Result<[u8; 32], DaemonError> {
    let invalid = || DaemonError::NebulaEnrollment("expected an upstream Nebula X25519 public key");
    let bytes = read(path, MAX_PUBLIC_KEY_FILE_BYTES)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| invalid())?;
    let mut lines = text.lines();
    if lines.next() != Some("-----BEGIN NEBULA X25519 PUBLIC KEY-----") {
        return Err(invalid());
    }
    let encoded = lines.next().ok_or_else(invalid)?;
    if lines.next() != Some("-----END NEBULA X25519 PUBLIC KEY-----") || lines.next().is_some() {
        return Err(invalid());
    }
    STANDARD
        .decode(encoded)
        .map_err(|_| invalid())?
        .try_into()
        .map_err(|_| invalid())
}

pub fn authorize(
    deployment: &str,
    keys_dir: &Path,
    public_key: &Path,
    out: &Path,
) -> Result<(), DaemonError> {
    let deployment = nebula_deployment(deployment)?;
    let public = read_nebula_public_key(public_key)?;
    let member = load_keyset(keys_dir)?;
    let authorization = nebula_host_key::authorize(&deployment, &public, &member)
        .map_err(|_| DaemonError::NebulaEnrollment("cannot authorize the Nebula host key"))?;
    publish_new_file(out, &authorization).map_err(DaemonError::NebulaEnrollmentOutput)
}

pub fn verify(
    path: &Path,
    deployment: &[u8; 32],
    member: &KeySetBytes,
) -> Result<[u8; 32], DaemonError> {
    let wire = read(path, MAX_NEBULA_HOST_AUTHORIZATION_BYTES)?;
    nebula_host_key::verify(&wire, deployment, member).map_err(|_| {
        DaemonError::NebulaEnrollment("host key is not authorized for this member and deployment")
    })
}
