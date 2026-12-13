//! Device-side host key authorization and issuer-side bounded input.
use std::{fs::File, io::Read, path::Path};

use prudent_core::{
    identity::KeySetBytes,
    nebula_host_key::{self, MAX_NEBULA_HOST_AUTHORIZATION_BYTES, MAX_NEBULA_PUBLIC_KEY_PEM_BYTES},
};
use prudent_mesh::daemon::{load_keyset, DaemonError};

use super::{nebula_deployment, publish_new_file};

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

pub fn authorize(
    deployment: &str,
    keys_dir: &Path,
    public_key: &Path,
    out: &Path,
) -> Result<(), DaemonError> {
    let deployment = nebula_deployment(deployment)?;
    let pem = read(public_key, MAX_NEBULA_PUBLIC_KEY_PEM_BYTES)?;
    let public = nebula_host_key::parse_public_key_pem(&pem).map_err(|_| {
        DaemonError::NebulaEnrollment("expected an upstream Nebula X25519 public key")
    })?;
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
