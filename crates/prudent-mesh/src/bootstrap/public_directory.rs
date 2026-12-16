//! Credential-free public discovery directories signed by a pinned Site.
use std::{fs::File, io::Read, path::Path};

use prudent_core::{
    address::NetworkGid,
    clock::{DecisionTime, DecisionTimeError},
    codec::{cose::HybridEnvelope44, CoseContext, CosePurpose},
    identity::{KeySetBytes, SecretKeyBundle},
};

use super::{types::MAX_SIGNED_BOOTSTRAP_ENVELOPE_BYTES, BootstrapError, BootstrapList};
use crate::trust::SiteRootPubkey;

#[derive(Debug, thiserror::Error)]
pub enum PublicDirectoryError {
    #[error(transparent)]
    Bootstrap(#[from] BootstrapError),
    #[error(transparent)]
    Envelope(#[from] prudent_core::codec::cose::EnvelopeError),
    #[error(transparent)]
    Context(#[from] prudent_core::codec::cose_context::CoseContextError),
    #[error(transparent)]
    Time(#[from] DecisionTimeError),
    #[error("public bootstrap directory file: {0}")]
    Io(#[from] std::io::Error),
    #[error("public bootstrap directory exceeds the byte cap")]
    TooLarge,
    #[error("public bootstrap network ID differs from the configured ID")]
    WrongNetwork,
    #[error("public bootstrap directory is not yet valid")]
    Future,
    #[error("public bootstrap directory entries must omit comments")]
    Comment,
    #[error("public bootstrap signing keys do not match the selected Site pin")]
    WrongSigner,
    #[error("public bootstrap payload is not canonical")]
    Noncanonical,
}

fn binding(site: &SiteRootPubkey) -> Vec<u8> {
    let mut bytes = b"prudent-public-bootstrap-v1\0".to_vec();
    bytes.extend_from_slice(site.site_did.as_str().as_bytes());
    bytes
}

fn validate_public_list(list: &BootstrapList) -> Result<(), PublicDirectoryError> {
    list.validate()?;
    if list.peers.iter().any(|peer| peer.comment.is_some()) {
        return Err(PublicDirectoryError::Comment);
    }
    Ok(())
}

/// Sign a discovery directory for distribution to peers that already have the Site pin.
pub fn sign_public_directory(
    list: &BootstrapList,
    site: &SiteRootPubkey,
    secrets: &SecretKeyBundle,
) -> Result<Vec<u8>, PublicDirectoryError> {
    validate_public_list(list)?;
    let keys = KeySetBytes::from(&secrets.public_keys());
    if keys.ed25519 != site.root_keyset.ed25519 || keys.mldsa != site.root_keyset.mldsa {
        return Err(PublicDirectoryError::WrongSigner);
    }
    let payload = list.encode();
    if payload.len() > super::MAX_BOOTSTRAP_LIST_BYTES {
        return Err(PublicDirectoryError::TooLarge);
    }
    let binding = binding(site);
    let context = CoseContext::with_binding(CosePurpose::BootstrapList, &binding)?;
    Ok(HybridEnvelope44::sign(payload, context, &secrets.ed25519, &secrets.mldsa)?.encode()?)
}

/// Verify a public directory using caller-provisioned Site and network pins.
pub fn verify_public_directory(
    bytes: &[u8],
    site: &SiteRootPubkey,
    expected_network: NetworkGid,
    time: &DecisionTime,
) -> Result<BootstrapList, PublicDirectoryError> {
    let envelope = HybridEnvelope44::decode_with_limit(bytes, MAX_SIGNED_BOOTSTRAP_ENVELOPE_BYTES)?;
    let binding = binding(site);
    let context = CoseContext::with_binding(CosePurpose::BootstrapList, &binding)?;
    envelope.verify_bytes(context, &site.root_keyset.ed25519, &site.root_keyset.mldsa)?;
    let list = BootstrapList::decode(&envelope.payload)?;
    validate_public_list(&list)?;
    if list.encode() != envelope.payload {
        return Err(PublicDirectoryError::Noncanonical);
    }
    if list.network_gid != expected_network {
        return Err(PublicDirectoryError::WrongNetwork);
    }
    if time.check_interval_until(list.valid_until)?.earliest_ms() < list.valid_from {
        return Err(PublicDirectoryError::Future);
    }
    Ok(list)
}

pub fn load_public_directory(
    path: &Path,
    site: &SiteRootPubkey,
    expected_network: NetworkGid,
    time: &DecisionTime,
) -> Result<BootstrapList, PublicDirectoryError> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_SIGNED_BOOTSTRAP_ENVELOPE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_SIGNED_BOOTSTRAP_ENVELOPE_BYTES {
        return Err(PublicDirectoryError::TooLarge);
    }
    verify_public_directory(&bytes, site, expected_network, time)
}
