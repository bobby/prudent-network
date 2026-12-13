//! Dedicated Nebula host key authorization (ADR-0159).
use alloc::vec::Vec;
use dcbor::{ByteString, CBORCase, CBOR};
use thiserror::Error;

use crate::{
    codec::{cbor, cose::HybridEnvelope44, CoseContext, CosePurpose},
    identity::{KeySetBytes, SecretKeyBundle},
};

pub const MAX_NEBULA_HOST_AUTHORIZATION_BYTES: usize = 4096;
const HOST_KEY_PAYLOAD_BYTES: usize = 34;

#[derive(Debug, Error)]
#[error("invalid Nebula host key authorization")]
pub struct NebulaHostKeyError;

fn binding(deployment: &[u8; 32], member: &KeySetBytes) -> Result<[u8; 64], NebulaHostKeyError> {
    if *deployment == [0; 32] {
        return Err(NebulaHostKeyError);
    }
    let thumbprint = member.thumbprint().map_err(|_| NebulaHostKeyError)?;
    let mut binding = [0; 64];
    binding[..32].copy_from_slice(deployment);
    binding[32..].copy_from_slice(&thumbprint.0);
    Ok(binding)
}

fn context(binding: &[u8; 64]) -> Result<CoseContext<'_>, NebulaHostKeyError> {
    CoseContext::with_binding(CosePurpose::NebulaHostKey, binding).map_err(|_| NebulaHostKeyError)
}

fn require_dedicated(host: &[u8; 32], member: &KeySetBytes) -> Result<(), NebulaHostKeyError> {
    if *host == [0; 32] || *host == member.x25519 {
        return Err(NebulaHostKeyError);
    }
    Ok(())
}

pub fn authorize(
    deployment: &[u8; 32],
    host: &[u8; 32],
    member: &SecretKeyBundle,
) -> Result<Vec<u8>, NebulaHostKeyError> {
    let public = KeySetBytes::from(&member.public_keys());
    require_dedicated(host, &public)?;
    let binding = binding(deployment, &public)?;
    let payload = CBOR::from(ByteString::from(host.as_slice())).to_cbor_data();
    HybridEnvelope44::sign(payload, context(&binding)?, &member.ed25519, &member.mldsa)
        .and_then(|envelope| envelope.encode())
        .map_err(|_| NebulaHostKeyError)
}

/// Verify a host key against the exact membership keyset the issuer has authorized.
pub fn verify(
    wire: &[u8],
    deployment: &[u8; 32],
    member: &KeySetBytes,
) -> Result<[u8; 32], NebulaHostKeyError> {
    let binding = binding(deployment, member)?;
    let envelope = HybridEnvelope44::decode_with_limit(wire, MAX_NEBULA_HOST_AUTHORIZATION_BYTES)
        .map_err(|_| NebulaHostKeyError)?;
    let payload = cbor::decode_with_limit(&envelope.payload, HOST_KEY_PAYLOAD_BYTES)
        .map_err(|_| NebulaHostKeyError)?;
    let CBORCase::ByteString(host) = payload.into_case() else {
        return Err(NebulaHostKeyError);
    };
    let host = host.data().try_into().map_err(|_| NebulaHostKeyError)?;
    require_dedicated(&host, member)?;
    envelope
        .verify_bytes(context(&binding)?, &member.ed25519, &member.mldsa)
        .map_err(|_| NebulaHostKeyError)?;
    Ok(host)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::derive_keyset_from_seed;

    #[test]
    fn authorization_binds_the_full_member_even_if_signing_keys_are_reused() {
        let (public, secrets) = derive_keyset_from_seed([0x30; 32]);
        let member = KeySetBytes::from(&public);
        let deployment = [0x31; 32];
        let host = [0x32; 32];
        let wire = authorize(&deployment, &host, &secrets).unwrap();
        assert_eq!(
            wire,
            include_bytes!("../../../spec/vectors/nebula-host-key/authorization.cbor")
        );
        assert_eq!(verify(&wire, &deployment, &member).unwrap(), host);
        let mut changed = member;
        changed.x25519 = [0x33; 32];
        assert!(verify(&wire, &deployment, &changed).is_err());
    }
}
