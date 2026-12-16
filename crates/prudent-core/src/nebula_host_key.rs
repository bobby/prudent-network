//! Dedicated Nebula host key authorization (ADR-0159).
use alloc::vec::Vec;
use base64::{engine::general_purpose::STANDARD, Engine};
use dcbor::{ByteString, CBORCase, CBOR};
use thiserror::Error;

use crate::{
    codec::{cbor, cose::HybridEnvelope44, CoseContext, CosePurpose},
    identity::{KeySetBytes, SecretKeyBundle},
};

pub const MAX_NEBULA_HOST_AUTHORIZATION_BYTES: usize = 4096;
/// Maximum size of the public PEM supplied by the device.
pub const MAX_NEBULA_PUBLIC_KEY_PEM_BYTES: usize = 192;
const HOST_KEY_PAYLOAD_BYTES: usize = 34;

#[derive(Debug, Error)]
#[error("invalid Nebula host key authorization")]
pub struct NebulaHostKeyError;

#[derive(Debug, Error)]
#[error("expected an upstream Nebula X25519 public key")]
pub struct NebulaPublicKeyError;

/// Decode one upstream Nebula X25519 public PEM, as shared by Mobile Nebula
/// or written by nebula-cert. Keep the host private key with the VPN client.
pub fn parse_public_key_pem(pem: &[u8]) -> Result<[u8; 32], NebulaPublicKeyError> {
    if pem.len() > MAX_NEBULA_PUBLIC_KEY_PEM_BYTES {
        return Err(NebulaPublicKeyError);
    }
    let text = core::str::from_utf8(pem).map_err(|_| NebulaPublicKeyError)?;
    let mut lines = text.lines();
    if lines.next() != Some("-----BEGIN NEBULA X25519 PUBLIC KEY-----") {
        return Err(NebulaPublicKeyError);
    }
    let encoded = lines.next().ok_or(NebulaPublicKeyError)?;
    if lines.next() != Some("-----END NEBULA X25519 PUBLIC KEY-----") || lines.next().is_some() {
        return Err(NebulaPublicKeyError);
    }
    let mut key = [0; 32];
    let decoded = STANDARD
        .decode_slice(encoded, &mut key)
        .map_err(|_| NebulaPublicKeyError)?;
    if decoded != key.len() {
        return Err(NebulaPublicKeyError);
    }
    Ok(key)
}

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

/// Create the signed authorization for a device-held member keyset and a
/// separately generated host public key. The caller supplies the deployment ID
/// from its trusted enrollment configuration.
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

    const PUBLIC_PEM: &str = concat!(
        "-----BEGIN NEBULA X25519 PUBLIC KEY-----\n",
        "MjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjI=\n",
        "-----END NEBULA X25519 PUBLIC KEY-----\n",
    );

    #[test]
    fn public_pem_accepts_mobile_share_line_endings() {
        for pem in [
            PUBLIC_PEM.as_bytes(),
            PUBLIC_PEM.trim_end().as_bytes(),
            PUBLIC_PEM.replace('\n', "\r\n").as_bytes(),
        ] {
            assert_eq!(parse_public_key_pem(pem).unwrap(), [0x32; 32]);
        }
    }

    #[test]
    fn public_pem_rejects_other_keys_or_additional_input() {
        for pem in [
            PUBLIC_PEM.replace("PUBLIC", "PRIVATE"),
            PUBLIC_PEM.replace("MjIyMjIy", ""),
            PUBLIC_PEM.replace("MjI=\n", "MjIy\n"),
            PUBLIC_PEM
                .replace("MjI=\n", "MlI=\n")
                .replace("MlI=", "Mz=="),
            PUBLIC_PEM.repeat(2),
        ] {
            assert!(parse_public_key_pem(pem.as_bytes()).is_err());
        }
    }

    #[test]
    fn signing_and_verification_require_a_dedicated_host_key() {
        let (public, secrets) = derive_keyset_from_seed([0x30; 32]);
        let member = KeySetBytes::from(&public);
        let deployment = [0x31; 32];
        let binding = binding(&deployment, &member).unwrap();
        for host in [[0; 32], member.x25519] {
            assert!(authorize(&deployment, &host, &secrets).is_err());

            // Exercise receiver policy independently of the wallet's refusal.
            let payload = CBOR::from(ByteString::from(host.as_slice())).to_cbor_data();
            let wire = HybridEnvelope44::sign(
                payload,
                context(&binding).unwrap(),
                &secrets.ed25519,
                &secrets.mldsa,
            )
            .unwrap()
            .encode()
            .unwrap();
            assert!(verify(&wire, &deployment, &member).is_err());
        }
    }

    #[test]
    fn authorization_binds_the_full_member_even_if_signing_keys_are_reused() {
        let (public, secrets) = derive_keyset_from_seed([0x30; 32]);
        let member = KeySetBytes::from(&public);
        let deployment = [0x31; 32];
        let host = parse_public_key_pem(PUBLIC_PEM.as_bytes()).unwrap();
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
