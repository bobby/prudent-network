//! Native bindings for the device-held part of Prudent enrollment.

use prudent_core::{
    credentials::DidUri,
    identity::{derive_keyset_from_seed, KeySetBytes, SecretKeyBundle},
    nebula_host_key, oid4vci,
};
use thiserror::Error;
use zeroize::Zeroizing;

uniffi::setup_scaffolding!();

#[cfg(all(feature = "wallet-https", not(madsim)))]
mod wallet;

/// Public keys in the Prudent member identity. The network encoding is the
/// caller's responsibility. These fields contain raw public key bytes.
#[derive(uniffi::Record)]
pub struct EnrollmentPublicKeys {
    pub ed25519: Vec<u8>,
    pub mldsa: Vec<u8>,
    pub x25519: Vec<u8>,
    pub mlkem: Vec<u8>,
}

#[derive(Debug, Error, uniffi::Error)]
pub enum EnrollmentSignerError {
    #[error("invalid device seed length")]
    Seed,
    #[error("invalid approved issuer DID")]
    Issuer,
    #[error("could not create the enrollment challenge proof")]
    Proof,
    #[error("invalid deployment identifier")]
    Deployment,
    #[error("invalid Nebula public key PEM")]
    HostKey,
    #[error("could not authorize the Nebula host key")]
    HostAuthorization,
}

/// Holds one device's member signing keys. Native application code owns
/// generation, protected storage and the lifetime of the seed.
#[derive(uniffi::Object)]
pub struct EnrollmentSigner {
    keys: SecretKeyBundle,
    public: KeySetBytes,
    thumbprint: [u8; 32],
}

#[uniffi::export]
impl EnrollmentSigner {
    /// Load the platform-generated 32-byte seed from device-local custody.
    /// Calling code is responsible for clearing its own temporary copy.
    #[uniffi::constructor]
    pub fn new(seed: Vec<u8>) -> Result<Self, EnrollmentSignerError> {
        let seed = Zeroizing::new(seed);
        let seed =
            <&[u8; 32]>::try_from(seed.as_slice()).map_err(|_| EnrollmentSignerError::Seed)?;
        let (public, keys) = derive_keyset_from_seed(*seed);
        let thumbprint = public.thumbprint().0;
        Ok(Self {
            keys,
            public: KeySetBytes::from(&public),
            thumbprint,
        })
    }

    /// Return the complete identifier presented to the enrollment witness.
    pub fn thumbprint(&self) -> Vec<u8> {
        self.thumbprint.to_vec()
    }

    pub fn public_keys(&self) -> EnrollmentPublicKeys {
        EnrollmentPublicKeys {
            ed25519: self.public.ed25519.to_vec(),
            mldsa: self.public.mldsa.clone(),
            x25519: self.public.x25519.to_vec(),
            mlkem: self.public.mlkem.clone(),
        }
    }

    /// Sign the challenge for the issuer selected in trusted configuration.
    /// Returns the raw COSE envelope to encode in the credential request.
    pub fn credential_proof(
        &self,
        issuer_did: String,
        nonce: String,
    ) -> Result<Vec<u8>, EnrollmentSignerError> {
        let nonce = Zeroizing::new(nonce);
        let issuer_did = DidUri::new(issuer_did).map_err(|_| EnrollmentSignerError::Issuer)?;
        oid4vci::sign_proof(&nonce, &issuer_did, &self.keys.ed25519)
            .map_err(|_| EnrollmentSignerError::Proof)
    }

    /// Authorize a locally generated Nebula public key for a configured
    /// deployment. The Nebula private key stays inside the VPN client.
    pub fn authorize_nebula_host(
        &self,
        deployment: Vec<u8>,
        public_pem: Vec<u8>,
    ) -> Result<Vec<u8>, EnrollmentSignerError> {
        let deployment: [u8; 32] = deployment
            .as_slice()
            .try_into()
            .map_err(|_| EnrollmentSignerError::Deployment)?;
        let public = nebula_host_key::parse_public_key_pem(&public_pem)
            .map_err(|_| EnrollmentSignerError::HostKey)?;
        nebula_host_key::authorize(&deployment, &public, &self.keys)
            .map_err(|_| EnrollmentSignerError::HostAuthorization)
    }
}
