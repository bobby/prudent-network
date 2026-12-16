//! Hybrid approval of an exact device and status slot for addition or rotation.

use alloc::vec::Vec;

use dcbor::{Map, CBOR};
use thiserror::Error;

use super::{
    extract_bytes32, extract_protocol_version, extract_u64, insert_bytes,
    member_vc::decode_status_list_ref, open_map_with_limit, AdmissionAudience, CredentialError,
    MemberCredentialDigest, StatusListRef,
};
use crate::{
    clock::TimeInterval,
    codec::{
        cose::{EnvelopeError, HybridEnvelope44},
        CosePurpose,
    },
    identity::{KeySetBytes, PubkeyThumbprint, SecretKeyBundle},
};

const MAX_APPROVAL_PAYLOAD: usize = 1024;
pub const MAX_DEVICE_APPROVAL_BYTES: usize = 4096;
pub const MAX_DEVICE_APPROVAL_VALIDITY_MS: u64 = 600_000;

/// The caller selects which action the device is authorizing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceApprovalAction {
    Add,
    Rotate,
}

impl DeviceApprovalAction {
    fn purpose(self) -> CosePurpose {
        match self {
            Self::Add => CosePurpose::DeviceAddition,
            Self::Rotate => CosePurpose::DeviceRotation,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceApproval {
    pub member: MemberCredentialDigest,
    pub device: PubkeyThumbprint,
    pub status: StatusListRef,
    pub issued_at: u64,
    pub valid_until: u64,
}

#[derive(Debug, Error)]
pub enum DeviceApprovalError {
    #[error(transparent)]
    Codec(#[from] CredentialError),
    #[error(transparent)]
    Envelope(#[from] EnvelopeError),
    #[error("device approval contains unsupported fields or encoding")]
    Profile,
    #[error("device approval is outside its permitted approval interval")]
    Time,
}

impl DeviceApproval {
    pub fn encode_payload(&self) -> Vec<u8> {
        let mut map = Map::new();
        map.insert("v", 1u64);
        insert_bytes(&mut map, "member", &self.member.0);
        insert_bytes(&mut map, "device", self.device.as_bytes());
        map.insert("status_list_ref", self.status.to_map());
        map.insert("issued_at", self.issued_at);
        map.insert("valid_until", self.valid_until);
        CBOR::from(map).to_cbor_data()
    }

    fn check_window(&self, now: TimeInterval) -> Result<(), DeviceApprovalError> {
        if self.valid_until <= self.issued_at
            || self.valid_until - self.issued_at > MAX_DEVICE_APPROVAL_VALIDITY_MS
            || now.earliest_ms() < self.issued_at
            || now.latest_ms() >= self.valid_until
        {
            return Err(DeviceApprovalError::Time);
        }
        Ok(())
    }

    /// Use the already enrolled device's own keys to approve a fresh device.
    pub fn sign(
        &self,
        action: DeviceApprovalAction,
        audience: AdmissionAudience,
        enrolled: &SecretKeyBundle,
    ) -> Result<Vec<u8>, DeviceApprovalError> {
        self.check_window(TimeInterval::at(self.issued_at))?;
        if self.status.bucket_url.is_empty()
            || self.status.bucket_url.len() > super::MAX_BUCKET_URL_LEN
        {
            return Err(DeviceApprovalError::Profile);
        }
        let envelope = HybridEnvelope44::sign(
            self.encode_payload(),
            audience.context(action.purpose()),
            &enrolled.ed25519,
            &enrolled.mldsa,
        )?;
        Ok(envelope.encode()?)
    }

    /// The verifier supplies the configured audience and the current
    /// membership credential's authenticated full key set.
    pub fn verify(
        wire: &[u8],
        action: DeviceApprovalAction,
        audience: AdmissionAudience,
        approver: &KeySetBytes,
        now: TimeInterval,
    ) -> Result<Self, DeviceApprovalError> {
        let envelope = HybridEnvelope44::decode_with_limit(wire, MAX_DEVICE_APPROVAL_BYTES)?;
        let map = open_map_with_limit(&envelope.payload, MAX_APPROVAL_PAYLOAD)?;
        extract_protocol_version(&map, 1)?;
        let claim = Self {
            member: MemberCredentialDigest(extract_bytes32(&map, "member")?),
            device: PubkeyThumbprint(extract_bytes32(&map, "device")?),
            status: decode_status_list_ref(&map)?,
            issued_at: extract_u64(&map, "issued_at")?,
            valid_until: extract_u64(&map, "valid_until")?,
        };
        if claim.status.bucket_url.is_empty() || claim.encode_payload() != envelope.payload {
            return Err(DeviceApprovalError::Profile);
        }
        claim.check_window(now)?;
        envelope.verify_bytes(
            audience.context(action.purpose()),
            &approver.ed25519,
            &approver.mldsa,
        )?;
        Ok(claim)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::derive_keyset_from_seed;

    #[test]
    fn reproduces_the_independent_device_addition() {
        let (keys, device) = derive_keyset_from_seed([0x71; 32]);
        let audience = AdmissionAudience::new([0x21; 32]).unwrap();
        let claim = DeviceApproval {
            member: MemberCredentialDigest([0x31; 32]),
            device: PubkeyThumbprint([0x32; 32]),
            status: StatusListRef::new("https://site.example/status/0.cbor", 0, 5).unwrap(),
            issued_at: 1_700_000_000_000,
            valid_until: 1_700_000_600_000,
        };
        let wire = claim
            .sign(DeviceApprovalAction::Add, audience, &device)
            .unwrap();
        assert_eq!(
            wire.as_slice(),
            include_bytes!("../../../../spec/vectors/device-addition/approval.cbor")
        );
        let keys = KeySetBytes::from(&keys);
        let now = TimeInterval::at(claim.issued_at);
        assert_eq!(
            DeviceApproval::verify(&wire, DeviceApprovalAction::Add, audience, &keys, now).unwrap(),
            claim
        );
        let foreign = AdmissionAudience::new([0x22; 32]).unwrap();
        assert!(
            DeviceApproval::verify(&wire, DeviceApprovalAction::Add, foreign, &keys, now).is_err()
        );
        assert!(matches!(
            DeviceApproval::verify(
                &wire,
                DeviceApprovalAction::Add,
                audience,
                &keys,
                TimeInterval::at(claim.valid_until)
            ),
            Err(DeviceApprovalError::Time)
        ));
        let rotation = claim
            .sign(DeviceApprovalAction::Rotate, audience, &device)
            .unwrap();
        assert_eq!(
            rotation.as_slice(),
            include_bytes!("../../../../spec/vectors/device-addition/rotation.cbor")
        );
        assert_eq!(
            DeviceApproval::verify(
                &rotation,
                DeviceApprovalAction::Rotate,
                audience,
                &keys,
                now
            )
            .unwrap(),
            claim
        );
        assert!(
            DeviceApproval::verify(&rotation, DeviceApprovalAction::Add, audience, &keys, now)
                .is_err()
        );
        assert!(
            DeviceApproval::verify(&wire, DeviceApprovalAction::Rotate, audience, &keys, now)
                .is_err()
        );
        assert!(DeviceApproval::verify(
            &rotation,
            DeviceApprovalAction::Rotate,
            foreign,
            &keys,
            now
        )
        .is_err());
        let mut insufficient = keys;
        insufficient.mldsa[0] ^= 1;
        assert!(DeviceApproval::verify(
            &wire,
            DeviceApprovalAction::Add,
            audience,
            &insufficient,
            now
        )
        .is_err());
    }
}
