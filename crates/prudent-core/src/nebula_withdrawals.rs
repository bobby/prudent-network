//! Signed additive receiver state derived from a Nebula issuance inventory (ADR-0151).

use alloc::vec::Vec;
use dcbor::{ByteString, CBORCase, Map, CBOR};

use crate::{
    codec::{
        cbor::{self, CodecError},
        cose::{EnvelopeError, HybridEnvelope44},
        cose_context::{CoseContext, CoseContextError, CosePurpose},
    },
    identity::{KeySetBytes, SecretKeyBundle},
};

pub const MAX_NEBULA_FINGERPRINTS: usize = 65_536;
const MAX_FINGERPRINT_BYTES: usize = MAX_NEBULA_FINGERPRINTS * 32;
const MAX_PAYLOAD_BYTES: usize = MAX_FINGERPRINT_BYTES + 128;
pub const MAX_SIGNED_NEBULA_WITHDRAWALS_BYTES: usize = MAX_PAYLOAD_BYTES + 4096;

#[derive(Debug, thiserror::Error)]
pub enum WithdrawalSnapshotError {
    #[error(transparent)]
    Codec(#[from] CodecError),
    #[error(transparent)]
    Envelope(#[from] EnvelopeError),
    #[error(transparent)]
    Context(#[from] CoseContextError),
    #[error("invalid Nebula withdrawal snapshot field {0}")]
    Field(u64),
    #[error("invalid Nebula withdrawal snapshot map")]
    Map,
    #[error("Nebula withdrawal snapshot does not match the configured deployment")]
    Deployment,
    #[error("Nebula withdrawal snapshot is not canonical")]
    Noncanonical,
}

/// An additive withdrawal snapshot. A receiver still enforces its local generation floor.
#[derive(Debug, PartialEq, Eq)]
pub struct WithdrawalSnapshot {
    pub deployment_id: [u8; 32],
    pub generation: u64,
    pub withdrawn_subjects_without_records: u32,
    pub fingerprints: Vec<[u8; 32]>,
}

impl WithdrawalSnapshot {
    pub fn encode_payload(&self) -> Result<Vec<u8>, WithdrawalSnapshotError> {
        self.validate()?;
        let mut packed = Vec::with_capacity(self.fingerprints.len() * 32);
        for fingerprint in &self.fingerprints {
            packed.extend_from_slice(fingerprint);
        }
        let mut map = Map::new();
        map.insert(0u64, 1u64);
        map.insert(1u64, ByteString::from(self.deployment_id.as_slice()));
        map.insert(2u64, self.generation);
        map.insert(3u64, u64::from(self.withdrawn_subjects_without_records));
        map.insert(4u64, ByteString::from(packed.as_slice()));
        Ok(CBOR::from(map).to_cbor_data())
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, WithdrawalSnapshotError> {
        let cbor = cbor::decode_with_limit(payload, MAX_PAYLOAD_BYTES)?;
        let CBORCase::Map(map) = cbor.into_case() else {
            return Err(WithdrawalSnapshotError::Map);
        };
        if map.len() != 5 || map.get::<u64, u64>(0) != Some(1) {
            return Err(WithdrawalSnapshotError::Map);
        }
        let deployment_id = map
            .get::<u64, ByteString>(1)
            .and_then(|value| value.data().try_into().ok())
            .ok_or(WithdrawalSnapshotError::Field(1))?;
        let generation = map
            .get::<u64, u64>(2)
            .ok_or(WithdrawalSnapshotError::Field(2))?;
        let withdrawn_subjects_without_records = map
            .get::<u64, u64>(3)
            .and_then(|value| value.try_into().ok())
            .ok_or(WithdrawalSnapshotError::Field(3))?;
        let packed = map
            .get::<u64, ByteString>(4)
            .ok_or(WithdrawalSnapshotError::Field(4))?;
        if packed.data().len() > MAX_FINGERPRINT_BYTES || packed.data().len() % 32 != 0 {
            return Err(WithdrawalSnapshotError::Field(4));
        }
        let mut fingerprints = Vec::with_capacity(packed.data().len() / 32);
        for bytes in packed.data().chunks_exact(32) {
            let mut fingerprint = [0; 32];
            fingerprint.copy_from_slice(bytes);
            fingerprints.push(fingerprint);
        }
        let snapshot = Self {
            deployment_id,
            generation,
            withdrawn_subjects_without_records,
            fingerprints,
        };
        if snapshot.encode_payload()? != payload {
            return Err(WithdrawalSnapshotError::Noncanonical);
        }
        Ok(snapshot)
    }

    pub fn sign(&self, keys: &SecretKeyBundle) -> Result<Vec<u8>, WithdrawalSnapshotError> {
        let context =
            CoseContext::with_binding(CosePurpose::NebulaWithdrawals, &self.deployment_id)?;
        let envelope =
            HybridEnvelope44::sign(self.encode_payload()?, context, &keys.ed25519, &keys.mldsa)?;
        Ok(envelope.encode()?)
    }

    pub fn verify(
        bytes: &[u8],
        expected_deployment: &[u8; 32],
        publisher: &KeySetBytes,
    ) -> Result<Self, WithdrawalSnapshotError> {
        let envelope =
            HybridEnvelope44::decode_with_limit(bytes, MAX_SIGNED_NEBULA_WITHDRAWALS_BYTES)?;
        let context =
            CoseContext::with_binding(CosePurpose::NebulaWithdrawals, expected_deployment)?;
        envelope.verify_bytes(context, &publisher.ed25519, &publisher.mldsa)?;
        let snapshot = Self::decode_payload(&envelope.payload)?;
        if snapshot.deployment_id != *expected_deployment {
            return Err(WithdrawalSnapshotError::Deployment);
        }
        Ok(snapshot)
    }

    fn validate(&self) -> Result<(), WithdrawalSnapshotError> {
        if self.deployment_id == [0; 32] {
            return Err(WithdrawalSnapshotError::Deployment);
        }
        if self.generation > i64::MAX as u64 {
            return Err(WithdrawalSnapshotError::Field(2));
        }
        if self.withdrawn_subjects_without_records as usize > MAX_NEBULA_FINGERPRINTS {
            return Err(WithdrawalSnapshotError::Field(3));
        }
        if self.fingerprints.len() > MAX_NEBULA_FINGERPRINTS
            || self.fingerprints.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(WithdrawalSnapshotError::Field(4));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::derive_keyset_from_seed;
    use alloc::vec;

    #[test]
    fn empty_withdrawal_payload_is_byte_exact() {
        let snapshot = WithdrawalSnapshot {
            deployment_id: [1; 32],
            generation: 42,
            withdrawn_subjects_without_records: 0,
            fingerprints: Vec::new(),
        };
        let mut expected = vec![0xa5, 0, 1, 1, 0x58, 0x20];
        expected.extend_from_slice(&[1; 32]);
        expected.extend_from_slice(&[2, 0x18, 42, 3, 0, 4, 0x40]);
        assert_eq!(snapshot.encode_payload().unwrap(), expected);
        assert_eq!(
            WithdrawalSnapshot::decode_payload(&expected).unwrap(),
            snapshot
        );
        *expected.last_mut().unwrap() = 0x41;
        expected.push(0);
        assert!(matches!(
            WithdrawalSnapshot::decode_payload(&expected),
            Err(WithdrawalSnapshotError::Field(4))
        ));
    }

    #[test]
    fn verify_binds_purpose_deployment_publisher_and_payload() {
        let snapshot = WithdrawalSnapshot {
            deployment_id: [1; 32],
            generation: 42,
            withdrawn_subjects_without_records: 0,
            fingerprints: vec![[2; 32], [3; 32]],
        };
        let (publisher, keys) = derive_keyset_from_seed([4; 32]);
        let (other_publisher, _) = derive_keyset_from_seed([5; 32]);
        let pin = KeySetBytes::from(&publisher);
        let signed = snapshot.sign(&keys).unwrap();
        assert_eq!(
            WithdrawalSnapshot::verify(&signed, &[1; 32], &pin).unwrap(),
            snapshot
        );
        assert!(WithdrawalSnapshot::verify(&signed, &[6; 32], &pin).is_err());
        assert!(WithdrawalSnapshot::verify(
            &signed,
            &[1; 32],
            &KeySetBytes::from(&other_publisher)
        )
        .is_err());

        let context = CoseContext::with_binding(CosePurpose::BootstrapList, &[1; 32]).unwrap();
        let wrong_purpose = HybridEnvelope44::sign(
            snapshot.encode_payload().unwrap(),
            context,
            &keys.ed25519,
            &keys.mldsa,
        )
        .unwrap()
        .encode()
        .unwrap();
        assert!(WithdrawalSnapshot::verify(&wrong_purpose, &[1; 32], &pin).is_err());

        let context = CoseContext::with_binding(CosePurpose::NebulaWithdrawals, &[6; 32]).unwrap();
        let wrong_payload = HybridEnvelope44::sign(
            snapshot.encode_payload().unwrap(),
            context,
            &keys.ed25519,
            &keys.mldsa,
        )
        .unwrap()
        .encode()
        .unwrap();
        assert!(matches!(
            WithdrawalSnapshot::verify(&wrong_payload, &[6; 32], &pin),
            Err(WithdrawalSnapshotError::Deployment)
        ));

        let mut changed = signed;
        *changed.last_mut().unwrap() ^= 1;
        assert!(WithdrawalSnapshot::verify(&changed, &[1; 32], &pin).is_err());
    }

    #[test]
    fn largest_inventory_round_trips_and_duplicate_fingerprints_fail() {
        let mut snapshot = WithdrawalSnapshot {
            deployment_id: [1; 32],
            generation: i64::MAX as u64,
            withdrawn_subjects_without_records: 65_536,
            fingerprints: (0..MAX_NEBULA_FINGERPRINTS as u32)
                .map(|index| {
                    let mut bytes = [0; 32];
                    bytes[..4].copy_from_slice(&index.to_be_bytes());
                    bytes
                })
                .collect(),
        };
        let (publisher, keys) = derive_keyset_from_seed([4; 32]);
        let signed = snapshot.sign(&keys).unwrap();
        assert_eq!(
            WithdrawalSnapshot::verify(&signed, &[1; 32], &KeySetBytes::from(&publisher)).unwrap(),
            snapshot
        );
        snapshot.fingerprints[1] = snapshot.fingerprints[0];
        assert!(matches!(
            snapshot.encode_payload(),
            Err(WithdrawalSnapshotError::Field(4))
        ));
    }
}
