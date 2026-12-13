//! Bounded Site root transition claim (ADR-0142).
//!
//! A parsed claim carries no authority. Applying a transition also requires
//! locally pinned policy, authenticated approvals, a log receipt and current
//! lineage state.

use alloc::{string::String, vec::Vec};
use dcbor::{ByteString, Map, CBOR};
use sha2::{Digest, Sha256};

use super::{open_map_with_limit, CredentialError, DidUri, MAX_DID_URI_LEN};
use crate::identity::{
    KeySetBytes, ED25519_PUBKEY_LEN, MLDSA44_PUBKEY_LEN, MLKEM768_PUBKEY_LEN, X25519_PUBKEY_LEN,
};

const MAX_PAYLOAD_BYTES: usize = 4096;
const ROOT_KEYS_LEN: usize =
    ED25519_PUBKEY_LEN + MLDSA44_PUBKEY_LEN + X25519_PUBKEY_LEN + MLKEM768_PUBKEY_LEN;
const EVENT_DOMAIN: &[u8] = b"prudent-site-root-transition-event-v1\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum SiteRootTransitionKind {
    Scheduled = 1,
    Recovery = 2,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiteRootTransition {
    pub issuer: DidUri,
    pub scope: [u8; 32],
    pub prior_epoch: u64,
    pub prior_event: [u8; 32],
    pub successor_epoch: u64,
    pub successor_keys: KeySetBytes,
    pub recovery_policy: [u8; 32],
    pub kind: SiteRootTransitionKind,
    pub cutover_ms: u64,
    pub valid_until_ms: u64,
}

impl SiteRootTransition {
    pub fn encode_payload(&self) -> Result<Vec<u8>, CredentialError> {
        if self.prior_epoch == 0 || self.prior_epoch.checked_add(1) != Some(self.successor_epoch) {
            return Err(wrong(
                "successor_epoch",
                "must advance the prior epoch by one",
            ));
        }
        if self.cutover_ms >= self.valid_until_ms {
            return Err(wrong("valid_until", "deadline must follow cutover"));
        }

        let mut map = Map::new();
        map.insert(0u64, 1u64);
        map.insert(1u64, self.issuer.as_str());
        map.insert(2u64, ByteString::from(self.scope.as_slice()));
        map.insert(3u64, self.prior_epoch);
        map.insert(4u64, ByteString::from(self.prior_event.as_slice()));
        map.insert(5u64, self.successor_epoch);
        let keys = self
            .successor_keys
            .four_pubkey_ikm()
            .map_err(|_| wrong("successor_keys", "wrong keyset lengths"))?;
        map.insert(6u64, ByteString::from(keys.as_slice()));
        map.insert(7u64, ByteString::from(self.recovery_policy.as_slice()));
        map.insert(8u64, self.kind as u64);
        map.insert(9u64, self.cutover_ms);
        map.insert(10u64, self.valid_until_ms);
        Ok(CBOR::from(map).to_cbor_data())
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, CredentialError> {
        let map = open_map_with_limit(payload, MAX_PAYLOAD_BYTES)?;
        if map.len() != 11 || map.get::<u64, u64>(0) != Some(1) {
            return Err(wrong("transition", "expected the eleven version 1 fields"));
        }
        let did = map
            .get::<u64, String>(1)
            .filter(|value| value.len() <= MAX_DID_URI_LEN)
            .ok_or_else(|| wrong("issuer", "expected bounded DID text"))?;
        let keys = fixed::<ROOT_KEYS_LEN>(&map, 6, "successor_keys")?;
        let (ed25519, rest) = keys.split_at(ED25519_PUBKEY_LEN);
        let (mldsa, rest) = rest.split_at(MLDSA44_PUBKEY_LEN);
        let (x25519, mlkem) = rest.split_at(X25519_PUBKEY_LEN);
        let out = Self {
            issuer: DidUri::new(did)?,
            scope: fixed(&map, 2, "scope")?,
            prior_epoch: uint(&map, 3, "prior_epoch")?,
            prior_event: fixed(&map, 4, "prior_event")?,
            successor_epoch: uint(&map, 5, "successor_epoch")?,
            successor_keys: KeySetBytes {
                ed25519: ed25519
                    .try_into()
                    .map_err(|_| wrong("ed25519", "wrong length"))?,
                mldsa: mldsa.to_vec(),
                x25519: x25519
                    .try_into()
                    .map_err(|_| wrong("x25519", "wrong length"))?,
                mlkem: mlkem.to_vec(),
            },
            recovery_policy: fixed(&map, 7, "recovery_policy")?,
            kind: match uint(&map, 8, "kind")? {
                1 => SiteRootTransitionKind::Scheduled,
                2 => SiteRootTransitionKind::Recovery,
                _ => return Err(wrong("kind", "unknown transition kind")),
            },
            cutover_ms: uint(&map, 9, "cutover")?,
            valid_until_ms: uint(&map, 10, "valid_until")?,
        };
        if out.encode_payload()?.as_slice() != payload {
            return Err(wrong("transition", "noncanonical encoding"));
        }
        Ok(out)
    }

    /// Digest to be used as a successor's exact predecessor reference.
    ///
    /// Hashes the domain tag, the canonical payload length as a big-endian
    /// u64, and the payload. Detached proof refresh leaves the event unchanged.
    pub fn event_id(&self) -> Result<[u8; 32], CredentialError> {
        let payload = self.encode_payload()?;
        let mut hash = Sha256::new();
        hash.update(EVENT_DOMAIN);
        hash.update((payload.len() as u64).to_be_bytes());
        hash.update(payload);
        Ok(hash.finalize().into())
    }

    /// Canonical payload shared by predecessor and recovery signers and verifiers.
    pub fn approval_payload(event_id: &[u8; 32]) -> Vec<u8> {
        CBOR::from(ByteString::from(event_id.as_slice())).to_cbor_data()
    }
}

fn wrong(field: &'static str, reason: &'static str) -> CredentialError {
    CredentialError::WrongField { field, reason }
}

fn uint(map: &Map, key: u64, field: &'static str) -> Result<u64, CredentialError> {
    map.get::<u64, u64>(key)
        .ok_or_else(|| wrong(field, "expected unsigned integer"))
}

fn fixed<const N: usize>(
    map: &Map,
    key: u64,
    field: &'static str,
) -> Result<[u8; N], CredentialError> {
    map.get::<u64, ByteString>(key)
        .and_then(|bytes| bytes.data().try_into().ok())
        .ok_or_else(|| wrong(field, "expected fixed-width byte string"))
}
