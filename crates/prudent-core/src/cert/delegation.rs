//! ADR-0108's bounded COSE TLS-key delegation contract (not a session grant).
use alloc::vec::Vec;
use dcbor::{ByteString, CBORCase, Map, CBOR};
use thiserror::Error;

#[cfg(feature = "crypto")]
use crate::codec::{
    cose::{EnvelopeError, HybridEnvelope44},
    CosePurpose,
};
use crate::{
    address::{derive_address_rfc4193, AddressError, Ipv6Address, NetworkGid},
    codec::cbor::{decode_with_limit, CodecError},
    identity::{KeySetBytes, PubkeyThumbprint, ThumbprintError, MLDSA44_PUBKEY_LEN},
};

pub const TLS_MLDSA44_SIGNATURE_SCHEME: u64 = 0x0904;
pub const MAX_TLS_DELEGATION_PAYLOAD_BYTES: usize = 2048;
pub const MAX_TLS_DELEGATION_ENVELOPE_BYTES: usize = 5120;
/// Last second representable by X.509's four-digit calendar year.
pub const MAX_TLS_UNIX_SECONDS: u64 = 253_402_300_799;

#[derive(Debug, Error)]
pub enum TlsDelegationError {
    #[error("TLS delegation {field} exceeds {limit} bytes: {actual}")]
    TooLarge {
        field: &'static str,
        actual: usize,
        limit: usize,
    },
    #[error("TLS delegation profile rejected {0}")]
    Profile(&'static str),
    #[error("TLS delegation field {0} is missing or has the wrong type/length")]
    Field(u64),
    #[error("TLS delegation signature scheme {0} is not ML-DSA-44")]
    UnsupportedScheme(u64),
    #[error("TLS delegation validity interval is invalid or outside the X.509 range")]
    InvalidInterval,
    #[error("TLS delegation is not yet valid: {now} < {not_before}")]
    NotYetValid { now: u64, not_before: u64 },
    #[error("TLS delegation expired: {now} >= {not_after}")]
    Expired { now: u64, not_after: u64 },
    #[error("TLS delegation does not match the locally expected certificate/identity/network")]
    BindingMismatch,
    #[error(transparent)]
    Codec(#[from] CodecError),
    #[cfg(feature = "crypto")]
    #[error(transparent)]
    Envelope(#[from] EnvelopeError),
    #[error(transparent)]
    Identity(#[from] ThumbprintError),
    #[error(transparent)]
    Address(#[from] AddressError),
}

/// A syntactically validated claim. Decoding alone does not authenticate it.
/// The receiving operation constructs expected bindings from local context and
/// the certificate, then calls `verify_bound`; it never trusts decoded context.
#[derive(Clone, Eq, PartialEq)]
pub struct TlsKeyDelegation {
    tls_public_key: [u8; MLDSA44_PUBKEY_LEN],
    subject: PubkeyThumbprint,
    network_gid: NetworkGid,
    address: Ipv6Address,
    not_before: u64,
    not_after: u64,
}

impl core::fmt::Debug for TlsKeyDelegation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TlsKeyDelegation")
            .field("subject", &self.subject)
            .field("not_before", &self.not_before)
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

impl TlsKeyDelegation {
    /// Construct expected binding from full four-key identity and local GID.
    /// KeySetBytes validates its caller-controlled buffers before iteration.
    pub fn for_identity(
        identity: &KeySetBytes,
        network_gid: NetworkGid,
        tls_public_key: [u8; MLDSA44_PUBKEY_LEN],
        not_before: u64,
        not_after: u64,
    ) -> Result<Self, TlsDelegationError> {
        Self::check_interval(not_before, not_after)?;
        Ok(Self {
            tls_public_key,
            subject: identity.thumbprint()?,
            network_gid,
            address: derive_address_rfc4193(network_gid, identity)?,
            not_before,
            not_after,
        })
    }

    fn check_interval(start: u64, end: u64) -> Result<(), TlsDelegationError> {
        if start >= end || end > MAX_TLS_UNIX_SECONDS {
            return Err(TlsDelegationError::InvalidInterval);
        }
        Ok(())
    }

    pub fn tls_public_key(&self) -> &[u8; MLDSA44_PUBKEY_LEN] {
        &self.tls_public_key
    }
    pub fn subject(&self) -> PubkeyThumbprint {
        self.subject
    }
    pub fn network_gid(&self) -> NetworkGid {
        self.network_gid
    }
    pub fn address(&self) -> Ipv6Address {
        self.address
    }
    pub fn not_before(&self) -> u64 {
        self.not_before
    }
    pub fn not_after(&self) -> u64 {
        self.not_after
    }

    pub fn encode_payload(&self) -> Vec<u8> {
        let mut map = Map::new();
        map.insert(0u64, 1u64);
        map.insert(1u64, "tls-key-delegation");
        map.insert(2u64, TLS_MLDSA44_SIGNATURE_SCHEME);
        map.insert(3u64, ByteString::from(self.tls_public_key.as_slice()));
        map.insert(4u64, ByteString::from(self.subject.as_bytes().as_slice()));
        map.insert(5u64, ByteString::from(self.network_gid.0.as_slice()));
        map.insert(6u64, ByteString::from(self.address.0.as_slice()));
        map.insert(7u64, self.not_before);
        map.insert(8u64, self.not_after);
        CBOR::from(map).to_cbor_data()
    }

    pub fn decode_payload(bytes: &[u8]) -> Result<Self, TlsDelegationError> {
        cap(bytes, MAX_TLS_DELEGATION_PAYLOAD_BYTES, "payload")?;
        let value = decode_with_limit(bytes, MAX_TLS_DELEGATION_PAYLOAD_BYTES)?;
        let CBORCase::Map(map) = value.as_case() else {
            return Err(TlsDelegationError::Profile("top-level map"));
        };
        if map.len() != 9 {
            return Err(TlsDelegationError::Profile(
                "exactly nine registered fields",
            ));
        }
        if uint(map, 0)? != 1 {
            return Err(TlsDelegationError::Profile("version"));
        }
        let kind = map
            .get::<u64, CBOR>(1)
            .ok_or(TlsDelegationError::Field(1))?;
        if !matches!(kind.as_case(), CBORCase::Text(value) if value == "tls-key-delegation") {
            return Err(TlsDelegationError::Profile("artifact type"));
        }
        let scheme = uint(map, 2)?;
        if scheme != TLS_MLDSA44_SIGNATURE_SCHEME {
            return Err(TlsDelegationError::UnsupportedScheme(scheme));
        }
        let not_before = uint(map, 7)?;
        let not_after = uint(map, 8)?;
        Self::check_interval(not_before, not_after)?;
        let out = Self {
            tls_public_key: fixed(map, 3)?,
            subject: PubkeyThumbprint(fixed(map, 4)?),
            network_gid: NetworkGid(fixed(map, 5)?),
            address: Ipv6Address(fixed(map, 6)?),
            not_before,
            not_after,
        };
        if out.encode_payload() != bytes {
            return Err(TlsDelegationError::Profile("canonical registered map"));
        }
        Ok(out)
    }

    /// Apply the receiver's encoded budget before generic COSE decoding.
    #[cfg(feature = "crypto")]
    pub fn decode_envelope(bytes: &[u8]) -> Result<HybridEnvelope44, TlsDelegationError> {
        cap(bytes, MAX_TLS_DELEGATION_ENVELOPE_BYTES, "envelope")?;
        let envelope = HybridEnvelope44::decode(bytes)?;
        Self::decode_payload(&envelope.payload)?;
        Ok(envelope)
    }

    pub fn validate_at(&self, now: u64) -> Result<(), TlsDelegationError> {
        if now < self.not_before {
            return Err(TlsDelegationError::NotYetValid {
                now,
                not_before: self.not_before,
            });
        }
        if now >= self.not_after {
            return Err(TlsDelegationError::Expired {
                now,
                not_after: self.not_after,
            });
        }
        Ok(())
    }

    /// `self` is the receiver's locally constructed expectation, not decoded
    /// sender-selected context. This proves delegation, not live possession of
    /// the dedicated key or admission/application authorization.
    #[cfg(feature = "crypto")]
    pub fn verify_bound(
        &self,
        envelope: &HybridEnvelope44,
        identity: &KeySetBytes,
        now: u64,
    ) -> Result<Self, TlsDelegationError> {
        if identity.thumbprint()? != self.subject
            || derive_address_rfc4193(self.network_gid, identity)? != self.address
        {
            return Err(TlsDelegationError::BindingMismatch);
        }
        let claim = Self::decode_payload(&envelope.payload)?;
        if claim != *self {
            return Err(TlsDelegationError::BindingMismatch);
        }
        claim.validate_at(now)?;
        envelope.verify_bytes(
            CosePurpose::TlsKeyDelegation,
            &identity.ed25519,
            &identity.mldsa,
        )?;
        Ok(claim)
    }
}

fn cap(bytes: &[u8], limit: usize, field: &'static str) -> Result<(), TlsDelegationError> {
    if bytes.len() > limit {
        return Err(TlsDelegationError::TooLarge {
            field,
            actual: bytes.len(),
            limit,
        });
    }
    Ok(())
}
fn uint(map: &Map, field: u64) -> Result<u64, TlsDelegationError> {
    let value = map
        .get::<u64, CBOR>(field)
        .ok_or(TlsDelegationError::Field(field))?;
    match value.as_case() {
        CBORCase::Unsigned(value) => Ok(*value),
        _ => Err(TlsDelegationError::Field(field)),
    }
}
fn fixed<const N: usize>(map: &Map, field: u64) -> Result<[u8; N], TlsDelegationError> {
    let value = map
        .get::<u64, CBOR>(field)
        .ok_or(TlsDelegationError::Field(field))?;
    match value.as_case() {
        CBORCase::ByteString(value) => value
            .data()
            .try_into()
            .map_err(|_| TlsDelegationError::Field(field)),
        _ => Err(TlsDelegationError::Field(field)),
    }
}
