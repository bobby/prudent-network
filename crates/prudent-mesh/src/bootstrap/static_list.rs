//! Static bootstrap list — file I/O + dCBOR encode/decode.
//!
//! The operator-configured CBOR file follows the wire contract in
//! `spec/cddl/bootstrap/bootstrap-list.cddl`.  dCBOR deterministic
//! encoding with explicit `ByteString` wrappers (L3).

use std::io::Read as _;
use std::net::SocketAddr;
use std::path::Path;
use std::str::FromStr;

use dcbor::{ByteString, CBORCase, Map, CBOR};

use prudent_core::address::NetworkGid;
use prudent_core::codec::cbor::decode_with_limit;
use prudent_core::identity::PubkeyThumbprint;

use super::types::{
    BootstrapError, BootstrapList, BootstrapPeer, SignedBootstrapList, MAX_ADDRESSES_PER_PEER,
    MAX_BOOTSTRAP_ADDRESS_LEN, MAX_BOOTSTRAP_LIST_BYTES, MAX_BOOTSTRAP_PEERS, MAX_COMMENT_LEN,
    MAX_SIGNED_BOOTSTRAP_CHAIN_LEN, MAX_SIGNED_BOOTSTRAP_ENVELOPE_BYTES,
    MAX_SIGNED_BOOTSTRAP_GROUPS, MAX_SIGNED_BOOTSTRAP_LIST_BYTES,
};
use prudent_core::codec::cose::HybridEnvelope44;
use prudent_core::credentials::MAX_PRESENTED_CREDENTIAL_BYTES;
use prudent_core::transparency::LoggedEnvelope44;

// ------------------------------------------------------------------
// Encode
// ------------------------------------------------------------------

impl BootstrapList {
    /// Encode to canonical dCBOR bytes (L3 — `ByteString` for every
    /// byte-string field).
    pub fn encode(&self) -> Vec<u8> {
        let cbor: CBOR = list_to_map(self).into();
        cbor.to_cbor_data()
    }

    /// Decode from dCBOR bytes with L7 caps enforced at the decode
    /// boundary.
    pub fn decode(bytes: &[u8]) -> Result<Self, BootstrapError> {
        decode_inner(bytes)
    }

    /// Synchronous file load — read path, decode, validate caps.
    ///
    /// Callers running inside an async runtime may wrap this in
    /// `tokio::task::spawn_blocking` for large files; bootstrap lists
    /// are bounded at 64 KiB so the blocking window is negligible.
    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self, BootstrapError> {
        let mut bytes = Vec::new();
        std::fs::File::open(path.as_ref())?
            .take((MAX_BOOTSTRAP_LIST_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_BOOTSTRAP_LIST_BYTES {
            return Err(BootstrapError::TooLarge(bytes.len()));
        }
        let list = decode_inner(&bytes)?;
        list.validate()?;
        Ok(list)
    }
}

fn peer_to_map(peer: &BootstrapPeer) -> Map {
    let mut m = Map::new();
    m.insert(
        "thumbprint",
        ByteString::from(peer.thumbprint.as_bytes().as_slice()),
    );
    let addrs: Vec<String> = peer.addresses.iter().map(|a| a.to_string()).collect();
    m.insert("addresses", addrs);
    if let Some(ref c) = peer.comment {
        m.insert("comment", c.clone());
    }
    m
}

fn list_to_map(list: &BootstrapList) -> Map {
    let mut m = Map::new();
    m.insert("v", list.version as u64);
    m.insert(
        "network_gid",
        ByteString::from(list.network_gid.as_bytes().as_slice()),
    );
    m.insert("valid_from", list.valid_from);
    m.insert("valid_until", list.valid_until);
    let peers: Vec<Map> = list.peers.iter().map(peer_to_map).collect();
    m.insert("peers", peers);
    // `dcbor::Map::to_cbor_data()` canonicalises keys in lexicographic order,
    // so insertion order above does not affect wire bytes (L3).
    m
}

// ------------------------------------------------------------------
// SignedBootstrapList encode/decode (ADR-0064)
// ------------------------------------------------------------------

impl SignedBootstrapList {
    /// Encode only the implemented, bounded profile. Public typed values are
    /// checked too; they cannot bypass count limits by skipping the decoder.
    pub fn encode(&self) -> Result<Vec<u8>, BootstrapError> {
        self.validate_bounds()?;
        let envelope = self.envelope.encode()?;
        check_evidence_size(
            "envelope",
            envelope.len(),
            MAX_SIGNED_BOOTSTRAP_ENVELOPE_BYTES,
        )?;
        let signer = self
            .signer_credential
            .encode()
            .map_err(|e| BootstrapError::Decode(format!("signer_credential encode: {e}")))?;
        check_evidence_size(
            "signer_credential",
            signer.len(),
            MAX_PRESENTED_CREDENTIAL_BYTES,
        )?;
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("envelope", ByteString::from(envelope));
        map.insert("signer_credential", ByteString::from(signer));
        map.insert("chain", encode_evidence(&self.chain, "chain")?);
        map.insert(
            "federation_groups",
            encode_evidence(&self.federation_groups, "federation_groups")?,
        );
        let value: CBOR = map.into();
        let bytes = value.to_cbor_data();
        if bytes.len() > MAX_SIGNED_BOOTSTRAP_LIST_BYTES {
            return Err(BootstrapError::SignedTooLarge(bytes.len()));
        }
        Ok(bytes)
    }

    /// Exact current schema; no legacy missing-field or unsupported-version path.
    pub fn decode(bytes: &[u8]) -> Result<Self, BootstrapError> {
        if bytes.len() > MAX_SIGNED_BOOTSTRAP_LIST_BYTES {
            return Err(BootstrapError::SignedTooLarge(bytes.len()));
        }
        let value = decode_with_limit(bytes, MAX_SIGNED_BOOTSTRAP_LIST_BYTES)
            .map_err(|e| BootstrapError::Decode(e.to_string()))?;
        let CBORCase::Map(map) = value.as_case() else {
            return Err(BootstrapError::Decode("expected top-level map".into()));
        };
        if map.len() != 5 {
            return Err(BootstrapError::Decode(
                "signed bootstrap requires exactly five fields".into(),
            ));
        }
        let version = extract_u64(map, "v")?;
        if version != 1 {
            return Err(BootstrapError::Decode(
                "unsupported signed bootstrap version".into(),
            ));
        }
        let envelope = HybridEnvelope44::decode(
            evidence_bytes(map, "envelope", MAX_SIGNED_BOOTSTRAP_ENVELOPE_BYTES)?.data(),
        )
        .map_err(|e| BootstrapError::Decode(format!("envelope decode: {e}")))?;
        let signer_credential = LoggedEnvelope44::decode(
            evidence_bytes(map, "signer_credential", MAX_PRESENTED_CREDENTIAL_BYTES)?.data(),
        )
        .map_err(|e| BootstrapError::Decode(format!("signer_credential decode: {e}")))?;
        let chain = decode_evidence(
            map,
            "chain",
            MAX_SIGNED_BOOTSTRAP_CHAIN_LEN,
            BootstrapError::ChainTooLong,
        )?;
        let federation_groups = decode_evidence(
            map,
            "federation_groups",
            MAX_SIGNED_BOOTSTRAP_GROUPS,
            BootstrapError::GroupsTooLong,
        )?;
        let signed = Self {
            version: 1,
            envelope,
            signer_credential,
            chain,
            federation_groups,
        };
        if signed.encode()? != bytes {
            return Err(BootstrapError::Decode(
                "noncanonical signed bootstrap".into(),
            ));
        }
        Ok(signed)
    }
}

fn check_evidence_size(
    field: &'static str,
    bytes: usize,
    limit: usize,
) -> Result<(), BootstrapError> {
    if bytes > limit {
        return Err(BootstrapError::EvidenceTooLarge {
            field,
            bytes,
            limit,
        });
    }
    Ok(())
}

fn encode_evidence(
    entries: &[LoggedEnvelope44],
    field: &'static str,
) -> Result<Vec<ByteString>, BootstrapError> {
    // Private: only called after validate_bounds caps both evidence collections.
    entries
        .iter()
        .map(|entry| {
            let bytes = entry
                .encode()
                .map_err(|e| BootstrapError::Decode(format!("{field} encode: {e}")))?;
            check_evidence_size(field, bytes.len(), MAX_PRESENTED_CREDENTIAL_BYTES)?;
            Ok(ByteString::from(bytes))
        })
        .collect()
}

fn evidence_bytes(
    map: &Map,
    key: &'static str,
    limit: usize,
) -> Result<ByteString, BootstrapError> {
    let value = map
        .get::<&str, CBOR>(key)
        .ok_or_else(|| BootstrapError::Decode(format!("missing {key}")))?;
    let CBORCase::ByteString(bytes) = value.as_case() else {
        return Err(BootstrapError::Decode(format!("{key}: expected bstr")));
    };
    check_evidence_size(key, bytes.len(), limit)?;
    Ok(bytes.clone())
}

fn decode_evidence(
    map: &Map,
    key: &'static str,
    limit: usize,
    too_many: fn(usize) -> BootstrapError,
) -> Result<Vec<LoggedEnvelope44>, BootstrapError> {
    let value = map
        .get::<&str, CBOR>(key)
        .ok_or_else(|| BootstrapError::Decode(format!("missing {key}")))?;
    let CBORCase::Array(entries) = value.as_case() else {
        return Err(BootstrapError::Decode(format!("{key}: expected array")));
    };
    if entries.len() > limit {
        return Err(too_many(entries.len()));
    }
    entries
        .iter()
        .map(|entry| {
            let CBORCase::ByteString(bytes) = entry.as_case() else {
                return Err(BootstrapError::Decode(format!(
                    "{key}: expected bstr entry"
                )));
            };
            check_evidence_size(key, bytes.len(), MAX_PRESENTED_CREDENTIAL_BYTES)?;
            LoggedEnvelope44::decode(bytes.data())
                .map_err(|e| BootstrapError::Decode(format!("{key} envelope decode: {e}")))
        })
        .collect()
}

// ------------------------------------------------------------------
// Decode helpers
// ------------------------------------------------------------------

fn decode_inner(bytes: &[u8]) -> Result<BootstrapList, BootstrapError> {
    let cbor = decode_with_limit(bytes, MAX_BOOTSTRAP_LIST_BYTES)
        .map_err(|e| BootstrapError::Decode(e.to_string()))?;
    let map = match cbor.into_case() {
        CBORCase::Map(m) => m,
        _ => return Err(BootstrapError::Decode("expected top-level map".into())),
    };

    if map.len() != 5 {
        return Err(BootstrapError::Decode(
            "bootstrap list requires exactly five fields".into(),
        ));
    }

    let version: u64 = extract_u64(&map, "v")?;
    let version: u8 = version
        .try_into()
        .map_err(|_| BootstrapError::Decode(format!("version {version} out of u8 range")))?;
    if version != 1 {
        return Err(BootstrapError::UnsupportedVersion {
            artifact: "BootstrapList",
            version,
        });
    }

    let network_gid = extract_bytes_exact(&map, "network_gid", 5)?;
    let network_gid = NetworkGid::new(network_gid.try_into().expect("length checked"));

    let valid_from: u64 = extract_u64(&map, "valid_from")?;
    let valid_until: u64 = extract_u64(&map, "valid_until")?;
    if valid_until <= valid_from {
        return Err(BootstrapError::InvalidValidityWindow {
            valid_from,
            valid_until,
        });
    }

    let peers_cbor = map
        .get::<&str, CBOR>("peers")
        .ok_or_else(|| BootstrapError::Decode("missing peers".into()))?;
    let peers = decode_peers(&peers_cbor)?;

    Ok(BootstrapList {
        version,
        network_gid,
        valid_from,
        valid_until,
        peers,
    })
}

fn decode_peers(cbor: &CBOR) -> Result<Vec<BootstrapPeer>, BootstrapError> {
    let arr = match cbor.as_case() {
        CBORCase::Array(a) => a,
        _ => return Err(BootstrapError::Decode("peers must be array".into())),
    };
    if arr.len() > MAX_BOOTSTRAP_PEERS {
        return Err(BootstrapError::TooManyPeers(arr.len()));
    }

    let mut peers = Vec::with_capacity(arr.len());
    for item in arr {
        let peer = decode_peer(item)?;
        peer.validate()?;
        peers.push(peer);
    }
    Ok(peers)
}

fn decode_peer(cbor: &CBOR) -> Result<BootstrapPeer, BootstrapError> {
    let map = match cbor.as_case() {
        CBORCase::Map(m) => m,
        _ => return Err(BootstrapError::Decode("peer must be map".into())),
    };

    let has_comment = map.get::<&str, CBOR>("comment").is_some();
    if map.len() != 2 + usize::from(has_comment) {
        return Err(BootstrapError::Decode(
            "unexpected bootstrap peer fields".into(),
        ));
    }

    let thumbprint = extract_bytes_exact(map, "thumbprint", 32)?;
    let thumbprint = PubkeyThumbprint(thumbprint.try_into().expect("length checked"));

    let addresses_cbor = map
        .get::<&str, CBOR>("addresses")
        .ok_or_else(|| BootstrapError::Decode("missing addresses".into()))?;
    let addresses = decode_addresses(&addresses_cbor)?;

    let comment = if let Some(cbor) = map.get::<&str, CBOR>("comment") {
        let CBORCase::Text(text) = cbor.as_case() else {
            return Err(BootstrapError::Decode("comment must be text".into()));
        };
        if text.len() > MAX_COMMENT_LEN {
            return Err(BootstrapError::CommentTooLong(text.len()));
        }
        Some(text.clone())
    } else {
        None
    };

    Ok(BootstrapPeer {
        thumbprint,
        addresses,
        comment,
    })
}

fn decode_addresses(cbor: &CBOR) -> Result<Vec<SocketAddr>, BootstrapError> {
    let arr = match cbor.as_case() {
        CBORCase::Array(a) => a,
        _ => return Err(BootstrapError::Decode("addresses must be array".into())),
    };
    if arr.len() > MAX_ADDRESSES_PER_PEER {
        return Err(BootstrapError::TooManyAddresses(arr.len()));
    }

    let mut addrs = Vec::with_capacity(arr.len());
    for item in arr {
        let CBORCase::Text(text) = item.as_case() else {
            return Err(BootstrapError::Decode("address must be text".into()));
        };
        if text.len() > MAX_BOOTSTRAP_ADDRESS_LEN {
            return Err(BootstrapError::Decode(
                "socket address exceeds byte cap".into(),
            ));
        }
        let addr = SocketAddr::from_str(text)
            .map_err(|e| BootstrapError::Decode(format!("invalid address '{text}': {e}")))?;
        addrs.push(addr);
    }
    Ok(addrs)
}

fn extract_u64(map: &Map, key: &'static str) -> Result<u64, BootstrapError> {
    map.extract::<&str, u64>(key)
        .map_err(|e| match map.get::<&str, CBOR>(key) {
            None => BootstrapError::Decode(format!("missing field `{key}`")),
            Some(_) => BootstrapError::Decode(format!("field `{key}`: {e}")),
        })
}

fn extract_bytes_exact(
    map: &Map,
    key: &'static str,
    len: usize,
) -> Result<Vec<u8>, BootstrapError> {
    let bs: ByteString =
        map.extract::<&str, ByteString>(key)
            .map_err(|e| match map.get::<&str, CBOR>(key) {
                None => BootstrapError::Decode(format!("missing field `{key}`")),
                Some(_) => BootstrapError::Decode(format!("field `{key}`: {e}")),
            })?;
    let bytes = bs.data().to_vec();
    if bytes.len() != len {
        return Err(BootstrapError::Decode(format!(
            "field `{key}`: expected {len} bytes, got {}",
            bytes.len()
        )));
    }
    Ok(bytes)
}

// ------------------------------------------------------------------
// Tests
// ------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_peer() -> BootstrapPeer {
        BootstrapPeer {
            thumbprint: PubkeyThumbprint([0xAB; 32]),
            addresses: vec![
                "192.0.2.1:4242".parse().unwrap(),
                "[2001:db8::1]:4242".parse().unwrap(),
            ],
            comment: Some("fixture peer".into()),
        }
    }

    fn fixture_list() -> BootstrapList {
        BootstrapList {
            version: 1,
            network_gid: NetworkGid::new([0x01, 0x02, 0x03, 0x04, 0x05]),
            valid_from: 1_700_000_000_000,
            valid_until: 1_900_000_000_000,
            peers: vec![fixture_peer()],
        }
    }

    #[test]
    fn round_trip() {
        let original = fixture_list();
        let encoded = original.encode();
        let decoded = BootstrapList::decode(&encoded).expect("decode must succeed");
        assert_eq!(decoded, original);
    }

    #[test]
    fn decode_rejects_oversize() {
        let huge = vec![0u8; MAX_BOOTSTRAP_LIST_BYTES + 1];
        let err = BootstrapList::decode(&huge).unwrap_err();
        assert!(matches!(err, BootstrapError::Decode(_)), "got {err:?}");
    }

    #[test]
    fn decode_rejects_bad_version() {
        let mut list = fixture_list();
        list.version = 2;
        let encoded = list.encode();
        assert!(matches!(
            BootstrapList::decode(&encoded),
            Err(BootstrapError::UnsupportedVersion { version: 2, .. })
        ));
    }

    #[test]
    fn decode_rejects_too_many_peers() {
        let mut list = fixture_list();
        list.peers = (0..=MAX_BOOTSTRAP_PEERS).map(|_| fixture_peer()).collect();
        let encoded = list.encode();
        let err = BootstrapList::decode(&encoded).unwrap_err();
        assert!(
            matches!(err, BootstrapError::TooManyPeers(_)),
            "got {err:?}"
        );
    }

    #[test]
    fn decode_rejects_too_many_addresses() {
        let mut list = fixture_list();
        list.peers[0].addresses = (0..=MAX_ADDRESSES_PER_PEER)
            .map(|i| format!("192.0.2.{i}:4242").parse().unwrap())
            .collect();
        let encoded = list.encode();
        let err = BootstrapList::decode(&encoded).unwrap_err();
        assert!(
            matches!(err, BootstrapError::TooManyAddresses(_)),
            "got {err:?}"
        );
    }

    #[test]
    fn decode_rejects_comment_too_long() {
        let mut list = fixture_list();
        list.peers[0].comment = Some("x".repeat(MAX_COMMENT_LEN + 1));
        let encoded = list.encode();
        let err = BootstrapList::decode(&encoded).unwrap_err();
        assert!(
            matches!(err, BootstrapError::CommentTooLong(_)),
            "got {err:?}"
        );
    }

    #[test]
    fn decode_rejects_unknown_fields_and_empty_comment() {
        let mut list = fixture_list();
        let mut map = list_to_map(&list);
        map.insert("unexpected", true);
        assert!(BootstrapList::decode(&CBOR::from(map).to_cbor_data()).is_err());

        let mut peer = peer_to_map(&list.peers[0]);
        peer.insert("unexpected", true);
        let mut map = list_to_map(&list);
        map.insert("peers", vec![peer]);
        assert!(BootstrapList::decode(&CBOR::from(map).to_cbor_data()).is_err());

        list.peers[0].comment = Some(String::new());
        assert!(BootstrapList::decode(&list.encode()).is_err());
    }

    #[test]
    fn load_missing_file() {
        let err = BootstrapList::load_from_file("/nonexistent/bootstrap.cbor").unwrap_err();
        assert!(matches!(err, BootstrapError::Io(_)), "got {err:?}");
    }

    #[test]
    fn load_from_file_round_trip() {
        let original = fixture_list();
        let tmp = std::env::temp_dir().join("prudent-bootstrap-test.cbor");
        std::fs::write(&tmp, original.encode()).expect("write tmp file");
        let loaded = BootstrapList::load_from_file(&tmp).expect("load must succeed");
        assert_eq!(loaded, original);
        // Clean up.
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn validity_window_check() {
        let list = fixture_list();
        assert!(!list.is_valid_at(list.valid_from - 1));
        assert!(list.is_valid_at(list.valid_from));
        assert!(list.is_valid_at(list.valid_until - 1));
        // valid_until is exclusive — equal-to is NOT valid.
        assert!(!list.is_valid_at(list.valid_until));
    }

    #[test]
    fn validate_rejects_degenerate_window() {
        let mut list = fixture_list();
        list.valid_from = list.valid_until;
        let err = list.validate().unwrap_err();
        assert!(
            matches!(err, BootstrapError::InvalidValidityWindow { .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn decode_rejects_degenerate_window() {
        // Encode a list whose valid_until <= valid_from; decoder must reject.
        let mut list = fixture_list();
        list.valid_until = list.valid_from; // degenerate
        let encoded = list.encode();
        let err = BootstrapList::decode(&encoded).unwrap_err();
        assert!(
            matches!(err, BootstrapError::InvalidValidityWindow { .. }),
            "got {err:?}"
        );
    }
}

// ------------------------------------------------------------------
// SignedBootstrapList tests (ADR-0064)
// ------------------------------------------------------------------

#[cfg(test)]
mod signed_tests {
    use super::*;
    use prudent_core::codec::cose::HybridEnvelope44;
    use prudent_core::crypto::hybrid::HybridSignature44;

    /// Fixture envelope — not cryptographically valid, only used to
    /// exercise the encode/decode round-trip of the outer wrapper.
    fn fixture_envelope(payload_byte: u8) -> HybridEnvelope44 {
        HybridEnvelope44 {
            payload: vec![payload_byte; 16],
            signature: HybridSignature44 {
                ed25519: [0u8; 64],
                mldsa: vec![0u8; 2420],
            },
        }
    }

    #[test]
    fn signed_round_trip_empty_chain() {
        let signed = SignedBootstrapList {
            version: 1,
            envelope: fixture_envelope(0xA1),
            signer_credential: super::super::test_fixtures::fixture_logged_envelope(
                fixture_envelope(0xB2),
            ),
            chain: vec![],
            federation_groups: vec![],
        };
        let encoded = signed.encode().expect("encode");
        let decoded = SignedBootstrapList::decode(&encoded).expect("decode");
        assert_eq!(decoded, signed);
    }

    #[test]
    fn signed_round_trip_with_chain() {
        let signed = SignedBootstrapList {
            version: 1,
            envelope: fixture_envelope(0xA1),
            signer_credential: super::super::test_fixtures::fixture_logged_envelope(
                fixture_envelope(0xB2),
            ),
            federation_groups: vec![],
            chain: vec![
                super::super::test_fixtures::fixture_logged_envelope(fixture_envelope(0xC3)),
                super::super::test_fixtures::fixture_logged_envelope(fixture_envelope(0xD4)),
            ],
        };
        let encoded = signed.encode().expect("encode");
        let decoded = SignedBootstrapList::decode(&encoded).expect("decode");
        assert_eq!(decoded, signed);
    }

    #[test]
    fn signed_decode_rejects_oversize_body() {
        let huge = vec![0u8; MAX_SIGNED_BOOTSTRAP_LIST_BYTES + 1];
        let err = SignedBootstrapList::decode(&huge).unwrap_err();
        assert!(
            matches!(err, BootstrapError::SignedTooLarge(_)),
            "got {err:?}"
        );
    }

    #[test]
    fn signed_validate_rejects_chain_too_long() {
        let signed = SignedBootstrapList {
            version: 1,
            envelope: fixture_envelope(0xA1),
            signer_credential: super::super::test_fixtures::fixture_logged_envelope(
                fixture_envelope(0xB2),
            ),
            federation_groups: vec![],
            chain: (0..=MAX_SIGNED_BOOTSTRAP_CHAIN_LEN)
                .map(|i| {
                    super::super::test_fixtures::fixture_logged_envelope(fixture_envelope(i as u8))
                })
                .collect(),
        };
        let err = signed.validate().unwrap_err();
        assert!(
            matches!(err, BootstrapError::ChainTooLong(_)),
            "got {err:?}"
        );
    }
}
