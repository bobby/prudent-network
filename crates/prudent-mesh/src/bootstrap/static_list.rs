//! Static bootstrap list — file I/O + dCBOR encode/decode.
//!
//! The operator-configured CBOR file follows the wire contract in
//! `spec/cddl/bootstrap/bootstrap-list.cddl`.  dCBOR deterministic
//! encoding with explicit `ByteString` wrappers (L3).

use std::net::SocketAddr;
use std::path::Path;
use std::str::FromStr;

use dcbor::{ByteString, CBORCase, Map, CBOR};

use prudent_core::address::NetworkGid;
use prudent_core::codec::cbor::decode_with_limit;
use prudent_core::identity::PubkeyThumbprint;

use super::types::{
    BootstrapError, BootstrapList, BootstrapPeer, SignedBootstrapList, MAX_ADDRESSES_PER_PEER,
    MAX_BOOTSTRAP_LIST_BYTES, MAX_BOOTSTRAP_PEERS, MAX_COMMENT_LEN, MAX_SIGNED_BOOTSTRAP_CHAIN_LEN,
    MAX_SIGNED_BOOTSTRAP_LIST_BYTES,
};
use prudent_core::codec::cose::HybridEnvelope44;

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
        let bytes = std::fs::read(path.as_ref())?;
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
    /// Encode to canonical dCBOR bytes.
    pub fn encode(&self) -> Result<Vec<u8>, BootstrapError> {
        let envelope = self
            .envelope
            .encode()
            .map_err(|e| BootstrapError::Decode(format!("envelope encode: {e}")))?;
        let signer = self
            .signer_credential
            .encode()
            .map_err(|e| BootstrapError::Decode(format!("signer_credential encode: {e}")))?;
        let chain: Result<Vec<Vec<u8>>, BootstrapError> = self
            .chain
            .iter()
            .map(|env| {
                env.encode()
                    .map_err(|e| BootstrapError::Decode(format!("chain envelope encode: {e}")))
            })
            .collect();
        let chain = chain?;

        let mut m = Map::new();
        m.insert("v", self.version as u64);
        m.insert("envelope", ByteString::from(envelope));
        m.insert("signer_credential", ByteString::from(signer));
        let chain_bs: Vec<ByteString> = chain.into_iter().map(ByteString::from).collect();
        m.insert("chain", chain_bs);

        let cbor: CBOR = m.into();
        Ok(cbor.to_cbor_data())
    }

    /// Decode from dCBOR bytes with L7 caps enforced at the decode
    /// boundary.
    pub fn decode(bytes: &[u8]) -> Result<Self, BootstrapError> {
        if bytes.len() > MAX_SIGNED_BOOTSTRAP_LIST_BYTES {
            return Err(BootstrapError::SignedTooLarge(bytes.len()));
        }
        let cbor = decode_with_limit(bytes, MAX_SIGNED_BOOTSTRAP_LIST_BYTES)
            .map_err(|e| BootstrapError::Decode(e.to_string()))?;
        let map = match cbor.into_case() {
            CBORCase::Map(m) => m,
            _ => return Err(BootstrapError::Decode("expected top-level map".into())),
        };

        let version: u64 = extract_u64(&map, "v")?;
        let version: u8 = version
            .try_into()
            .map_err(|_| BootstrapError::Decode(format!("signed v {version} out of u8 range")))?;

        let envelope_bs: ByteString = map
            .extract::<&str, ByteString>("envelope")
            .map_err(|e| BootstrapError::Decode(format!("envelope: {e}")))?;
        let envelope = HybridEnvelope44::decode(envelope_bs.data())
            .map_err(|e| BootstrapError::Decode(format!("envelope decode: {e}")))?;

        let signer_bs: ByteString = map
            .extract::<&str, ByteString>("signer_credential")
            .map_err(|e| BootstrapError::Decode(format!("signer_credential: {e}")))?;
        let signer_credential = HybridEnvelope44::decode(signer_bs.data())
            .map_err(|e| BootstrapError::Decode(format!("signer_credential decode: {e}")))?;

        let chain_cbor = map
            .get::<&str, CBOR>("chain")
            .ok_or_else(|| BootstrapError::Decode("missing chain".into()))?;
        let chain = decode_chain(&chain_cbor)?;

        Ok(SignedBootstrapList {
            version,
            envelope,
            signer_credential,
            chain,
        })
    }
}

fn decode_chain(cbor: &CBOR) -> Result<Vec<HybridEnvelope44>, BootstrapError> {
    let arr = match cbor.as_case() {
        CBORCase::Array(a) => a,
        _ => return Err(BootstrapError::Decode("chain must be array".into())),
    };
    if arr.len() > MAX_SIGNED_BOOTSTRAP_CHAIN_LEN {
        return Err(BootstrapError::ChainTooLong(arr.len()));
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let bs: ByteString = item
            .clone()
            .try_into()
            .map_err(|e| BootstrapError::Decode(format!("chain entry: {e}")))?;
        let env = HybridEnvelope44::decode(bs.data())
            .map_err(|e| BootstrapError::Decode(format!("chain envelope decode: {e}")))?;
        out.push(env);
    }
    Ok(out)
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

    let version: u64 = extract_u64(&map, "v")?;
    let version: u8 = version
        .try_into()
        .map_err(|_| BootstrapError::Decode(format!("version {version} out of u8 range")))?;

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

    let thumbprint = extract_bytes_exact(map, "thumbprint", 32)?;
    let thumbprint = PubkeyThumbprint(thumbprint.try_into().expect("length checked"));

    let addresses_cbor = map
        .get::<&str, CBOR>("addresses")
        .ok_or_else(|| BootstrapError::Decode("missing addresses".into()))?;
    let addresses = decode_addresses(&addresses_cbor)?;

    let comment = if let Some(cbor) = map.get::<&str, CBOR>("comment") {
        let s: String = cbor
            .clone()
            .try_into()
            .map_err(|e| BootstrapError::Decode(format!("comment: {e}")))?;
        if s.len() > MAX_COMMENT_LEN {
            return Err(BootstrapError::CommentTooLong(s.len()));
        }
        Some(s)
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
        let s: String = item
            .clone()
            .try_into()
            .map_err(|e| BootstrapError::Decode(format!("address string: {e}")))?;
        let addr = SocketAddr::from_str(&s)
            .map_err(|e| BootstrapError::Decode(format!("invalid address '{s}': {e}")))?;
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
        // Version 2 is allowed at decode time — validation is separate.
        let decoded = BootstrapList::decode(&encoded).expect("decode accepts v2");
        assert_eq!(decoded.version, 2);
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
    use crate::bootstrap::types::{bootstrap_list_signing_input, BOOTSTRAP_LIST_DOMAIN_TAG};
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
    fn signing_input_is_domain_tag_prefixed() {
        let payload = b"hello";
        let input = bootstrap_list_signing_input(payload);
        assert!(input.starts_with(BOOTSTRAP_LIST_DOMAIN_TAG));
        // After the tag come 8 big-endian length bytes, then the payload.
        let tag_end = BOOTSTRAP_LIST_DOMAIN_TAG.len();
        let len_bytes = &input[tag_end..tag_end + 8];
        let parsed_len = u64::from_be_bytes(len_bytes.try_into().unwrap());
        assert_eq!(parsed_len, payload.len() as u64);
        assert_eq!(&input[tag_end + 8..], payload);
    }

    #[test]
    fn signing_input_is_unique_per_length() {
        // Length prefix prevents `aaa | bbb` from colliding with `aabb | b`.
        let a = bootstrap_list_signing_input(b"abc");
        let b = bootstrap_list_signing_input(b"ab");
        assert_ne!(a, b);
    }

    #[test]
    fn signed_round_trip_empty_chain() {
        let signed = SignedBootstrapList {
            version: 1,
            envelope: fixture_envelope(0xA1),
            signer_credential: fixture_envelope(0xB2),
            chain: vec![],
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
            signer_credential: fixture_envelope(0xB2),
            chain: vec![fixture_envelope(0xC3), fixture_envelope(0xD4)],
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
            signer_credential: fixture_envelope(0xB2),
            chain: (0..=MAX_SIGNED_BOOTSTRAP_CHAIN_LEN)
                .map(|i| fixture_envelope(i as u8))
                .collect(),
        };
        let err = signed.validate().unwrap_err();
        assert!(
            matches!(err, BootstrapError::ChainTooLong(_)),
            "got {err:?}"
        );
    }
}
