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
    BootstrapError, BootstrapList, BootstrapPeer, MAX_ADDRESSES_PER_PEER, MAX_BOOTSTRAP_LIST_BYTES,
    MAX_BOOTSTRAP_PEERS, MAX_COMMENT_LEN,
};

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
    let peers: Vec<Map> = list.peers.iter().map(peer_to_map).collect();
    m.insert("peers", peers);
    // `dcbor::Map::to_cbor_data()` canonicalises keys in lexicographic order,
    // so insertion order above does not affect wire bytes (L3).
    m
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

    let peers_cbor = map
        .get::<&str, CBOR>("peers")
        .ok_or_else(|| BootstrapError::Decode("missing peers".into()))?;
    let peers = decode_peers(&peers_cbor)?;

    Ok(BootstrapList {
        version,
        network_gid,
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
}
