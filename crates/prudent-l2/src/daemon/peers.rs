//! Static peers-file loader (ADR-0084 §3) — the **bench membership source**
//! until the live admission feed lands.
//!
//! A prudent-l2 node verifies every inbound control frame against a
//! [`MemberDirectory`] of admitted members' four-pubkey identities. Without
//! a live admission poller on the boards yet, the operator supplies that set
//! as a TOML file listing each peer's four **public** keys (hex) and which
//! one is the group's epoch distributor:
//!
//! ```toml
//! [[peer]]
//! name = "node-a"          # operator label, not load-bearing
//! distributor = true       # exactly one peer may set this
//! ed25519 = "…64 hex…"     # 32-byte Ed25519 verifying key
//! mldsa   = "…2624 hex…"   # 1312-byte ML-DSA-44 verifying key
//! x25519  = "…64 hex…"     # 32-byte X25519 public key
//! mlkem   = "…2368 hex…"   # 1184-byte ML-KEM-768 encapsulation key
//! ```
//!
//! This is a deliberately thin, hex-explicit format an operator scripts from
//! each board's public keys. The **live admission feed** ([`super::roster`] +
//! the `[admission]` config, #50) is the production replacement: it feeds the
//! same directory shape (thumbprint → [`KeySetBytes`]) but sources it from a
//! [`RevocationPoller`](prudent_admission::agents::RevocationPoller) that evicts
//! revoked/expired members live. This static loader is retained as the bench
//! bridge; the two are mutually exclusive (`peers_file` XOR `[admission]`).
//!
//! Every field is length-bounded before decode (L7): the file byte cap, the
//! peer-count cap, and each pubkey's exact expected length.

use std::path::{Path, PathBuf};

use serde::Deserialize;

use prudent_core::identity::{
    KeySetBytes, PubkeyThumbprint, ED25519_PUBKEY_LEN, MLDSA44_PUBKEY_LEN, MLKEM768_PUBKEY_LEN,
    X25519_PUBKEY_LEN,
};

use crate::control::MemberDirectory;

/// L7 cap on the peers-file byte length. A single peer is ~5 KiB of hex
/// (the ML-DSA + ML-KEM keys dominate); 1 MiB comfortably holds
/// [`MAX_PEERS`].
pub const MAX_PEERS_FILE_BYTES: usize = 1024 * 1024;

/// L7 cap on the number of peers loaded from one file.
pub const MAX_PEERS: usize = 64;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PeersFile {
    #[serde(default)]
    peer: Vec<PeerEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerEntry {
    #[serde(default)]
    name: String,
    #[serde(default)]
    distributor: bool,
    ed25519: String,
    mldsa: String,
    x25519: String,
    mlkem: String,
}

/// A parsed peers file: the verification directory + the single authorized
/// distributor's thumbprint (if one was flagged).
pub struct LoadedPeers {
    pub directory: MemberDirectory,
    pub authorized_distributor: Option<PubkeyThumbprint>,
    pub count: usize,
}

/// A peers-file load failure (L11 — every reason discriminated).
#[derive(Debug, thiserror::Error)]
pub enum PeersError {
    #[error("peers file I/O at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("peers file exceeds {MAX_PEERS_FILE_BYTES} bytes: {0}")]
    TooLarge(usize),
    #[error("peers file TOML parse error: {0}")]
    Parse(String),
    #[error("too many peers: {0} > {MAX_PEERS}")]
    TooManyPeers(usize),
    #[error("peer `{name}` field `{field}`: {msg}")]
    BadKey {
        name: String,
        field: &'static str,
        msg: String,
    },
    #[error("peer `{name}`: cannot compute thumbprint: {msg}")]
    Thumbprint { name: String, msg: String },
    #[error("more than one peer flagged distributor: `{first}` and `{second}`")]
    MultipleDistributors { first: String, second: String },
}

/// Load + validate a peers file from disk.
///
/// The L7 byte cap is enforced *during* the read via a bounded reader
/// (`take`), never after: a mis-pointed `peers_file` (a symlink to a huge
/// file, or a device/fifo) must not be slurped fully into memory before the
/// cap is consulted. At most [`MAX_PEERS_FILE_BYTES`] + 1 bytes are read.
pub fn load_peers(path: &Path) -> Result<LoadedPeers, PeersError> {
    use std::io::Read;
    let io_err = |source| PeersError::Io {
        path: path.to_path_buf(),
        source,
    };
    let file = std::fs::File::open(path).map_err(io_err)?;
    let mut buf = Vec::new();
    file.take(MAX_PEERS_FILE_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(io_err)?;
    if buf.len() > MAX_PEERS_FILE_BYTES {
        return Err(PeersError::TooLarge(buf.len()));
    }
    let text = String::from_utf8(buf)
        .map_err(|e| PeersError::Parse(format!("peers file is not valid UTF-8: {e}")))?;
    parse_peers_str(&text)
}

/// Parse + L7-validate a peers file from a TOML string.
pub fn parse_peers_str(s: &str) -> Result<LoadedPeers, PeersError> {
    if s.len() > MAX_PEERS_FILE_BYTES {
        return Err(PeersError::TooLarge(s.len()));
    }
    let parsed: PeersFile = toml::from_str(s).map_err(|e| PeersError::Parse(e.to_string()))?;
    if parsed.peer.len() > MAX_PEERS {
        return Err(PeersError::TooManyPeers(parsed.peer.len()));
    }

    let mut directory = MemberDirectory::new();
    let mut authorized_distributor: Option<(String, PubkeyThumbprint)> = None;
    for p in &parsed.peer {
        let keys = KeySetBytes {
            ed25519: decode_fixed::<ED25519_PUBKEY_LEN>(&p.name, "ed25519", &p.ed25519)?,
            mldsa: decode_hex(&p.name, "mldsa", &p.mldsa, MLDSA44_PUBKEY_LEN)?,
            x25519: decode_fixed::<X25519_PUBKEY_LEN>(&p.name, "x25519", &p.x25519)?,
            mlkem: decode_hex(&p.name, "mlkem", &p.mlkem, MLKEM768_PUBKEY_LEN)?,
        };
        let thumb = directory.insert(keys).map_err(|e| PeersError::Thumbprint {
            name: p.name.clone(),
            msg: format!("{e}"),
        })?;
        if p.distributor {
            if let Some((first, _)) = &authorized_distributor {
                return Err(PeersError::MultipleDistributors {
                    first: first.clone(),
                    second: p.name.clone(),
                });
            }
            authorized_distributor = Some((p.name.clone(), thumb));
        }
    }

    let count = directory.len();
    Ok(LoadedPeers {
        directory,
        authorized_distributor: authorized_distributor.map(|(_, t)| t),
        count,
    })
}

/// Decode a hex field, requiring exactly `expected` bytes.
fn decode_hex(
    name: &str,
    field: &'static str,
    s: &str,
    expected: usize,
) -> Result<Vec<u8>, PeersError> {
    let bytes = hex::decode(s.trim()).map_err(|e| PeersError::BadKey {
        name: name.to_string(),
        field,
        msg: format!("invalid hex: {e}"),
    })?;
    if bytes.len() != expected {
        return Err(PeersError::BadKey {
            name: name.to_string(),
            field,
            msg: format!("expected {expected} bytes, got {}", bytes.len()),
        });
    }
    Ok(bytes)
}

/// Decode a hex field into a fixed-size array of exactly `N` bytes.
fn decode_fixed<const N: usize>(
    name: &str,
    field: &'static str,
    s: &str,
) -> Result<[u8; N], PeersError> {
    let v = decode_hex(name, field, s, N)?;
    let mut out = [0u8; N];
    out.copy_from_slice(&v);
    Ok(out)
}

/// Render a keyset as the `[[peer]]` TOML block this module parses — the
/// inverse of [`parse_peers_str`]. Used by `prudent-l2d export-pubkeys` (via
/// [`super::export_pubkeys_block`]) so the emitted block is, by construction,
/// exactly what the loader accepts.
pub(crate) fn peer_block(name: &str, distributor: bool, kb: &KeySetBytes) -> String {
    format!(
        "[[peer]]\nname = \"{name}\"\ndistributor = {distributor}\ned25519 = \"{}\"\nmldsa = \"{}\"\nx25519 = \"{}\"\nmlkem = \"{}\"\n",
        hex::encode(kb.ed25519),
        hex::encode(&kb.mldsa),
        hex::encode(kb.x25519),
        hex::encode(&kb.mlkem),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use prudent_core::identity::derive_keyset_from_seed;

    fn keyset(seed: u8) -> (KeySetBytes, PubkeyThumbprint) {
        let (ks, _) = derive_keyset_from_seed([seed; 32]);
        let kb: KeySetBytes = (&ks).into();
        (kb, ks.thumbprint())
    }

    #[test]
    fn loads_two_peers_and_finds_distributor() {
        let (a, a_thumb) = keyset(0xA0);
        let (b, _b_thumb) = keyset(0xB0);
        let toml = format!(
            "{}{}",
            peer_block("dist", true, &a),
            peer_block("member", false, &b)
        );
        let loaded = parse_peers_str(&toml).expect("parse");
        assert_eq!(loaded.count, 2);
        assert_eq!(loaded.authorized_distributor, Some(a_thumb));
        assert!(loaded.directory.get(&a_thumb).is_some());
        // The directory resolves each peer's derived MAC too.
        assert!(loaded
            .directory
            .thumb_for_mac(&crate::control::local_mac_from_thumbprint(&a_thumb))
            .is_some());
    }

    #[test]
    fn no_distributor_flag_is_allowed() {
        let (a, _) = keyset(0xA1);
        let loaded = parse_peers_str(&peer_block("m", false, &a)).expect("parse");
        assert_eq!(loaded.count, 1);
        assert_eq!(loaded.authorized_distributor, None);
    }

    #[test]
    fn rejects_two_distributors() {
        let (a, _) = keyset(0xA2);
        let (b, _) = keyset(0xB2);
        let toml = format!(
            "{}{}",
            peer_block("d1", true, &a),
            peer_block("d2", true, &b)
        );
        assert!(matches!(
            parse_peers_str(&toml),
            Err(PeersError::MultipleDistributors { .. })
        ));
    }

    #[test]
    fn rejects_wrong_length_key() {
        let (a, _) = keyset(0xA3);
        // Truncate the ed25519 hex to the wrong length.
        let good = peer_block("m", false, &a);
        let bad = good.replace(&hex::encode(a.ed25519), "aabbccdd");
        assert!(matches!(
            parse_peers_str(&bad),
            Err(PeersError::BadKey {
                field: "ed25519",
                ..
            })
        ));
    }

    #[test]
    fn rejects_non_hex() {
        let (a, _) = keyset(0xA4);
        let good = peer_block("m", false, &a);
        let bad = good.replace(&hex::encode(&a.mldsa), &"z".repeat(MLDSA44_PUBKEY_LEN * 2));
        assert!(matches!(
            parse_peers_str(&bad),
            Err(PeersError::BadKey { field: "mldsa", .. })
        ));
    }

    #[test]
    fn empty_file_is_an_empty_directory() {
        let loaded = parse_peers_str("").expect("parse empty");
        assert_eq!(loaded.count, 0);
        assert_eq!(loaded.authorized_distributor, None);
    }

    #[test]
    fn rejects_oversize_file() {
        let big = "#".repeat(MAX_PEERS_FILE_BYTES + 1);
        assert!(matches!(
            parse_peers_str(&big),
            Err(PeersError::TooLarge(_))
        ));
    }
}
