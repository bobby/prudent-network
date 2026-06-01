//! Bench / operator provisioning helpers for the H1 hardware bench.
//!
//! Three one-shot helpers used by on-device first-boot (and by the
//! `dev/hardware-bench/` image pipeline) to stand up a **TOFU** two-node
//! Prudent Mesh without an admission control plane:
//!
//! * [`node_info`] — print a node's [`PubkeyThumbprint`] (and, given a
//!   `network_gid`, its derived RFC 4193 IPv6 address) from an on-disk
//!   four-PEM keyset. The peer-side first-boot script reads node A's
//!   thumbprint + address out of this to build node B's bootstrap list.
//! * [`gen_bootstrap`] — write a static [`BootstrapList`] CBOR file.
//!   `prudent-meshd run` derives its `network_gid` from this file
//!   (Wave C; `MESH_ROUTING §5.2`), so the bench tooling has to emit it.
//! * [`gen_stub_site_root`] — write a minimal, *decodable*
//!   [`SiteRootPubkey`] CBOR file.
//!
//! **Why a stub site root?** The daemon's `run` path always loads + decodes
//! `cfg.site_root_pubkey_path` as a startup canary (ADR-0068 §4 "no silent
//! degradation"), regardless of the `admission-trust` feature. In a
//! TOFU-only build (no `admission-trust`) the decoded value is dropped —
//! [`crate::daemon::trust_anchors::build_trust_mode`] returns
//! [`crate::trust::TrustMode::TofuOpen`] — but the file must still *parse*.
//! Rather than relax that required-file invariant (which would be
//! relitigating a security discipline), the bench tooling generates a
//! syntactically-valid stub. The stub is never used as a trust anchor.
//!
//! All three are admin one-shots, not exercised by the L18 madsim lane;
//! the [`derive_keyset_from_seed`] call in [`gen_stub_site_root`] takes a
//! caller-supplied (or fixed) seed, not an internal RNG read. Unlike the
//! `runtime` / `signals` modules, this one is **not** gated on `unix` /
//! `not(madsim)`: it is pure file I/O + crypto derivation with no sockets
//! or TUN, so it compiles on every target the daemon feature builds for.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use prudent_core::address::{derive_address_rfc4193, Ipv6Address, NetworkGid};
use prudent_core::credentials::DidUri;
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint};

use crate::bootstrap::{
    BootstrapError, BootstrapList, BootstrapPeer, MAX_ADDRESSES_PER_PEER, MAX_BOOTSTRAP_PEERS,
};
use crate::trust::SiteRootPubkey;

use super::{keyset_from_secrets, load_keyset, KeyfileError};

/// Bytes in a [`NetworkGid`] (40-bit GID per RFC 4193 §3.2.1).
const NETWORK_GID_LEN: usize = 5;
/// Bytes in a [`PubkeyThumbprint`].
const THUMBPRINT_LEN: usize = 32;
/// Bytes in the seed consumed by [`derive_keyset_from_seed`].
const SEED_LEN: usize = 32;

/// Default DID for a stub site root. Only ever printed in logs and never
/// used as a real trust anchor in a TOFU build.
const DEFAULT_STUB_SITE_DID: &str = "did:web:bench.prudent.local";

/// Default fixed seed for a stub site-root keyset. Determinism is fine —
/// the stub is trust-mode-irrelevant under TOFU. Override via `--seed-hex`
/// if a deterministic-but-distinct stub is wanted.
const DEFAULT_STUB_SEED: [u8; SEED_LEN] = [0xAB; SEED_LEN];

/// Errors from the bench provisioning helpers. Discriminated per
/// `feedback_dedicated_failure_counters` discipline so the operator's
/// terminal points at the actual failure, not a generic wrapper.
#[derive(Debug, thiserror::Error)]
pub enum ProvisionError {
    /// Reading the on-disk PEM keyset failed (missing dir, bad mode, …).
    #[error("keyfile: {0}")]
    Keyfile(#[from] KeyfileError),
    /// Writing the output CBOR file failed.
    #[error("write {path}: {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// A hex argument did not decode as hex.
    #[error("{field}: not valid hex: {source}")]
    HexDecode {
        field: &'static str,
        #[source]
        source: hex::FromHexError,
    },
    /// A fixed-width hex argument decoded to the wrong byte length.
    #[error("{field}: expected {expected} bytes ({} hex chars), got {got}", expected * 2)]
    HexLen {
        field: &'static str,
        expected: usize,
        got: usize,
    },
    /// A `--peer` spec was not of the form `THUMBHEX@ADDR[,ADDR…]`.
    #[error("peer spec {index}: expected `THUMBHEX@ADDR[,ADDR,…]`, got `{spec}`")]
    PeerSpecShape { index: usize, spec: String },
    /// A `--peer` spec listed no socket addresses after the `@`.
    #[error("peer spec {index}: no socket addresses after `@`")]
    PeerSpecNoAddrs { index: usize },
    /// A socket address inside a `--peer` spec failed to parse. IPv6 needs
    /// the bracketed form, e.g. `[fd00::1]:16384`.
    #[error("peer spec {index}: bad socket address `{addr}` (IPv6 needs brackets, e.g. [fd00::1]:16384): {source}")]
    PeerSpecAddr {
        index: usize,
        addr: String,
        #[source]
        source: std::net::AddrParseError,
    },
    /// More `--peer` specs than [`MAX_BOOTSTRAP_PEERS`]. Caps the
    /// caller-controlled iteration before building the list
    /// (`feedback_cap_caller_iteration`); `BootstrapList::validate` would
    /// also reject it, but we fail early with the precise count.
    #[error("too many peers: {got} > {max}")]
    TooManyPeers { got: usize, max: usize },
    /// A single `--peer` spec listed more comma-separated addresses than
    /// [`MAX_ADDRESSES_PER_PEER`]. Caps the caller-controlled address
    /// iteration *before* building the address vector
    /// (`feedback_cap_caller_iteration`); `BootstrapPeer::validate` would
    /// also reject it, but we fail early with the precise count + index.
    #[error("peer spec {index}: too many addresses: {got} > {max}")]
    TooManyAddresses {
        index: usize,
        got: usize,
        max: usize,
    },
    /// Constructing / validating the bootstrap list failed.
    #[error("bootstrap list: {0}")]
    Bootstrap(#[from] BootstrapError),
    /// The site DID was malformed.
    #[error("site_did: {0}")]
    SiteDid(#[from] prudent_core::credentials::CredentialError),
    /// Computing the thumbprint from the loaded keyset failed (an
    /// over/under-length pubkey — unreachable for a `genkey`-written
    /// keyset, surfaced rather than panicked).
    #[error("thumbprint: {0}")]
    Thumbprint(#[from] prudent_core::identity::ThumbprintError),
    /// Deriving the RFC 4193 address from keyset + GID failed.
    #[error("address derivation: {0}")]
    Address(#[from] prudent_core::address::AddressError),
}

/// A node's identity facts, returned by [`node_info`] for the caller to
/// format. `address` is `Some` only when a `network_gid` was supplied.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeInfo {
    /// The four-pubkey thumbprint (`PROTOCOLS §4.1`).
    pub thumbprint: PubkeyThumbprint,
    /// The derived RFC 4193 IPv6 address, if a `network_gid` was given.
    pub address: Option<Ipv6Address>,
}

/// Parse a fixed-width hex string into a byte vector, stripping an
/// optional `0x` prefix and enforcing the exact decoded length.
fn parse_fixed_hex(
    field: &'static str,
    s: &str,
    expected: usize,
) -> Result<Vec<u8>, ProvisionError> {
    let trimmed = s.strip_prefix("0x").unwrap_or(s);
    let bytes =
        hex::decode(trimmed).map_err(|source| ProvisionError::HexDecode { field, source })?;
    if bytes.len() != expected {
        return Err(ProvisionError::HexLen {
            field,
            expected,
            got: bytes.len(),
        });
    }
    Ok(bytes)
}

/// Parse a 10-hex-char (`5`-byte) network GID.
fn parse_network_gid(s: &str) -> Result<NetworkGid, ProvisionError> {
    let bytes = parse_fixed_hex("network_gid", s, NETWORK_GID_LEN)?;
    let mut arr = [0u8; NETWORK_GID_LEN];
    arr.copy_from_slice(&bytes);
    Ok(NetworkGid::new(arr))
}

/// Parse a 64-hex-char (`32`-byte) pubkey thumbprint.
fn parse_thumbprint(field: &'static str, s: &str) -> Result<PubkeyThumbprint, ProvisionError> {
    let bytes = parse_fixed_hex(field, s, THUMBPRINT_LEN)?;
    let mut arr = [0u8; THUMBPRINT_LEN];
    arr.copy_from_slice(&bytes);
    Ok(PubkeyThumbprint(arr))
}

/// Load a node's keyset from its four-PEM `keys_dir` and report its
/// thumbprint; if `network_gid_hex` is supplied, also derive its address.
pub fn node_info(
    keys_dir: &Path,
    network_gid_hex: Option<&str>,
) -> Result<NodeInfo, ProvisionError> {
    let secrets = load_keyset(keys_dir)?;
    let keyset = keyset_from_secrets(&secrets);
    let thumbprint = keyset.thumbprint();

    let address = match network_gid_hex {
        Some(hex) => {
            let gid = parse_network_gid(hex)?;
            let keyset_bytes = KeySetBytes::from(&keyset);
            Some(derive_address_rfc4193(gid, &keyset_bytes)?)
        }
        None => None,
    };
    Ok(NodeInfo {
        thumbprint,
        address,
    })
}

/// Parse one `THUMBHEX@ADDR[,ADDR,…]` peer spec into a [`BootstrapPeer`].
fn parse_peer_spec(index: usize, spec: &str) -> Result<BootstrapPeer, ProvisionError> {
    let (thumb_hex, addr_csv) =
        spec.split_once('@')
            .ok_or_else(|| ProvisionError::PeerSpecShape {
                index,
                spec: spec.to_string(),
            })?;
    let thumbprint = parse_thumbprint("peer thumbprint", thumb_hex)?;
    // Cap the caller-controlled address iteration BEFORE parsing each
    // element (`feedback_cap_caller_iteration`): bound the count up front
    // rather than relying on `BootstrapPeer::validate` to reject an
    // already-built oversized vector.
    let nonempty: Vec<&str> = addr_csv.split(',').filter(|a| !a.is_empty()).collect();
    if nonempty.len() > MAX_ADDRESSES_PER_PEER {
        return Err(ProvisionError::TooManyAddresses {
            index,
            got: nonempty.len(),
            max: MAX_ADDRESSES_PER_PEER,
        });
    }
    let mut addresses = Vec::with_capacity(nonempty.len());
    for addr in nonempty {
        let parsed: SocketAddr = addr
            .parse()
            .map_err(|source| ProvisionError::PeerSpecAddr {
                index,
                addr: addr.to_string(),
                source,
            })?;
        addresses.push(parsed);
    }
    if addresses.is_empty() {
        return Err(ProvisionError::PeerSpecNoAddrs { index });
    }
    Ok(BootstrapPeer {
        thumbprint,
        addresses,
        comment: Some(format!("bench peer {index}")),
    })
}

/// Build + validate a static [`BootstrapList`] and write it as canonical
/// dCBOR to `out`. `peer_specs` are `THUMBHEX@ADDR[,ADDR,…]` strings.
/// Returns the number of peers written.
pub fn gen_bootstrap(
    out: &Path,
    network_gid_hex: &str,
    valid_from_ms: u64,
    valid_until_ms: u64,
    peer_specs: &[String],
) -> Result<usize, ProvisionError> {
    if peer_specs.len() > MAX_BOOTSTRAP_PEERS {
        return Err(ProvisionError::TooManyPeers {
            got: peer_specs.len(),
            max: MAX_BOOTSTRAP_PEERS,
        });
    }
    let network_gid = parse_network_gid(network_gid_hex)?;
    let mut peers = Vec::with_capacity(peer_specs.len());
    for (i, spec) in peer_specs.iter().enumerate() {
        peers.push(parse_peer_spec(i, spec)?);
    }
    let list = BootstrapList {
        version: 1,
        network_gid,
        valid_from: valid_from_ms,
        valid_until: valid_until_ms,
        peers,
    };
    // Validate against the same L7 caps the daemon's loader enforces, so
    // a list this tool emits is guaranteed loadable by `run`.
    list.validate()?;
    let bytes = list.encode();
    std::fs::write(out, &bytes).map_err(|source| ProvisionError::Write {
        path: out.to_path_buf(),
        source,
    })?;
    Ok(list.peers.len())
}

/// Write a minimal, decodable stub [`SiteRootPubkey`] CBOR to `out`.
///
/// `did` defaults to `DEFAULT_STUB_SITE_DID`; the keyset is derived from
/// `seed_hex` (a 32-byte hex seed) or `DEFAULT_STUB_SEED`. The result is
/// only ever used to satisfy the daemon's required-decodable-site-root
/// invariant under a TOFU build — never as a real trust anchor.
pub fn gen_stub_site_root(
    out: &Path,
    did: Option<&str>,
    seed_hex: Option<&str>,
) -> Result<(), ProvisionError> {
    let did_uri = DidUri::new(did.unwrap_or(DEFAULT_STUB_SITE_DID))?;
    let seed = match seed_hex {
        Some(hex) => {
            let bytes = parse_fixed_hex("seed", hex, SEED_LEN)?;
            let mut arr = [0u8; SEED_LEN];
            arr.copy_from_slice(&bytes);
            arr
        }
        None => DEFAULT_STUB_SEED,
    };
    let (typed, _secrets) = derive_keyset_from_seed(seed);
    let site_root = SiteRootPubkey::new(did_uri, KeySetBytes::from(&typed));
    let bytes = site_root.encode();
    std::fs::write(out, &bytes).map_err(|source| ProvisionError::Write {
        path: out.to_path_buf(),
        source,
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    const GID_HEX: &str = "cafebabe11";

    #[test]
    fn node_info_round_trips_genkey_and_derives_address() {
        let dir = tempdir().unwrap();
        super::super::generate_keys(dir.path()).unwrap();

        // Without a GID: thumbprint only.
        let info = node_info(dir.path(), None).unwrap();
        assert!(info.address.is_none());

        // With a GID: address is the RFC 4193 fd<gid>::/8 form and is
        // stable across calls (deterministic in keyset + GID).
        let info_g = node_info(dir.path(), Some(GID_HEX)).unwrap();
        assert_eq!(info.thumbprint, info_g.thumbprint);
        let addr = info_g.address.expect("address with gid");
        assert_eq!(addr.0[0], 0xFD, "RFC 4193 prefix byte");
        assert_eq!(&addr.0[1..6], &[0xca, 0xfe, 0xba, 0xbe, 0x11]);
    }

    #[test]
    fn gen_bootstrap_emits_a_loadable_list() {
        let dir = tempdir().unwrap();
        // A node to reference in the list.
        super::super::generate_keys(dir.path()).unwrap();
        let info = node_info(dir.path(), Some(GID_HEX)).unwrap();
        let thumb_hex = hex::encode(info.thumbprint.as_bytes());
        let spec = format!("{thumb_hex}@[::1]:16384,127.0.0.1:16384");

        let out = dir.path().join("bootstrap.cbor");
        let n = gen_bootstrap(&out, GID_HEX, 0, 4_102_444_800_000, &[spec]).unwrap();
        assert_eq!(n, 1);

        // The daemon's loader must accept exactly what we wrote.
        let loaded = BootstrapList::load_from_file(&out).unwrap();
        assert_eq!(
            loaded.network_gid.as_bytes(),
            &[0xca, 0xfe, 0xba, 0xbe, 0x11]
        );
        assert_eq!(loaded.peers.len(), 1);
        assert_eq!(loaded.peers[0].thumbprint, info.thumbprint);
        assert_eq!(loaded.peers[0].addresses.len(), 2);
    }

    #[test]
    fn gen_stub_site_root_is_decodable() {
        let dir = tempdir().unwrap();
        let out = dir.path().join("site-root.cbor");
        gen_stub_site_root(&out, None, None).unwrap();
        // Round-trips through the same decoder the daemon uses at startup.
        let loaded = SiteRootPubkey::load_from_file(&out).unwrap();
        assert_eq!(loaded.site_did.as_str(), DEFAULT_STUB_SITE_DID);
    }

    #[test]
    fn bad_hex_lengths_are_discriminated() {
        let dir = tempdir().unwrap();
        let out = dir.path().join("b.cbor");
        // GID too short.
        let err = gen_bootstrap(&out, "cafe", 0, 1, &[]).unwrap_err();
        assert!(matches!(
            err,
            ProvisionError::HexLen {
                field: "network_gid",
                ..
            }
        ));
        // Peer spec without '@'.
        let err = gen_bootstrap(&out, GID_HEX, 0, 1, &["deadbeef".to_string()]).unwrap_err();
        assert!(matches!(
            err,
            ProvisionError::PeerSpecShape { index: 0, .. }
        ));
    }

    #[test]
    fn too_many_addresses_per_peer_is_capped_before_build() {
        let dir = tempdir().unwrap();
        super::super::generate_keys(dir.path()).unwrap();
        let info = node_info(dir.path(), Some(GID_HEX)).unwrap();
        let thumb_hex = hex::encode(info.thumbprint.as_bytes());

        // MAX_ADDRESSES_PER_PEER + 1 comma-separated addresses on one peer.
        let too_many = (0..=MAX_ADDRESSES_PER_PEER)
            .map(|i| format!("127.0.0.1:{}", 16384 + i))
            .collect::<Vec<_>>()
            .join(",");
        let spec = format!("{thumb_hex}@{too_many}");

        let out = dir.path().join("b.cbor");
        let err = gen_bootstrap(&out, GID_HEX, 0, 1, &[spec]).unwrap_err();
        assert!(matches!(
            err,
            ProvisionError::TooManyAddresses {
                index: 0,
                got,
                max
            } if got == MAX_ADDRESSES_PER_PEER + 1 && max == MAX_ADDRESSES_PER_PEER
        ));
    }
}
