//! Bootstrap wire types per `MESH_ROUTING.md §5.2`.
//!
//! `BootstrapList` is the CBOR-encoded operator-configured file format;
//! `BootstrapCandidate` is the runtime struct produced by discovery
//! (static list, mDNS, or admission-layer) and consumed by the
//! connection layer.

use std::fmt;
use std::net::SocketAddr;

use prudent_core::address::NetworkGid;
use prudent_core::identity::PubkeyThumbprint;
use thiserror::Error;

// ------------------------------------------------------------------
// L7 caps
// ------------------------------------------------------------------

/// Maximum number of bootstrap peers in a `BootstrapList`.
pub const MAX_BOOTSTRAP_PEERS: usize = 256;

/// Maximum addresses per bootstrap peer.
pub const MAX_ADDRESSES_PER_PEER: usize = 8;

/// Maximum length of the operator comment field.
pub const MAX_COMMENT_LEN: usize = 256;

/// Maximum size of an encoded `BootstrapList` in bytes.
pub const MAX_BOOTSTRAP_LIST_BYTES: usize = 64 * 1024;

/// Configuration for the bootstrap manager.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BootstrapConfig {
    /// Path to the static bootstrap list file.
    pub static_list_path: Option<std::path::PathBuf>,
    /// Whether to enable mDNS discovery.
    pub mdns_enabled: bool,
    /// Whether to enable admission-layer bootstrap (requires feature).
    pub admission_enabled: bool,
}

impl Default for BootstrapConfig {
    fn default() -> Self {
        Self {
            static_list_path: None,
            mdns_enabled: true,
            admission_enabled: false,
        }
    }
}

// ------------------------------------------------------------------
// Error
// ------------------------------------------------------------------

/// Discriminated errors for the bootstrap module (L11).
#[derive(Debug, Error)]
pub enum BootstrapError {
    /// dCBOR decode failure.
    #[error("bootstrap decode failed: {0}")]
    Decode(String),

    /// Encoded list exceeded the L7 byte cap.
    #[error("bootstrap list exceeds {MAX_BOOTSTRAP_LIST_BYTES} bytes: {0}")]
    TooLarge(usize),

    /// Peer count exceeded `MAX_BOOTSTRAP_PEERS`.
    #[error("too many bootstrap peers: {0} > {MAX_BOOTSTRAP_PEERS}")]
    TooManyPeers(usize),

    /// Address count for one peer exceeded `MAX_ADDRESSES_PER_PEER`.
    #[error("too many addresses for peer: {0} > {MAX_ADDRESSES_PER_PEER}")]
    TooManyAddresses(usize),

    /// Peer has no addresses (minimum 1 required per CDDL).
    #[error("peer has no addresses")]
    NoAddresses,

    /// Comment string exceeded `MAX_COMMENT_LEN`.
    #[error("comment too long: {0} > {MAX_COMMENT_LEN}")]
    CommentTooLong(usize),

    /// Static list file I/O failure.
    #[error("bootstrap file I/O: {0}")]
    Io(#[from] std::io::Error),

    /// Thumbprint decode failure (wrong length).
    #[error("invalid thumbprint length: expected 32, got {0}")]
    InvalidThumbprint(usize),

    /// Network GID decode failure (wrong length).
    #[error("invalid network gid length: expected 5, got {0}")]
    InvalidNetworkGid(usize),
}

// ------------------------------------------------------------------
// BootstrapPeer
// ------------------------------------------------------------------

/// One entry in a bootstrap list.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BootstrapPeer {
    /// Expected pubkey thumbprint (32 bytes).
    pub thumbprint: PubkeyThumbprint,
    /// One or more socket addresses to attempt.
    pub addresses: Vec<SocketAddr>,
    /// Operator-readable comment (optional).
    pub comment: Option<String>,
}

impl BootstrapPeer {
    /// Validate against L7 caps. Returns `Ok(())` or a discriminated
    /// `BootstrapError`.
    pub fn validate(&self) -> Result<(), BootstrapError> {
        if self.addresses.is_empty() {
            return Err(BootstrapError::NoAddresses);
        }
        if self.addresses.len() > MAX_ADDRESSES_PER_PEER {
            return Err(BootstrapError::TooManyAddresses(self.addresses.len()));
        }
        if let Some(ref c) = self.comment {
            if c.len() > MAX_COMMENT_LEN {
                return Err(BootstrapError::CommentTooLong(c.len()));
            }
        }
        Ok(())
    }
}

// ------------------------------------------------------------------
// BootstrapList
// ------------------------------------------------------------------

/// Operator-configured or admission-layer-served list of well-known
/// peers for a given network.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BootstrapList {
    /// Format version (currently 1).
    pub version: u8,
    /// The 40-bit network identifier this list is valid for.
    pub network_gid: NetworkGid,
    /// Well-known peers.
    pub peers: Vec<BootstrapPeer>,
}

impl BootstrapList {
    /// Validate the entire list against L7 caps.
    pub fn validate(&self) -> Result<(), BootstrapError> {
        if self.peers.len() > MAX_BOOTSTRAP_PEERS {
            return Err(BootstrapError::TooManyPeers(self.peers.len()));
        }
        for peer in &self.peers {
            peer.validate()?;
        }
        Ok(())
    }
}

// ------------------------------------------------------------------
// BootstrapCandidate
// ------------------------------------------------------------------

/// A peer discovered by one of the three bootstrap mechanisms, ready
/// for the connection layer to attempt a QUIC handshake.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BootstrapCandidate {
    /// Expected thumbprint (if known — mDNS advertises this; static
    /// list always has it; admission-layer always has it).
    pub thumbprint: PubkeyThumbprint,
    /// Address to connect to.
    pub address: SocketAddr,
    /// Which discovery mechanism produced this candidate.
    pub source: BootstrapSource,
}

impl fmt::Display for BootstrapCandidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}@{} (from {:?})",
            hex::encode(self.thumbprint.0),
            self.address,
            self.source
        )
    }
}

// ------------------------------------------------------------------
// BootstrapSource
// ------------------------------------------------------------------

/// Which discovery mechanism produced a candidate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootstrapSource {
    /// Operator-configured static file.
    StaticList,
    /// mDNS local-network discovery.
    Mdns,
    /// Admission-layer DID Document service entry.
    AdmissionLayer,
}
