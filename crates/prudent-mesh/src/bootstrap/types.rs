//! Bootstrap wire types per `MESH_ROUTING.md §5.2` / `§5.3`.
//!
//! `BootstrapList` is the CBOR-encoded list of well-known peers — used both
//! by the operator-configured static path and (wrapped in a
//! [`SignedBootstrapList`] envelope) by the admission-layer-served path
//! per ADR-0064. `BootstrapCandidate` is the runtime struct produced by
//! discovery (static list, mDNS, or admission-layer) and consumed by the
//! connection layer.

use std::fmt;
use std::net::SocketAddr;

use prudent_core::address::NetworkGid;
use prudent_core::codec::cose::HybridEnvelope44;
use prudent_core::credentials::{MAX_PRESENTED_CREDENTIAL_BYTES, MAX_PRESENTED_GROUPS};
use prudent_core::identity::PubkeyThumbprint;
use prudent_core::transparency::LoggedEnvelope44;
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

/// Maximum length of a numeric socket address in the bootstrap list.
pub const MAX_BOOTSTRAP_ADDRESS_LEN: usize = 64;

/// Maximum size of an encoded `BootstrapList` in bytes.
pub const MAX_BOOTSTRAP_LIST_BYTES: usize = 64 * 1024;

/// Maximum encoded signed-bootstrap body (ADR-0097), independent of per-entry
/// and count limits: a valid combination must fit all three budgets.
pub const MAX_SIGNED_BOOTSTRAP_LIST_BYTES: usize = 512 * 1024;
/// Maximum encoded inner-list envelope, including its fixed COSE overhead.
pub const MAX_SIGNED_BOOTSTRAP_ENVELOPE_BYTES: usize = MAX_BOOTSTRAP_LIST_BYTES + 4096;
/// Shared admission Group-count limit; no independent policy value can drift.
pub const MAX_SIGNED_BOOTSTRAP_GROUPS: usize = MAX_PRESENTED_GROUPS;

/// Maximum X-Site TC chain depth for a [`SignedBootstrapList`] (ADR-0064, L7).
///
/// Deliberately narrower than admission's 32-link path cap.
pub const MAX_SIGNED_BOOTSTRAP_CHAIN_LEN: usize = 8;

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
    #[error("COSE signing rejected: {0}")]
    Cose(#[from] prudent_core::codec::cose::EnvelopeError),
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

    /// `valid_until <= valid_from` — degenerate validity window
    /// (ADR-0064).
    #[error("invalid validity window: valid_from={valid_from} >= valid_until={valid_until}")]
    InvalidValidityWindow { valid_from: u64, valid_until: u64 },

    /// Encoded [`SignedBootstrapList`] exceeded
    /// [`MAX_SIGNED_BOOTSTRAP_LIST_BYTES`] (ADR-0064, L7).
    #[error("signed bootstrap list exceeds {MAX_SIGNED_BOOTSTRAP_LIST_BYTES} bytes: {0}")]
    SignedTooLarge(usize),

    /// [`SignedBootstrapList::chain`] exceeded
    /// [`MAX_SIGNED_BOOTSTRAP_CHAIN_LEN`] (ADR-0064, L7).
    #[error("signed bootstrap chain too long: {0} > {MAX_SIGNED_BOOTSTRAP_CHAIN_LEN}")]
    ChainTooLong(usize),

    #[error("signed bootstrap group count {0} exceeds {MAX_SIGNED_BOOTSTRAP_GROUPS}")]
    GroupsTooLong(usize),

    #[error("unsupported {artifact} version: {version}")]
    UnsupportedVersion { artifact: &'static str, version: u8 },

    #[error("signed bootstrap {field} exceeds byte budget: {bytes} > {limit}")]
    EvidenceTooLarge {
        field: &'static str,
        bytes: usize,
        limit: usize,
    },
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
            if c.is_empty() {
                return Err(BootstrapError::Decode("comment must be nonempty".into()));
            }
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
///
/// Carries an explicit `valid_from`/`valid_until` window (epoch ms).
/// The window is enforced by the signed-path consumer
/// ([`crate::bootstrap::admission::fetch_signed_bootstrap_list`]) against a
/// caller-supplied `now_ms` per L26. The static-list path
/// ([`Self::load_from_file`]) does not enforce the window — operators
/// configuring a file already have direct fs-level trust over the bytes
/// and may set `valid_until = u64::MAX` if no expiration is meaningful.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BootstrapList {
    /// Format version (currently 1).
    pub version: u8,
    /// The 40-bit network identifier this list is valid for.
    pub network_gid: NetworkGid,
    /// Earliest epoch ms at which the list is valid. ADR-0064.
    pub valid_from: u64,
    /// Strict upper bound (exclusive) on the validity window, epoch ms.
    /// ADR-0064. Use `u64::MAX` for static-list "no expiration".
    pub valid_until: u64,
    /// Well-known peers.
    pub peers: Vec<BootstrapPeer>,
}

impl BootstrapList {
    /// Validate the entire list against L7 caps + validity window
    /// well-formedness (`valid_until > valid_from`).
    pub fn validate(&self) -> Result<(), BootstrapError> {
        if self.version != 1 {
            return Err(BootstrapError::UnsupportedVersion {
                artifact: "BootstrapList",
                version: self.version,
            });
        }
        if self.valid_until <= self.valid_from {
            return Err(BootstrapError::InvalidValidityWindow {
                valid_from: self.valid_from,
                valid_until: self.valid_until,
            });
        }
        if self.peers.len() > MAX_BOOTSTRAP_PEERS {
            return Err(BootstrapError::TooManyPeers(self.peers.len()));
        }
        for peer in &self.peers {
            peer.validate()?;
        }
        Ok(())
    }

    /// Returns `true` when `valid_from <= now_ms < valid_until`. Used by
    /// the signed-path consumer to enforce the replay window.
    pub fn is_valid_at(&self, now_ms: u64) -> bool {
        self.valid_from <= now_ms && now_ms < self.valid_until
    }
}

// ------------------------------------------------------------------
// SignedBootstrapList (ADR-0064)
// ------------------------------------------------------------------

/// Admission-layer-served signed `BootstrapList` envelope per ADR-0064.
///
/// Wire layout (CDDL at `spec/cddl/bootstrap/signed-bootstrap-list.cddl`):
///
/// ```text
/// SignedBootstrapList = {
///     "v"                 => 1,                   ; format version (= 1)
///     "envelope"          => HybridEnvelope44,    ; signed BootstrapList
///     "signer_credential" => LoggedEnvelope44,    ; signer's MemberVC
///     "chain"             => [0*8 LoggedEnvelope44],
///     "federation_groups" => [0*32 LoggedEnvelope44]
/// }
/// ```
///
/// The signer holds a `MemberVC` carrying the `mesh.bootstrap` admission
/// scope, delegated by the Site root. Consumer verification reuses the
/// existing 8-step admission `Verifier` pipeline on `signer_credential`
/// then verifies `envelope` against the verified signer's pubkeys —
/// see [`crate::bootstrap::admission::fetch_signed_bootstrap_list`].
#[derive(Clone, Eq, PartialEq)]
pub struct SignedBootstrapList {
    /// Format version (currently 1).
    pub version: u8,
    /// Use the strict RFC COSE signing/verification API with the operation-selected
    /// expected purpose/context (PROTOCOLS §3.1 / ADR-0090).
    pub envelope: HybridEnvelope44,
    /// The signer's `MemberVC` envelope, carrying the `mesh.bootstrap`
    /// capability. Verified via the admission `Verifier::verify`
    /// pipeline before the bootstrap envelope's signature is checked.
    pub signer_credential: LoggedEnvelope44,
    /// X-Site TC envelopes for cross-Site signing. Empty for the
    /// typical within-Site case. Capped at
    /// [`MAX_SIGNED_BOOTSTRAP_CHAIN_LEN`] (L7).
    pub chain: Vec<LoggedEnvelope44>,
    /// Applicable private logged Group credentials for the selected verifier.
    pub federation_groups: Vec<LoggedEnvelope44>,
}

impl fmt::Debug for SignedBootstrapList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedBootstrapList")
            .field("version", &self.version)
            .field("payload_bytes", &self.envelope.payload.len())
            .field("chain_entries", &self.chain.len())
            .field("group_entries", &self.federation_groups.len())
            .finish_non_exhaustive()
    }
}

impl SignedBootstrapList {
    /// Validate version, evidence counts, per-entry and exact aggregate bytes.
    pub fn validate(&self) -> Result<(), BootstrapError> {
        // encode() checks these bounds first, then the exact serialized budget.
        self.encode().map(|_| ())
    }

    pub(super) fn validate_bounds(&self) -> Result<(), BootstrapError> {
        if self.version != 1 {
            return Err(BootstrapError::UnsupportedVersion {
                artifact: "SignedBootstrapList",
                version: self.version,
            });
        }
        if self.chain.len() > MAX_SIGNED_BOOTSTRAP_CHAIN_LEN {
            return Err(BootstrapError::ChainTooLong(self.chain.len()));
        }
        if self.federation_groups.len() > MAX_SIGNED_BOOTSTRAP_GROUPS {
            return Err(BootstrapError::GroupsTooLong(self.federation_groups.len()));
        }
        if self.envelope.payload.len() > MAX_BOOTSTRAP_LIST_BYTES {
            return Err(BootstrapError::TooLarge(self.envelope.payload.len()));
        }
        let mut bytes = self.envelope.payload.len();
        for evidence in std::iter::once(&self.signer_credential)
            .chain(&self.chain)
            .chain(&self.federation_groups)
        {
            let size = evidence.envelope.payload.len();
            if size > MAX_PRESENTED_CREDENTIAL_BYTES {
                return Err(BootstrapError::EvidenceTooLarge {
                    field: "admission payload",
                    bytes: size,
                    limit: MAX_PRESENTED_CREDENTIAL_BYTES,
                });
            }
            // At most 41 bounded credentials plus the inner list.
            bytes += size;
        }
        if bytes > MAX_SIGNED_BOOTSTRAP_LIST_BYTES {
            return Err(BootstrapError::SignedTooLarge(bytes));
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
