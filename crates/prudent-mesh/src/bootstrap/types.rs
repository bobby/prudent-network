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

/// Maximum size of an encoded [`SignedBootstrapList`] in bytes (ADR-0064).
///
/// The envelope adds roughly:
/// - signed payload: `BootstrapList` body (≤ 64 KiB cap) + L25 framing
/// - hybrid signature: ~2.7 KiB (Ed25519 64 B + ML-DSA-44 2420 B + COSE wrapping)
/// - signer_credential `MemberVC` envelope: ~6 KiB
/// - chain entries: up to [`MAX_SIGNED_BOOTSTRAP_CHAIN_LEN`] envelopes
///
/// 192 KiB gives headroom for the worst case (saturated payload + max-depth
/// X-Site TC chain). Production lists are typically a few KiB total.
pub const MAX_SIGNED_BOOTSTRAP_LIST_BYTES: usize = 192 * 1024;

/// Maximum X-Site TC chain depth for a [`SignedBootstrapList`] (ADR-0064, L7).
///
/// Matches the per-credential chain cap used by `prudent_admission`'s
/// `Verifier`; cross-Site `BootstrapList` signing is expected to be rare,
/// so a small cap here is operationally safe.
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
    #[error(
        "signed bootstrap list exceeds {MAX_SIGNED_BOOTSTRAP_LIST_BYTES} bytes: {0}"
    )]
    SignedTooLarge(usize),

    /// [`SignedBootstrapList::chain`] exceeded
    /// [`MAX_SIGNED_BOOTSTRAP_CHAIN_LEN`] (ADR-0064, L7).
    #[error(
        "signed bootstrap chain too long: {0} > {MAX_SIGNED_BOOTSTRAP_CHAIN_LEN}"
    )]
    ChainTooLong(usize),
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

/// L25 domain-separation tag for the hybrid signature over a
/// [`BootstrapList`] (ADR-0064).
///
/// The full signing input is:
/// `b"prudent-bootstrap-list-v1\0" ‖ len_be(payload_bytes) ‖ payload_bytes`,
/// where `payload_bytes` is the canonical-dCBOR encoding of the
/// `BootstrapList`. The `"v"` field inside the canonical encoding is
/// defence-in-depth, never primary defence (L25).
pub const BOOTSTRAP_LIST_DOMAIN_TAG: &[u8] = b"prudent-bootstrap-list-v1\0";

/// Build the L25 signing input for a [`BootstrapList`] payload.
///
/// `payload_bytes` is the canonical-dCBOR encoding of the inner
/// `BootstrapList`. Signer and verifier MUST call this helper rather
/// than computing their own framing — drift between the two would break
/// every signed list silently.
pub fn bootstrap_list_signing_input(payload_bytes: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(
        BOOTSTRAP_LIST_DOMAIN_TAG.len() + 8 + payload_bytes.len(),
    );
    buf.extend_from_slice(BOOTSTRAP_LIST_DOMAIN_TAG);
    buf.extend_from_slice(&(payload_bytes.len() as u64).to_be_bytes());
    buf.extend_from_slice(payload_bytes);
    buf
}

/// Admission-layer-served signed `BootstrapList` envelope per ADR-0064.
///
/// Wire layout (CDDL at `spec/cddl/bootstrap/signed-bootstrap-list.cddl`):
///
/// ```text
/// SignedBootstrapList = {
///     "v"                 => uint,                ; format version (= 1)
///     "envelope"          => HybridEnvelope44,    ; signed BootstrapList
///     "signer_credential" => HybridEnvelope44,    ; signer's MemberVC
///     "chain"             => [* HybridEnvelope44] ; X-Site TC chain
/// }
/// ```
///
/// The signer holds a `MemberVC` carrying the `mesh.bootstrap` admission
/// scope, delegated by the Site root. Consumer verification reuses the
/// existing 8-step admission `Verifier` pipeline on `signer_credential`
/// then verifies `envelope` against the verified signer's pubkeys —
/// see [`crate::bootstrap::admission::fetch_signed_bootstrap_list`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedBootstrapList {
    /// Format version (currently 1).
    pub version: u8,
    /// Hybrid-signed envelope. Payload is the canonical-dCBOR encoding
    /// of the inner [`BootstrapList`]; signature is over
    /// [`bootstrap_list_signing_input`]`(payload)`.
    pub envelope: HybridEnvelope44,
    /// The signer's `MemberVC` envelope, carrying the `mesh.bootstrap`
    /// capability. Verified via the admission `Verifier::verify`
    /// pipeline before the bootstrap envelope's signature is checked.
    pub signer_credential: HybridEnvelope44,
    /// X-Site TC envelopes for cross-Site signing. Empty for the
    /// typical within-Site case. Capped at
    /// [`MAX_SIGNED_BOOTSTRAP_CHAIN_LEN`] (L7).
    pub chain: Vec<HybridEnvelope44>,
}

impl SignedBootstrapList {
    /// Validate well-formedness — chain length cap. Per-envelope L7
    /// caps live on the envelope-level decoder; this helper covers the
    /// fields that are not delegated to lower layers.
    pub fn validate(&self) -> Result<(), BootstrapError> {
        if self.chain.len() > MAX_SIGNED_BOOTSTRAP_CHAIN_LEN {
            return Err(BootstrapError::ChainTooLong(self.chain.len()));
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
