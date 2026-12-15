//! `prudent-meshd` config schema (TOML; ADR-0068 decision 1).
//!
//! The TOML config references on-disk artifacts (PEM keyfiles + CBOR
//! trust anchors) by path. Public-on-the-wire artifacts (Site root
//! pubkey, signed bootstrap list, member VCs) stay in their existing
//! CBOR formats — the config doesn't re-encode them.
//!
//! Per-field L7 caps applied at the serde decode boundary on every
//! `String` and `Vec` field. Body-level caps protect the deserializer
//! from runaway input; per-field caps additionally bound post-parse
//! memory.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use prudent_core::identity::PubkeyThumbprint;
use serde::Deserialize;

/// Default UDP port for the QUIC listener — IANA user range,
/// currently unassigned. ADR-0068 decision 5.
pub const DEFAULT_LISTEN_PORT: u16 = 16384;

/// Default UDS path for the stats query surface. ADR-0068 decision 6.
pub const DEFAULT_STATS_SOCKET: &str = "/tmp/prudent-meshd.sock";

/// L7 cap on the byte size of a TOML config file. Hard ceiling well
/// above any plausible operator config (path strings + handful of
/// VCs); below this cap the per-field caps take over.
pub const MAX_CONFIG_BYTES: usize = 64 * 1024;

/// L7 cap on any path-typed string in the config.
pub const MAX_PATH_BYTES: usize = 4 * 1024;

/// L7 cap on the listen-address string.
pub const MAX_LISTEN_BYTES: usize = 128;

/// L7 cap on the `member_vc_paths` array length. A daemon serving more
/// than this many Member VCs from one identity is not a Prudent Mesh
/// deployment we want to support without an explicit ADR.
pub const MAX_MEMBER_VC_PATHS: usize = 64;

/// Maximum additional issuers with locally pinned status publications.
pub const MAX_STATUS_ISSUER_KEY_PATHS: usize = 64;

/// L7 cap on one `federated_prefixes` entry string. The longest legal
/// value is a full uncompressed IPv6 address (39 chars) + "/128" (4) =
/// 43 bytes; 64 leaves headroom without admitting runaway strings.
pub const MAX_FEDERATED_PREFIX_STR_BYTES: usize = 64;

/// Which TUN backend the daemon should open at startup
/// (3-D.3b.4). Per ADR-0069 §5: TUN open is the data-plane anchor
/// — failing silently to a no-op TUN would let the daemon claim to
/// participate in the mesh while not actually carrying any data,
/// which the spec explicitly forbids. Operators choose at
/// config-parse time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataPlaneKind {
    /// Production: open a real
    /// [`crate::tun::KernelTunDevice`] (Linux + macOS only) and
    /// bring up the interface at the L15-derived IPv6 address.
    /// On unsupported platforms, the daemon fails to start with
    /// `DaemonError::UnsupportedPlatform`.
    Kernel,
    /// Headless: use
    /// [`crate::tun::NoOpTunDevice`] — no IPv6 packets enter or
    /// leave the host. The daemon participates in the mesh's
    /// control plane (peer discovery, root election, peer-table
    /// maintenance) but cannot carry data. Used by:
    ///   - the daemon-binary subprocess tests (no root, no TUN
    ///     permission in CI),
    ///   - operator diagnostic / staging deployments that want
    ///     to observe mesh control-plane behaviour without
    ///     opening a real kernel interface.
    Disabled,
}

impl Default for DataPlaneKind {
    fn default() -> Self {
        Self::Kernel
    }
}

/// Origin of status buckets for native admission and session polling.
#[derive(Debug, Default, Clone, Copy, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum StatusSourceKind {
    #[default]
    Snapshot,
    Https,
}

/// Explicit protected history configuration (ADR-0102). No file is created by
/// parsing or normal daemon startup; use the initialization subcommand first.
#[derive(Debug, Clone, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct StatusHistoryConfig {
    #[serde(deserialize_with = "de_capped_path_req")]
    pub path: PathBuf,
    #[serde(deserialize_with = "de_status_history_id")]
    pub id: String,
    /// Additional Site public-key files pinned only for status publications.
    #[serde(default, deserialize_with = "de_status_issuer_key_paths")]
    pub issuer_key_paths: Vec<PathBuf>,
}
impl StatusHistoryConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !self.path.is_absolute()
            || self.path.as_os_str().as_encoded_bytes().len() > MAX_PATH_BYTES
            || !valid_history_id(&self.id)
        {
            return Err(ConfigError::StatusHistory);
        }
        if self.issuer_key_paths.len() > MAX_STATUS_ISSUER_KEY_PATHS
            || self.issuer_key_paths.iter().any(|path| {
                !path.is_absolute() || path.as_os_str().as_encoded_bytes().len() > MAX_PATH_BYTES
            })
        {
            return Err(ConfigError::StatusIssuerKeyPaths);
        }
        Ok(())
    }
}
/// Local Site root lineage with an independently retained continuity floor.
#[derive(Debug, Clone, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SiteRootLineageConfig {
    #[serde(deserialize_with = "de_capped_path_req")]
    pub(super) path: PathBuf,
    #[serde(deserialize_with = "de_full_hex_digest")]
    pub(super) scope: [u8; 32],
    pub(super) genesis_epoch: u64,
    #[serde(deserialize_with = "de_full_hex_digest")]
    pub(super) genesis_event: [u8; 32],
    pub(super) recovery_threshold: usize,
    #[serde(deserialize_with = "de_root_recovery_paths")]
    pub(super) recovery_key_paths: Vec<PathBuf>,
    pub(super) active_epoch: u64,
    #[serde(deserialize_with = "de_full_hex_digest")]
    pub(super) active_event: [u8; 32],
    pub(super) time_floor_ms: u64,
}

impl SiteRootLineageConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if !self.path.is_absolute()
            || self
                .recovery_key_paths
                .iter()
                .any(|path| !path.is_absolute())
            || self.recovery_threshold == 0
            || self.recovery_threshold > self.recovery_key_paths.len()
            || self.genesis_epoch == 0
            || self.active_epoch < self.genesis_epoch
            || (self.active_epoch == self.genesis_epoch
                && (self.active_event != self.genesis_event || self.time_floor_ms != 0))
        {
            return Err(ConfigError::SiteRootLineage);
        }
        Ok(())
    }
}

fn de_full_hex_digest<'de, D: serde::Deserializer<'de>>(de: D) -> Result<[u8; 32], D::Error> {
    struct Hex;
    impl serde::de::Visitor<'_> for Hex {
        type Value = [u8; 32];

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("64 lowercase hexadecimal digits")
        }

        fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<[u8; 32], E> {
            let mut bytes = [0; 32];
            if value.len() != 64 || value.bytes().any(|b| b.is_ascii_uppercase()) {
                return Err(E::invalid_value(serde::de::Unexpected::Str(value), &self));
            }
            hex::decode_to_slice(value, &mut bytes).map_err(E::custom)?;
            Ok(bytes)
        }
    }
    de.deserialize_str(Hex)
}

const MIN_CHECKPOINT_REFRESH_SECONDS: u64 = 60;
const DEFAULT_CHECKPOINT_REFRESH_SECONDS: u64 = 3600;

/// A single explicitly pinned checkpoint log and its protected local floor.
#[derive(Debug, Clone, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CheckpointHistoryConfig {
    #[serde(deserialize_with = "de_capped_path_req")]
    pub path: PathBuf,
    #[serde(deserialize_with = "de_checkpoint_origin")]
    origin: String,
    #[serde(deserialize_with = "de_checkpoint_verifier")]
    verifier_key: String,
    #[serde(default, deserialize_with = "de_checkpoint_refresh_url")]
    pub(super) refresh_url: Option<String>,
    #[serde(default)]
    refresh_interval_seconds: Option<u64>,
}

impl CheckpointHistoryConfig {
    #[cfg(all(test, feature = "admission-trust", unix, not(madsim)))]
    pub(super) fn for_test(path: PathBuf, origin: String, verifier_key: String) -> Self {
        Self {
            path,
            origin,
            verifier_key,
            refresh_url: None,
            refresh_interval_seconds: None,
        }
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if !self.path.is_absolute() {
            return Err(ConfigError::CheckpointHistoryPath);
        }
        if self.refresh_interval_seconds.is_some_and(|seconds| {
            self.refresh_url.is_none()
                || !(MIN_CHECKPOINT_REFRESH_SECONDS..=DEFAULT_CHECKPOINT_REFRESH_SECONDS)
                    .contains(&seconds)
        }) {
            return Err(ConfigError::CheckpointRefreshInterval);
        }
        #[cfg(feature = "admission-trust")]
        {
            self.pin()?;
            if let Some(url) = &self.refresh_url {
                prudent_admission::transparency::CheckpointTileSource::validate_prefix(url)
                    .map_err(ConfigError::CheckpointRefreshUrl)?;
            }
        }
        Ok(())
    }

    #[cfg(feature = "admission-trust")]
    pub(super) fn refresh_interval(&self) -> std::time::Duration {
        std::time::Duration::from_secs(
            self.refresh_interval_seconds
                .unwrap_or(DEFAULT_CHECKPOINT_REFRESH_SECONDS),
        )
    }

    #[cfg(feature = "admission-trust")]
    pub(super) fn pin(
        &self,
    ) -> Result<prudent_admission::transparency::PinnedContentLog, ConfigError> {
        prudent_admission::transparency::PinnedContentLog::new(
            self.origin.clone(),
            self.verifier_key.clone(),
        )
        .map_err(ConfigError::CheckpointPin)
    }
}

fn de_checkpoint_origin<'de, D: serde::Deserializer<'de>>(de: D) -> Result<String, D::Error> {
    de_checkpoint_string::<D, 512>(de)
}

fn de_checkpoint_verifier<'de, D: serde::Deserializer<'de>>(de: D) -> Result<String, D::Error> {
    de_checkpoint_string::<D, 4096>(de)
}

fn de_checkpoint_refresh_url<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> Result<Option<String>, D::Error> {
    let url = Option::<String>::deserialize(de)?;
    if url
        .as_ref()
        .is_some_and(|url| url.is_empty() || url.len() > 2048)
    {
        return Err(serde::de::Error::custom(
            "checkpoint refresh URL length is out of bounds",
        ));
    }
    Ok(url)
}

fn de_checkpoint_string<'de, D: serde::Deserializer<'de>, const CAP: usize>(
    de: D,
) -> Result<String, D::Error> {
    struct Bounded<const CAP: usize>;
    impl<const CAP: usize> serde::de::Visitor<'_> for Bounded<CAP> {
        type Value = String;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(
                f,
                "a nonempty checkpoint configuration string of at most {CAP} bytes"
            )
        }
        fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<String, E> {
            if s.is_empty() || s.len() > CAP {
                return Err(E::custom("invalid checkpoint configuration string length"));
            }
            Ok(s.to_owned())
        }
    }
    de.deserialize_str(Bounded::<CAP>)
}

fn valid_history_id(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && s.bytes().any(|b| b != b'0')
}
fn de_status_history_id<'de, D: serde::Deserializer<'de>>(de: D) -> Result<String, D::Error> {
    struct IdVisitor;
    impl serde::de::Visitor<'_> for IdVisitor {
        type Value = String;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("64 lowercase nonzero history-ID hex characters")
        }
        fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<String, E> {
            if !valid_history_id(s) {
                return Err(E::custom("invalid bounded status history ID"));
            }
            Ok(s.to_owned())
        }
    }
    de.deserialize_str(IdVisitor)
}

/// Errors surfaced by [`load_config`] / [`validate_config`](super::validate_config).
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("configure site_root_lineage before managing the lineage store")]
    MissingSiteRootLineage,

    #[error("site_root_lineage requires an admission-trust build and a configured admission_snapshot_path")]
    SiteRootLineageNeedsSnapshot,
    #[error("site_root_lineage has an invalid path, recovery threshold or continuity floor")]
    SiteRootLineage,

    #[error("seeded admission requires explicit status_history.path and status_history.id")]
    MissingStatusHistory,
    #[error("seeded admission requires a configured checkpoint_history table")]
    MissingCheckpointHistory,
    #[error("native admission requires a nonzero native_admission_audience")]
    MissingNativeAdmissionAudience,
    #[error("native_admission_audience requires an admission-trust build and a configured admission_snapshot_path")]
    NativeAdmissionAudienceNeedsSnapshot,
    #[error("checkpoint history requires an admission-trust build and a configured admission_snapshot_path")]
    CheckpointHistoryNeedsSnapshot,
    #[error("checkpoint history requires an absolute path")]
    CheckpointHistoryPath,
    #[cfg(feature = "admission-trust")]
    #[error("checkpoint pin rejected: {0}")]
    CheckpointPin(#[source] prudent_admission::transparency::ContentLogError),
    #[cfg(feature = "admission-trust")]
    #[error("checkpoint refresh URL: {0}")]
    CheckpointRefreshUrl(#[source] prudent_admission::transparency::RekorError),
    #[error("checkpoint refresh interval must be 60–3600 seconds and requires refresh_url")]
    CheckpointRefreshInterval,
    #[error(
        "HTTPS status requires an admission-trust build and a configured admission_snapshot_path"
    )]
    HttpsStatusNeedsAdmissionSnapshot,
    #[error("status history requires an absolute bounded path and a nonzero 64-character lowercase hex ID")]
    StatusHistory,
    #[error("status_history.issuer_key_paths requires at most {MAX_STATUS_ISSUER_KEY_PATHS} bounded absolute paths")]
    StatusIssuerKeyPaths,
    #[error("additional status issuer pins require an admission-trust build and a configured admission_snapshot_path")]
    StatusIssuerKeysNeedSnapshot,
    #[error("credential_recipients requires an admission-trust build")]
    CredentialRecipientsNeedAdmission,
    #[error(
        "credential presentation paths require an explicitly listed recipient and an absolute path"
    )]
    CredentialPresentationRecipient,
    #[error("config file read failed: {0}")]
    Io(#[from] std::io::Error),
    #[error(
        "config file exceeds cap: {len} bytes > {} (per-field caps apply below this)",
        MAX_CONFIG_BYTES
    )]
    TooLarge { len: usize },
    #[error("config TOML parse failed: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("listen address parse failed: {0}")]
    ListenAddr(#[from] std::net::AddrParseError),
    #[error("member_vc_paths exceeds cap: {len} > {}", MAX_MEMBER_VC_PATHS)]
    TooManyVcPaths { len: usize },
    /// M5.1c: a `federated_prefixes` entry is not `<ipv6-address>/<len>`
    /// (missing slash, unparseable address, or unparseable length).
    #[error(
        "federated_prefixes entry {index} ({entry:?}): expected \"<ipv6-address>/<prefix-len>\""
    )]
    FederatedPrefixSyntax { index: usize, entry: String },
    /// M5.1c: a `federated_prefixes` entry parsed but is not a valid
    /// canonical prefix — length > 128, or host bits set below the
    /// prefix length. Non-canonical input is REJECTED, not silently
    /// masked (L2: one spelling per route; `fd99::1/32` is an operator
    /// error, not an alias for `fd99::/32`).
    #[error("federated_prefixes entry {index} ({entry:?}): {source}")]
    FederatedPrefix {
        index: usize,
        entry: String,
        source: prudent_core::address::AddressError,
    },
    /// ADR-0082: a `federated_prefixes` entry lies outside RFC 4193 ULA
    /// space (`fc00::/7`). Federation routing is bounded to ULA space —
    /// a non-ULA prefix would be advertised but never matched by any
    /// node, a silent no-op the operator should hear about at
    /// config-check time (L11). Non-ULA federation (e.g. Yggdrasil's
    /// `0200::/7`) is out of v1 scope per ADR-0082.
    #[error(
        "federated_prefixes entry {index} ({entry:?}): outside ULA space (fc00::/7) — \
         federation routing is ULA-bounded (ADR-0082), this prefix would never match"
    )]
    FederatedPrefixNotUla { index: usize, entry: String },
}

/// Raw TOML-deserialized config. Validated → [`DaemonConfig`] via
/// [`DaemonConfigRaw::validate`].
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct DaemonConfigRaw {
    /// QUIC listen address. Default `[::]:16384` (IPv6-only per
    /// ADR-0068 decision 5).
    #[serde(default, deserialize_with = "de_capped_string_listen")]
    listen: Option<String>,

    /// Directory holding the four PEM keyfiles.
    #[serde(default, deserialize_with = "de_capped_path")]
    keys_dir: Option<PathBuf>,

    /// CBOR file: signed Site root pubkey envelope.
    #[serde(deserialize_with = "de_capped_path_req")]
    site_root_pubkey_path: PathBuf,
    #[serde(default)]
    site_root_lineage: Option<SiteRootLineageConfig>,

    /// Operator-provisioned bootstrap file. With a configured network pin
    /// it is a signed public directory.
    #[serde(deserialize_with = "de_capped_path_req")]
    bootstrap_list_path: PathBuf,

    /// Expected network ID for a public bootstrap directory signed by the Site pin.
    #[serde(default, deserialize_with = "de_bootstrap_network_gid")]
    bootstrap_network_gid: Option<prudent_core::address::NetworkGid>,

    /// One or more CBOR-encoded Member VC files. The daemon presents
    /// these to peers during the post-handshake VC negotiation
    /// (ADR-0059).
    #[serde(deserialize_with = "de_capped_path_vec")]
    member_vc_paths: Vec<PathBuf>,

    /// TLS-authenticated devices eligible to receive our credential.
    #[serde(default, deserialize_with = "de_credential_recipients")]
    credential_recipients: HashSet<PubkeyThumbprint>,

    #[serde(default, deserialize_with = "de_credential_presentations")]
    credential_presentations: HashMap<PubkeyThumbprint, PathBuf>,

    /// Optional CBOR file: seeded [`AdmissionSnapshot`](crate::trust::AdmissionSnapshot)
    /// (M4.1, ADR-0080). When set AND the `admission-trust` feature is on,
    /// the daemon provisions its status buckets and expected log ID from it.
    /// An independent pinned checkpoint history supplies checkpoint authority. Absent → the daemon
    /// keeps the fail-closed stub + boot warn (admits nobody). Ignored
    /// entirely in non-`admission-trust` (TOFU) builds.
    #[serde(default, deserialize_with = "de_capped_path")]
    admission_snapshot_path: Option<PathBuf>,
    #[serde(default, deserialize_with = "de_native_admission_audience")]
    native_admission_audience: Option<[u8; 32]>,
    #[serde(default)]
    status_history: Option<StatusHistoryConfig>,
    #[serde(default)]
    checkpoint_history: Option<CheckpointHistoryConfig>,
    #[serde(default)]
    status_source: StatusSourceKind,
    #[cfg(all(feature = "admission-trust", unix, not(madsim)))]
    #[serde(default)]
    authenticated_time: Option<prudent_admission::authenticated_time::Config>,

    /// UDS path for the stats query surface (ADR-0068 decision 6).
    #[serde(default, deserialize_with = "de_capped_path")]
    stats_socket: Option<PathBuf>,

    /// TUN backend selector (3-D.3b.4). Defaults to
    /// [`DataPlaneKind::Kernel`] when absent so production
    /// deployments don't have to opt in; tests + headless ops
    /// deployments set `data_plane = "disabled"`.
    #[serde(default)]
    data_plane: DataPlaneKind,

    /// ADR-0077: whether this node is an internet gateway — it holds a
    /// live uplink and will egress non-member destinations on the
    /// mesh's behalf. Defaults to `false`. The host role-manager
    /// (`prudent-netmgr`) owns this value: it flips the flag + restarts
    /// the daemon when the uplink comes/goes. The daemon never probes
    /// interfaces itself (L26).
    #[serde(default)]
    gateway: bool,

    /// Topology 2 (`hardware/DESIGN.md` M1): enable mDNS neighbor
    /// discovery + advertise over the single-hop 802.11s segment so 3+
    /// nodes self-peer with their radio-adjacent neighbors (Prudent tree
    /// routing carries multi-hop from there). Defaults to `false` — the
    /// static bootstrap list alone still works; deployments that want
    /// zero-config self-assembly opt in. The mDNS browse is a no-op
    /// under `madsim` (no real multicast), so this never affects the
    /// determinism lane.
    #[serde(default)]
    mdns: bool,

    /// M5 (scoped federation adverts): the peer-network prefixes this
    /// node can reach across a federation boundary, as
    /// `"<ipv6-address>/<prefix-len>"` strings (e.g. `"fd99:aabb::/32"`).
    /// Defaults to empty — no federated reach. Same ownership as
    /// `gateway`: the host role-manager writes the value and SIGHUPs
    /// the daemon; the daemon never probes interfaces (L26). Parsed
    /// strictly-canonically at validate time (host bits below the
    /// prefix length are rejected, not masked — L2), capped at
    /// `MAX_FEDERATED_PREFIXES` (L7, matching the advert decode cap),
    /// and bounded to RFC 4193 ULA space (`fc00::/7`) per ADR-0082 —
    /// federation routing only ever matches ULA destinations, so a
    /// non-ULA entry would be a silently-inert advert.
    #[serde(default, deserialize_with = "de_capped_federated_prefixes")]
    federated_prefixes: Vec<String>,
}

/// Validated daemon config — every field has a concrete value (defaults
/// applied) and every string is within its cap.
///
/// The local bootstrap file supplies the network ID. Public directories
/// also require the operator to pin the expected network ID.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub listen: SocketAddr,
    pub keys_dir: PathBuf,
    pub site_root_pubkey_path: PathBuf,
    pub site_root_lineage: Option<SiteRootLineageConfig>,
    pub bootstrap_list_path: PathBuf,
    pub bootstrap_network_gid: Option<prudent_core::address::NetworkGid>,
    pub member_vc_paths: Vec<PathBuf>,
    pub credential_recipients: HashSet<PubkeyThumbprint>,
    pub credential_presentations: HashMap<PubkeyThumbprint, PathBuf>,
    /// Optional seeded admission snapshot (M4.1, ADR-0080) — the daemon's
    /// functional-verifier provisioning source. Set from the raw config's
    /// `admission_snapshot_path` TOML key.
    pub admission_snapshot_path: Option<PathBuf>,
    /// Expected deployment audience for the native daemon's membership verifier.
    pub native_admission_audience: Option<[u8; 32]>,
    pub status_history: Option<StatusHistoryConfig>,
    pub checkpoint_history: Option<CheckpointHistoryConfig>,
    pub status_source: StatusSourceKind,
    /// Optional pinned Roughtime sources for admission decisions.
    #[cfg(all(feature = "admission-trust", unix, not(madsim)))]
    pub authenticated_time: Option<prudent_admission::authenticated_time::Config>,
    pub stats_socket: PathBuf,
    pub data_plane: DataPlaneKind,
    /// ADR-0077: internet-gateway role — `true` when this node holds a
    /// live uplink and egresses non-member destinations for the mesh.
    /// The host role-manager owns the value (flips it + restarts the
    /// daemon); the daemon never probes interfaces (L26).
    pub gateway: bool,
    /// Topology 2 (M1): enable mDNS neighbor discovery + advertise so
    /// nodes self-peer with their radio-adjacent neighbors. Default false.
    pub mdns: bool,
    /// M5: the peer-network prefixes this node advertises it can reach
    /// across a federation boundary — parsed, canonical, and within
    /// the `MAX_FEDERATED_PREFIXES` cap. Empty = no federated reach.
    /// The host role-manager owns the value (edits the config +
    /// SIGHUPs), same as `gateway`.
    pub federated_prefixes: Vec<prudent_core::address::Ipv6Prefix>,
}

impl DaemonConfigRaw {
    fn validate(self) -> Result<DaemonConfig, ConfigError> {
        if self.member_vc_paths.len() > MAX_MEMBER_VC_PATHS {
            return Err(ConfigError::TooManyVcPaths {
                len: self.member_vc_paths.len(),
            });
        }

        if !self.credential_recipients.is_empty() && !cfg!(feature = "admission-trust") {
            return Err(ConfigError::CredentialRecipientsNeedAdmission);
        }

        if self
            .credential_presentations
            .iter()
            .any(|(recipient, path)| {
                !self.credential_recipients.contains(recipient) || !path.is_absolute()
            })
        {
            return Err(ConfigError::CredentialPresentationRecipient);
        }

        if let Some(history) = &self.status_history {
            history.validate()?;
            if !history.issuer_key_paths.is_empty()
                && (!cfg!(feature = "admission-trust") || self.admission_snapshot_path.is_none())
            {
                return Err(ConfigError::StatusIssuerKeysNeedSnapshot);
            }
        }
        let has_admission =
            cfg!(feature = "admission-trust") && self.admission_snapshot_path.is_some();
        if self.native_admission_audience.is_some() && !has_admission {
            return Err(ConfigError::NativeAdmissionAudienceNeedsSnapshot);
        }
        if has_admission {
            if self.status_history.is_none() {
                return Err(ConfigError::MissingStatusHistory);
            }
            if self.checkpoint_history.is_none() {
                return Err(ConfigError::MissingCheckpointHistory);
            }
        }
        if let Some(history) = &self.checkpoint_history {
            if !cfg!(feature = "admission-trust") || self.admission_snapshot_path.is_none() {
                return Err(ConfigError::CheckpointHistoryNeedsSnapshot);
            }
            history.validate()?;
        }
        if self.status_source == StatusSourceKind::Https
            && (!cfg!(feature = "admission-trust") || self.admission_snapshot_path.is_none())
        {
            return Err(ConfigError::HttpsStatusNeedsAdmissionSnapshot);
        }
        if let Some(lineage) = &self.site_root_lineage {
            if !cfg!(feature = "admission-trust") || self.admission_snapshot_path.is_none() {
                return Err(ConfigError::SiteRootLineageNeedsSnapshot);
            }
            lineage.validate()?;
        }
        let listen_str = self
            .listen
            .unwrap_or_else(|| format!("[::]:{DEFAULT_LISTEN_PORT}"));
        let listen: SocketAddr = listen_str.parse()?;

        let keys_dir = self.keys_dir.unwrap_or_else(|| PathBuf::from("./keys"));
        let stats_socket = self
            .stats_socket
            .unwrap_or_else(|| PathBuf::from(DEFAULT_STATS_SOCKET));

        // M5.1c: parse each federated-prefix string strictly. The vec
        // cap fired at the serde boundary; per-entry syntax + canonical
        // validation happens here so `check-config` reports the exact
        // offending entry.
        let mut federated_prefixes = Vec::with_capacity(self.federated_prefixes.len());
        for (index, entry) in self.federated_prefixes.iter().enumerate() {
            federated_prefixes.push(parse_federated_prefix(index, entry)?);
        }

        Ok(DaemonConfig {
            listen,
            keys_dir,
            site_root_pubkey_path: self.site_root_pubkey_path,
            site_root_lineage: self.site_root_lineage,
            bootstrap_list_path: self.bootstrap_list_path,
            bootstrap_network_gid: self.bootstrap_network_gid,
            member_vc_paths: self.member_vc_paths,
            credential_recipients: self.credential_recipients,
            credential_presentations: self.credential_presentations,
            admission_snapshot_path: self.admission_snapshot_path,
            native_admission_audience: self.native_admission_audience,
            status_history: self.status_history,
            checkpoint_history: self.checkpoint_history,
            status_source: self.status_source,
            #[cfg(all(feature = "admission-trust", unix, not(madsim)))]
            authenticated_time: self.authenticated_time,
            stats_socket,
            data_plane: self.data_plane,
            gateway: self.gateway,
            mdns: self.mdns,
            federated_prefixes,
        })
    }
}

/// M5.1c: parse one `"<ipv6-address>/<prefix-len>"` config entry into a
/// canonical [`prudent_core::address::Ipv6Prefix`]. Strict on both
/// halves: the address must parse as IPv6, the length must be a base-10
/// integer ≤ 128, and host bits below the length must be zero
/// (rejected, never masked — L2 one-spelling-per-route).
fn parse_federated_prefix(
    index: usize,
    entry: &str,
) -> Result<prudent_core::address::Ipv6Prefix, ConfigError> {
    let syntax_err = || ConfigError::FederatedPrefixSyntax {
        index,
        entry: entry.to_string(),
    };
    let (addr_str, len_str) = entry.split_once('/').ok_or_else(syntax_err)?;
    let addr: std::net::Ipv6Addr = addr_str.parse().map_err(|_| syntax_err())?;
    let len: u8 = len_str.parse().map_err(|_| syntax_err())?;
    let prefix = prudent_core::address::Ipv6Prefix::new(addr.octets(), len).map_err(|source| {
        ConfigError::FederatedPrefix {
            index,
            entry: entry.to_string(),
            source,
        }
    })?;
    // ADR-0082: federation routing is bounded to ULA space (fc00::/7).
    // The whole prefix must sit inside it: len ≥ 7 AND the base address
    // is ULA. (A shorter prefix — e.g. ::/0 — spans non-ULA space and
    // would still only ever match ULA destinations; rejecting it keeps
    // the config an honest statement of what the node can carry.)
    if len < 7 || !prudent_core::address::Ipv6Address::new(*prefix.prefix_bytes()).is_unique_local()
    {
        return Err(ConfigError::FederatedPrefixNotUla {
            index,
            entry: entry.to_string(),
        });
    }
    Ok(prefix)
}

// ----- L7-capped deserializers -------------------------------------------

fn de_capped_string_listen<'de, D>(de: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt: Option<String> = Option::deserialize(de)?;
    if let Some(ref s) = opt {
        if s.len() > MAX_LISTEN_BYTES {
            return Err(serde::de::Error::custom(format!(
                "listen string exceeds cap: {} > {MAX_LISTEN_BYTES}",
                s.len()
            )));
        }
    }
    Ok(opt)
}

fn de_capped_path<'de, D>(de: D) -> Result<Option<PathBuf>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt: Option<String> = Option::deserialize(de)?;
    if let Some(ref s) = opt {
        if s.len() > MAX_PATH_BYTES {
            return Err(serde::de::Error::custom(format!(
                "path string exceeds cap: {} > {MAX_PATH_BYTES}",
                s.len()
            )));
        }
    }
    Ok(opt.map(PathBuf::from))
}

fn de_capped_path_req<'de, D>(de: D) -> Result<PathBuf, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let s: String = String::deserialize(de)?;
    if s.len() > MAX_PATH_BYTES {
        return Err(serde::de::Error::custom(format!(
            "path string exceeds cap: {} > {MAX_PATH_BYTES}",
            s.len()
        )));
    }
    Ok(PathBuf::from(s))
}

fn de_bootstrap_network_gid<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> Result<Option<prudent_core::address::NetworkGid>, D::Error> {
    let encoded = String::deserialize(de)?;
    let mut gid = [0; 5];
    if encoded.len() != 10 || hex::decode_to_slice(encoded, &mut gid).is_err() {
        return Err(serde::de::Error::custom(
            "bootstrap network ID must contain ten hex characters",
        ));
    }
    Ok(Some(prudent_core::address::NetworkGid::new(gid)))
}

fn de_native_admission_audience<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> Result<Option<[u8; 32]>, D::Error> {
    let bytes = de_full_hex_digest(de)?;
    if bytes == [0; 32] {
        return Err(serde::de::Error::custom(
            "native admission audience must be nonzero",
        ));
    }
    Ok(Some(bytes))
}

fn decode_recipient(value: &str) -> Result<PubkeyThumbprint, &'static str> {
    let mut thumbprint = [0; 32];
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || hex::decode_to_slice(value, &mut thumbprint).is_err()
    {
        return Err("invalid credential recipient thumbprint");
    }
    Ok(PubkeyThumbprint(thumbprint))
}

fn de_credential_presentations<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> Result<HashMap<PubkeyThumbprint, PathBuf>, D::Error> {
    use crate::routing::runner::MAX_DIRECT_PEERS;
    use serde::de::{Error as _, MapAccess, Visitor};
    use std::fmt;

    #[derive(Deserialize)]
    struct BoundedPath(#[serde(deserialize_with = "de_capped_path_req")] PathBuf);

    struct Presentations;
    impl<'de> Visitor<'de> for Presentations {
        type Value = HashMap<PubkeyThumbprint, PathBuf>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a bounded table from device thumbprints to presentation paths")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut presentations = HashMap::new();
            while let Some(key) = map.next_key::<String>()? {
                if presentations.len() >= MAX_DIRECT_PEERS {
                    return Err(A::Error::custom("too many credential presentation paths"));
                }
                let recipient = decode_recipient(&key).map_err(A::Error::custom)?;
                let BoundedPath(path) = map.next_value()?;
                if presentations.insert(recipient, path).is_some() {
                    return Err(A::Error::custom(
                        "duplicate credential presentation recipient",
                    ));
                }
            }
            Ok(presentations)
        }
    }

    de.deserialize_map(Presentations)
}

fn de_credential_recipients<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> Result<HashSet<PubkeyThumbprint>, D::Error> {
    use crate::routing::runner::MAX_DIRECT_PEERS;
    use serde::de::{Error as _, IgnoredAny, SeqAccess, Visitor};
    use std::fmt;

    struct Recipients;
    impl<'de> Visitor<'de> for Recipients {
        type Value = HashSet<PubkeyThumbprint>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a bounded array of unique 64-character lowercase hex thumbprints")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut recipients = HashSet::new();
            while recipients.len() < MAX_DIRECT_PEERS {
                let Some(value) = seq.next_element::<String>()? else {
                    return Ok(recipients);
                };
                let thumbprint = decode_recipient(&value).map_err(A::Error::custom)?;
                if !recipients.insert(thumbprint) {
                    return Err(A::Error::custom(
                        "duplicate credential recipient thumbprint",
                    ));
                }
            }
            if seq.next_element::<IgnoredAny>()?.is_some() {
                return Err(A::Error::custom("too many credential recipients"));
            }
            Ok(recipients)
        }
    }

    de.deserialize_seq(Recipients)
}

fn de_status_issuer_key_paths<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> Result<Vec<PathBuf>, D::Error> {
    de_bounded_paths::<D, MAX_STATUS_ISSUER_KEY_PATHS>(de)
}

fn de_root_recovery_paths<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> Result<Vec<PathBuf>, D::Error> {
    de_bounded_paths::<D, { prudent_core::credentials::MAX_RECOVERY_APPROVERS }>(de)
}

fn de_bounded_paths<'de, D: serde::Deserializer<'de>, const MAX: usize>(
    de: D,
) -> Result<Vec<PathBuf>, D::Error> {
    #[derive(Deserialize)]
    struct BoundedPath(#[serde(deserialize_with = "de_capped_path_req")] PathBuf);

    struct Paths<const MAX: usize>;
    impl<'de, const MAX: usize> serde::de::Visitor<'de> for Paths<MAX> {
        type Value = Vec<PathBuf>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "at most {MAX} paths")
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut paths = Vec::new();
            while paths.len() < MAX {
                match seq.next_element::<BoundedPath>()? {
                    Some(BoundedPath(path)) => paths.push(path),
                    None => return Ok(paths),
                }
            }
            if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                return Err(serde::de::Error::invalid_length(MAX + 1, &self));
            }
            Ok(paths)
        }
    }

    de.deserialize_seq(Paths::<MAX>)
}

fn de_capped_path_vec<'de, D>(de: D) -> Result<Vec<PathBuf>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v: Vec<String> = Vec::deserialize(de)?;
    if v.len() > MAX_MEMBER_VC_PATHS {
        return Err(serde::de::Error::custom(format!(
            "member_vc_paths vec exceeds cap: {} > {MAX_MEMBER_VC_PATHS}",
            v.len()
        )));
    }
    let mut out = Vec::with_capacity(v.len());
    for s in v {
        if s.len() > MAX_PATH_BYTES {
            return Err(serde::de::Error::custom(format!(
                "member_vc_paths entry exceeds cap: {} > {MAX_PATH_BYTES}",
                s.len()
            )));
        }
        out.push(PathBuf::from(s));
    }
    Ok(out)
}

/// M5.1c: L7-capped deserializer for the `federated_prefixes` string
/// array — array length capped at the same
/// [`prudent_core::routing::MAX_FEDERATED_PREFIXES`] the advert decoder
/// enforces (produce-side parity), each entry capped at
/// [`MAX_FEDERATED_PREFIX_STR_BYTES`]. Semantic parsing (syntax +
/// canonical form) happens in `validate` so errors carry the entry
/// index.
fn de_capped_federated_prefixes<'de, D>(de: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use prudent_core::routing::MAX_FEDERATED_PREFIXES;
    let v: Vec<String> = Vec::deserialize(de)?;
    if v.len() > MAX_FEDERATED_PREFIXES {
        return Err(serde::de::Error::custom(format!(
            "federated_prefixes vec exceeds cap: {} > {MAX_FEDERATED_PREFIXES}",
            v.len()
        )));
    }
    for s in &v {
        if s.len() > MAX_FEDERATED_PREFIX_STR_BYTES {
            return Err(serde::de::Error::custom(format!(
                "federated_prefixes entry exceeds cap: {} > {MAX_FEDERATED_PREFIX_STR_BYTES}",
                s.len()
            )));
        }
    }
    Ok(v)
}

// ----- Public API --------------------------------------------------------

/// Parse a TOML config string into a validated [`DaemonConfig`].
/// Applies the body-level cap; per-field caps fire inside the
/// deserializer.
pub fn parse_config_str(s: &str) -> Result<DaemonConfig, ConfigError> {
    if s.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::TooLarge { len: s.len() });
    }
    let raw: DaemonConfigRaw = toml::from_str(s)?;
    raw.validate()
}

/// Read + parse + validate a TOML config from disk. Used by both the
/// daemon's `run` subcommand and its `check-config` subcommand.
pub fn load_config(path: &Path) -> Result<DaemonConfig, ConfigError> {
    let body = std::fs::read_to_string(path)?;
    parse_config_str(&body)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"
        site_root_pubkey_path = "/etc/prudent-mesh/site-root.cbor"
        bootstrap_list_path   = "/etc/prudent-mesh/bootstrap.cbor"
        member_vc_paths       = ["/etc/prudent-mesh/vc.cbor"]
    "#;

    #[cfg(feature = "admission-trust")]
    #[test]
    fn presentation_paths_require_a_listed_recipient_and_absolute_file() {
        let recipient = "ab".repeat(32);
        let configured = format!("{MINIMAL}\ncredential_recipients=['{recipient}']");
        let input = |recipient: &str, path: &str| {
            format!("{configured}\n[credential_presentations]\n'{recipient}'='{path}'")
        };
        let cfg = parse_config_str(&input(&recipient, "/etc/prudent/peer.cbor")).unwrap();
        assert_eq!(
            cfg.credential_presentations[&PubkeyThumbprint([0xab; 32])],
            PathBuf::from("/etc/prudent/peer.cbor")
        );
        for denied in [
            input(&recipient, "relative.cbor"),
            input(&"ac".repeat(32), "/etc/prudent/peer.cbor"),
        ] {
            assert!(matches!(
                parse_config_str(&denied),
                Err(ConfigError::CredentialPresentationRecipient)
            ));
        }
    }

    #[test]
    fn credential_recipients_use_full_unique_thumbprints() {
        let valid = "ab".repeat(32);
        let input = format!("{MINIMAL}\ncredential_recipients=['{valid}']");
        #[cfg(feature = "admission-trust")]
        assert!(parse_config_str(&input)
            .unwrap()
            .credential_recipients
            .contains(&PubkeyThumbprint([0xab; 32])));
        #[cfg(not(feature = "admission-trust"))]
        assert!(matches!(
            parse_config_str(&input),
            Err(ConfigError::CredentialRecipientsNeedAdmission)
        ));
        assert!(parse_config_str(MINIMAL)
            .unwrap()
            .credential_recipients
            .is_empty());
        for bad in [
            format!("'{valid}','{valid}'"),
            "'abababab'".into(),
            format!("'{}'", valid.to_uppercase()),
        ] {
            assert!(matches!(
                parse_config_str(&format!("{MINIMAL}\ncredential_recipients=[{bad}]")),
                Err(ConfigError::Toml(_))
            ));
        }
    }

    #[test]
    fn status_issuer_paths_are_bounded_and_need_seeded_admission() {
        let history = format!("path='/var/lib/status.sqlite'\nid='{}'", "ab".repeat(32));
        let paths_config = |paths: &str| format!("{history}\nissuer_key_paths=[{paths}]");
        let remote = "'/etc/prudent/remote.cbor'";
        let parsed: StatusHistoryConfig = toml::from_str(&paths_config(remote)).unwrap();
        parsed.validate().unwrap();
        assert_eq!(
            parsed.issuer_key_paths,
            [PathBuf::from("/etc/prudent/remote.cbor")]
        );

        let config = format!("{MINIMAL}\n[status_history]\n{}", paths_config(remote));
        assert!(matches!(
            parse_config_str(&config),
            Err(ConfigError::StatusIssuerKeysNeedSnapshot)
        ));
        let relative: StatusHistoryConfig =
            toml::from_str(&paths_config("'relative.cbor'")).unwrap();
        assert!(matches!(
            relative.validate(),
            Err(ConfigError::StatusIssuerKeyPaths)
        ));
        let long = format!("'/{}'", "x".repeat(MAX_PATH_BYTES));
        let too_many = vec![remote; MAX_STATUS_ISSUER_KEY_PATHS + 1].join(",");
        for invalid in [&long, &too_many] {
            let input = format!("{MINIMAL}\n[status_history]\n{}", paths_config(invalid));
            assert!(matches!(
                parse_config_str(&input),
                Err(ConfigError::Toml(_))
            ));
        }
    }

    #[test]
    fn root_lineage_config_bounds_recovery_keys_and_rejects_an_unseeded_daemon() {
        let table = |paths: &str, event: &str| {
            format!(
            "path='/var/lib/lineage.sqlite'\nscope='{event}'\ngenesis_epoch=1\n             genesis_event='{event}'\nrecovery_threshold=1\nrecovery_key_paths=[{paths}]\n             active_epoch=1\nactive_event='{event}'\ntime_floor_ms=0"
        )
        };
        let event = "ab".repeat(32);
        let key = "'/etc/prudent/officer.cbor'";
        let lineage: SiteRootLineageConfig = toml::from_str(&table(key, &event)).unwrap();
        assert!(lineage.validate().is_ok());
        let relative: SiteRootLineageConfig =
            toml::from_str(&table("'officer.cbor'", &event)).unwrap();
        assert!(matches!(
            relative.validate(),
            Err(ConfigError::SiteRootLineage)
        ));
        let input = format!("{MINIMAL}\n[site_root_lineage]\n{}", table(key, &event));
        assert!(matches!(
            parse_config_str(&input),
            Err(ConfigError::SiteRootLineageNeedsSnapshot)
        ));
        let too_many = vec![key; prudent_core::credentials::MAX_RECOVERY_APPROVERS + 1].join(",");
        assert!(toml::from_str::<SiteRootLineageConfig>(&table(&too_many, &event)).is_err());
        assert!(
            toml::from_str::<SiteRootLineageConfig>(&table(key, &event.to_uppercase())).is_err()
        );
    }

    #[test]
    fn minimal_config_parses_with_defaults() {
        let cfg = parse_config_str(MINIMAL).expect("parse minimal");
        assert_eq!(cfg.listen.port(), DEFAULT_LISTEN_PORT);
        assert!(cfg.listen.is_ipv6());
        assert_eq!(cfg.keys_dir, PathBuf::from("./keys"));
        assert_eq!(cfg.stats_socket, PathBuf::from(DEFAULT_STATS_SOCKET));
        assert_eq!(cfg.member_vc_paths.len(), 1);
        // 3-D.3b.4: omitted `data_plane` defaults to `Kernel` so
        // production deployments don't have to opt in.
        assert_eq!(cfg.data_plane, DataPlaneKind::Kernel);
    }

    #[test]
    fn https_status_requires_provisioned_admission() {
        let config = format!("{MINIMAL}\nstatus_source = \"https\"");
        assert!(matches!(
            parse_config_str(&config),
            Err(ConfigError::HttpsStatusNeedsAdmissionSnapshot)
        ));
        let config = format!(
            "{config}\nadmission_snapshot_path = \"/etc/prudent/admission.cbor\"\n[status_history]\npath = \"/var/lib/prudent/status.sqlite\"\nid = \"{}\"",
            "01".repeat(32),
        );
        #[cfg(feature = "admission-trust")]
        {
            assert!(matches!(
                parse_config_str(&config),
                Err(ConfigError::MissingCheckpointHistory)
            ));
            let origin = "log.example/mesh";
            let name = signed_note::KeyName::new(origin.to_owned()).unwrap();
            let (_, key) = prudent_core::identity::derive_keyset_from_seed([0x13; 32]);
            let key =
                signed_note::new_encoded_ed25519_verifier_key(&name, &key.ed25519.verifying_key());
            let config = format!(
                "{config}\n[checkpoint_history]\npath='/var/lib/prudent/checkpoint.sqlite'\norigin='{origin}'\nverifier_key='{key}'",
            );
            assert_eq!(
                parse_config_str(&config).unwrap().status_source,
                StatusSourceKind::Https
            );
        }
        #[cfg(not(feature = "admission-trust"))]
        assert!(matches!(
            parse_config_str(&config),
            Err(ConfigError::HttpsStatusNeedsAdmissionSnapshot)
        ));
    }

    #[test]
    fn explicit_overrides_take_effect() {
        let s = r#"
            listen                = "[fd00::1]:9999"
            keys_dir              = "/var/lib/prudent-mesh/keys"
            site_root_pubkey_path = "/x/site.cbor"
            bootstrap_list_path   = "/x/bootstrap.cbor"
            member_vc_paths       = ["/x/v1.cbor", "/x/v2.cbor"]
            stats_socket          = "/run/prudent-meshd.sock"
            data_plane            = "disabled"
        "#;
        let cfg = parse_config_str(s).expect("parse");
        assert_eq!(cfg.listen.port(), 9999);
        assert_eq!(cfg.keys_dir, PathBuf::from("/var/lib/prudent-mesh/keys"));
        assert_eq!(cfg.stats_socket, PathBuf::from("/run/prudent-meshd.sock"));
        assert_eq!(cfg.member_vc_paths.len(), 2);
        assert_eq!(cfg.data_plane, DataPlaneKind::Disabled);
    }

    #[test]
    fn data_plane_kernel_parses_explicitly() {
        let s = r#"
            site_root_pubkey_path = "/x/site.cbor"
            bootstrap_list_path   = "/x/bootstrap.cbor"
            member_vc_paths       = ["/x/v.cbor"]
            data_plane            = "kernel"
        "#;
        let cfg = parse_config_str(s).expect("parse");
        assert_eq!(cfg.data_plane, DataPlaneKind::Kernel);
    }

    #[test]
    fn data_plane_unknown_value_is_rejected() {
        // serde rejects unknown enum variants — operators with
        // typos get a hard parse error rather than a silent fallback
        // to Kernel.
        let s = r#"
            site_root_pubkey_path = "/x/site.cbor"
            bootstrap_list_path   = "/x/bootstrap.cbor"
            member_vc_paths       = ["/x/v.cbor"]
            data_plane            = "kerbel"
        "#;
        let err = parse_config_str(s).unwrap_err();
        assert!(matches!(err, ConfigError::Toml(_)), "got {err:?}");
    }

    #[test]
    fn unknown_field_is_rejected() {
        // Wave C: `network_gid` is no longer a config field; setting it
        // explicitly must be rejected so operators migrating from the
        // pre-Wave-C schema get a clear failure rather than silent
        // acceptance.
        let s = r#"
            site_root_pubkey_path = "/x/site.cbor"
            bootstrap_list_path   = "/x/bootstrap.cbor"
            member_vc_paths       = ["/x/v.cbor"]
            network_gid           = "0011223344"
        "#;
        let err = parse_config_str(s).unwrap_err();
        assert!(matches!(err, ConfigError::Toml(_)), "got {err:?}");
    }

    #[test]
    fn any_unknown_field_is_rejected() {
        // Schema-level guarantee, independent of the Wave-C migration
        // target above: an arbitrary unknown field must also be
        // rejected so a future loosening of `#[serde(deny_unknown_fields)]`
        // on `DaemonConfigRaw` is caught here.
        let s = r#"
            site_root_pubkey_path = "/x/site.cbor"
            bootstrap_list_path   = "/x/bootstrap.cbor"
            member_vc_paths       = ["/x/v.cbor"]
            future_knob           = true
        "#;
        let err = parse_config_str(s).unwrap_err();
        assert!(matches!(err, ConfigError::Toml(_)), "got {err:?}");
    }

    #[test]
    fn missing_required_field_is_rejected() {
        // bootstrap_list_path removed — one of the still-required fields.
        let s = r#"
            site_root_pubkey_path = "/x/site.cbor"
            member_vc_paths       = ["/x/v.cbor"]
        "#;
        let err = parse_config_str(s).unwrap_err();
        assert!(matches!(err, ConfigError::Toml(_)), "got {err:?}");
    }

    #[test]
    fn body_cap_rejects_oversized_input() {
        let huge = "x".repeat(MAX_CONFIG_BYTES + 1);
        let err = parse_config_str(&huge).unwrap_err();
        assert!(matches!(err, ConfigError::TooLarge { .. }), "got {err:?}");
    }

    #[test]
    fn per_field_path_cap_rejects_runaway_string() {
        let huge_path = "/x/".to_string() + &"a".repeat(MAX_PATH_BYTES);
        let s = format!(
            r#"
                site_root_pubkey_path = "{huge_path}"
                bootstrap_list_path   = "/x/bootstrap.cbor"
                member_vc_paths       = ["/x/v.cbor"]
            "#
        );
        let err = parse_config_str(&s).unwrap_err();
        assert!(matches!(err, ConfigError::Toml(_)), "got {err:?}");
    }

    #[test]
    fn member_vc_paths_cap_enforced() {
        let mut paths = Vec::with_capacity(MAX_MEMBER_VC_PATHS + 1);
        for i in 0..=MAX_MEMBER_VC_PATHS {
            paths.push(format!("\"/x/v{i}.cbor\""));
        }
        let s = format!(
            r#"
                site_root_pubkey_path = "/x/site.cbor"
                bootstrap_list_path   = "/x/bootstrap.cbor"
                member_vc_paths       = [{}]
            "#,
            paths.join(",")
        );
        let err = parse_config_str(&s).unwrap_err();
        // The deserializer-side cap fires first (during decode), so it
        // surfaces as a Toml error wrapping the custom serde error.
        // Either form is acceptable evidence the cap is enforced.
        assert!(
            matches!(
                err,
                ConfigError::Toml(_) | ConfigError::TooManyVcPaths { .. }
            ),
            "got {err:?}"
        );
    }

    // --- federated_prefixes (M5.1c) -----------------------------------

    #[test]
    fn federated_prefixes_default_empty() {
        let cfg = parse_config_str(MINIMAL).expect("parse minimal");
        assert!(cfg.federated_prefixes.is_empty());
    }

    #[test]
    fn federated_prefixes_parse_canonical_entries() {
        // Both ULA halves (fd.. locally-assigned, fc.. reserved) parse;
        // fc00::/7 itself — the widest legal claim (ADR-0082) — parses.
        let s = r#"
            site_root_pubkey_path = "/x/site.cbor"
            bootstrap_list_path   = "/x/bootstrap.cbor"
            member_vc_paths       = ["/x/v.cbor"]
            federated_prefixes    = ["fd99:aabb::/32", "fc12::/16", "fc00::/7"]
        "#;
        let cfg = parse_config_str(s).expect("parse");
        assert_eq!(cfg.federated_prefixes.len(), 3);
        assert_eq!(cfg.federated_prefixes[0].prefix_len(), 32);
        assert_eq!(
            &cfg.federated_prefixes[0].prefix_bytes()[..4],
            &[0xfd, 0x99, 0xaa, 0xbb]
        );
        assert_eq!(cfg.federated_prefixes[1].prefix_len(), 16);
        assert_eq!(cfg.federated_prefixes[1].prefix_bytes()[0], 0xfc);
        assert_eq!(cfg.federated_prefixes[2].prefix_len(), 7);
    }

    /// ADR-0082: a non-ULA `federated_prefixes` entry is rejected at
    /// config time — federation routing is ULA-bounded, so a non-ULA
    /// prefix would be advertised but never matched (a silent no-op the
    /// operator must hear about, L11).
    #[test]
    fn federated_prefix_outside_ula_space_is_rejected() {
        for bad in [
            "0200::/7",      // Yggdrasil — out of v1 scope per ADR-0082
            "2001:db8::/32", // global unicast
            "::/0",          // spans everything — not an honest ULA claim
            "64:ff9b::/96",  // the NAT64 well-known prefix
        ] {
            let s = format!(
                r#"
                    site_root_pubkey_path = "/x/site.cbor"
                    bootstrap_list_path   = "/x/bootstrap.cbor"
                    member_vc_paths       = ["/x/v.cbor"]
                    federated_prefixes    = ["{bad}"]
                "#
            );
            let err = parse_config_str(&s).unwrap_err();
            assert!(
                matches!(err, ConfigError::FederatedPrefixNotUla { index: 0, .. }),
                "entry {bad:?}: got {err:?}"
            );
        }
    }

    #[test]
    fn federated_prefix_non_canonical_is_rejected_not_masked() {
        // L2: host bits below the prefix length are an operator error,
        // not an alias — `fd99:aabb::1/32` must fail, loudly, with the
        // offending entry named.
        let s = r#"
            site_root_pubkey_path = "/x/site.cbor"
            bootstrap_list_path   = "/x/bootstrap.cbor"
            member_vc_paths       = ["/x/v.cbor"]
            federated_prefixes    = ["fd99:aabb::1/32"]
        "#;
        let err = parse_config_str(s).unwrap_err();
        assert!(
            matches!(err, ConfigError::FederatedPrefix { index: 0, .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn federated_prefix_bad_syntax_is_rejected() {
        for bad in [
            "fd99:aabb::",     // missing /len
            "fd99:aabb::/",    // empty len
            "fd99:aabb::/32x", // trailing junk in len
            "not-an-addr/32",  // unparseable address
            "fd99:aabb::/129", // len > 128 (parses as u8 → InvalidPrefixLen)
        ] {
            let s = format!(
                r#"
                    site_root_pubkey_path = "/x/site.cbor"
                    bootstrap_list_path   = "/x/bootstrap.cbor"
                    member_vc_paths       = ["/x/v.cbor"]
                    federated_prefixes    = ["{bad}"]
                "#
            );
            let err = parse_config_str(&s).unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::FederatedPrefixSyntax { .. } | ConfigError::FederatedPrefix { .. }
                ),
                "entry {bad:?}: got {err:?}"
            );
        }
    }

    #[test]
    fn federated_prefixes_cap_enforced() {
        use prudent_core::routing::MAX_FEDERATED_PREFIXES;
        let mut entries = Vec::with_capacity(MAX_FEDERATED_PREFIXES + 1);
        for i in 0..=MAX_FEDERATED_PREFIXES {
            // Distinct canonical /32 prefixes.
            entries.push(format!("\"fd99:{i:x}::/32\""));
        }
        let s = format!(
            r#"
                site_root_pubkey_path = "/x/site.cbor"
                bootstrap_list_path   = "/x/bootstrap.cbor"
                member_vc_paths       = ["/x/v.cbor"]
                federated_prefixes    = [{}]
            "#,
            entries.join(",")
        );
        let err = parse_config_str(&s).unwrap_err();
        // The serde-boundary cap fires during decode → Toml wrapper.
        assert!(matches!(err, ConfigError::Toml(_)), "got {err:?}");
    }

    #[test]
    fn federated_prefix_entry_string_cap_enforced() {
        let runaway = "a".repeat(MAX_FEDERATED_PREFIX_STR_BYTES + 1);
        let s = format!(
            r#"
                site_root_pubkey_path = "/x/site.cbor"
                bootstrap_list_path   = "/x/bootstrap.cbor"
                member_vc_paths       = ["/x/v.cbor"]
                federated_prefixes    = ["{runaway}"]
            "#
        );
        let err = parse_config_str(&s).unwrap_err();
        assert!(matches!(err, ConfigError::Toml(_)), "got {err:?}");
    }

    #[test]
    fn ipv4_listen_is_accepted_but_warns_in_review() {
        // ADR-0068 decision 5: IPv6-only is the *default*; operator
        // override to v4 is permitted (the spec says "configurable").
        // No active rejection here; the daemon log will mention the
        // listen address at startup either way.
        let s = r#"
            listen                = "0.0.0.0:16384"
            site_root_pubkey_path = "/x/site.cbor"
            bootstrap_list_path   = "/x/bootstrap.cbor"
            member_vc_paths       = ["/x/v.cbor"]
        "#;
        let cfg = parse_config_str(s).expect("v4 listen parses");
        assert!(cfg.listen.is_ipv4());
    }
}
