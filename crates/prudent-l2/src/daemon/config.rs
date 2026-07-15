//! `prudent-l2d` config schema (TOML) — mirrors the meshd config
//! discipline: per-field L7 caps at the serde decode boundary, a
//! body-level byte cap, and path/string bounds.
//!
//! A prudent-l2 node carries the **same L15 four-key identity** it
//! would on prudent-mesh (one identity, many planes), so the key files
//! are the four PKCS#8 PEM files `prudent-meshd generate-keys` emits —
//! this daemon does not mint its own.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

/// L7 cap on the TOML config file size.
pub const MAX_CONFIG_BYTES: usize = 64 * 1024;
/// L7 cap on any path string.
pub const MAX_PATH_BYTES: usize = 4 * 1024;
/// L7 cap on the substrate interface name.
pub const MAX_IFACE_BYTES: usize = 64;
/// L7 cap on a pinned status-signer hex key string (64 hex = 32 bytes).
pub const MAX_PINNED_KEY_HEX: usize = 128;
/// L7 cap on the number of pinned status-signer keys (one per issuing Site).
pub const MAX_PINNED_STATUS_KEYS: usize = 64;
/// L7 cap on a pinned issuer-DID string. Matches
/// [`prudent_core::credentials::MAX_DID_URI_LEN`].
pub const MAX_PINNED_ISSUER_LEN: usize = 256;
/// Default UDS path for the stats surface.
pub const DEFAULT_STATS_SOCKET: &str = "/tmp/prudent-l2d.sock";

/// Which substrate the daemon bridges frames on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubstrateKind {
    /// batman-adv `bat0` (the Gate V4 genl TT resolver applies).
    BatmanAdv,
    /// A flat L2 substrate where nodes are the endpoints (identity
    /// resolver).
    FlatL2,
    /// No kernel device — the daemon runs the control plane only (used
    /// for config validation + tests).
    Disabled,
}

/// The parsed `prudent-l2d` configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonConfig {
    /// Directory holding the four PKCS#8 PEM key files (ed25519, mldsa,
    /// x25519, mlkem) — the L15 identity, as emitted by
    /// `prudent-meshd generate-keys`.
    pub keys_dir: PathBuf,
    /// 16-byte group id, lowercase hex (32 chars).
    pub group_id_hex: String,
    /// Whether this node is the group's single epoch distributor
    /// (`PROTOCOLS.md §9.6`).
    #[serde(default)]
    pub distributor: bool,
    /// The substrate to bridge on.
    pub substrate: SubstrateKind,
    /// The client-facing bridge TAP the daemon opens — plaintext frames
    /// in/out. Required for `FlatL2`/`BatmanAdv`; unused for `Disabled`.
    #[serde(default)]
    pub bridge_iface: Option<String>,
    /// The substrate-facing TAP the daemon opens — sealed frames out; the
    /// OS bridges this TAP into `bat0` (Gate V2, ADR-0084 §1). Required
    /// for `FlatL2`/`BatmanAdv`; unused for `Disabled`.
    #[serde(default)]
    pub substrate_iface: Option<String>,
    /// TAP MTU (default 1500). The +29 B shim overhead rides batman-adv
    /// fragmentation; the airtime cost is measured at Gate V5.
    #[serde(default)]
    pub mtu: Option<u16>,
    /// Optional static peers file (TOML) providing the member directory the
    /// control plane verifies control frames against (ADR-0084 §3). The
    /// bench membership source until the live admission feed lands; if
    /// absent, every peer's control frame is dropped as an unknown sender.
    #[serde(default)]
    pub peers_file: Option<PathBuf>,
    /// Control-plane keepalive interval in seconds (the boot-nonce + epoch
    /// re-broadcast backstop). Default 30 s. Fast convergence is handled by
    /// join-triggered targeted replay (a new peer's boot announcement wakes
    /// the emit tick); this periodic sweep is the slow backstop for a
    /// broadcast substrate with no peer-up signal.
    #[serde(default)]
    pub control_interval_secs: Option<u64>,
    /// The batman-adv mesh interface the TT resolver reads (`batctl meshif
    /// <name> transglobal`) to map client MACs → owning originators for
    /// client-behind-node unicast (ADR-0084 §6, Gate V4). Defaults to
    /// `bat0`; only consulted when `substrate = "batman_adv"`.
    #[serde(default)]
    pub batman_mesh_iface: Option<String>,
    /// How often (seconds) to re-scrape the batman-adv translation table into
    /// the resolver cache. Default 5 s (floored 1 s). Only used for
    /// `batman_adv`.
    #[serde(default)]
    pub tt_refresh_secs: Option<u64>,
    /// UDS path for the stats surface.
    #[serde(default = "default_stats_socket")]
    pub stats_socket: PathBuf,
    /// Optional explicit metrics scrape address (unused in the
    /// skeleton; reserved).
    #[serde(default)]
    pub metrics_listen: Option<SocketAddr>,
    /// Optional live admission feed (#50). When present, the daemon drives a
    /// [`RevocationPoller`](prudent_admission::agents::RevocationPoller) off
    /// the roster + status snapshot and hot-swaps the member directory as
    /// members are revoked/expire — no restart. Mutually exclusive with
    /// [`peers_file`](Self::peers_file): `admission` set → live-feed mode;
    /// else the static/bench path is retained.
    #[serde(default)]
    pub admission: Option<AdmissionConfig>,
}

/// The `[admission]` live-feed configuration (#50).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmissionConfig {
    /// Roster file (`[[member]]` TOML) — the admitted member set the poller
    /// tracks (see [`super::roster`]).
    pub roster_file: PathBuf,
    /// The seeded [`AdmissionSnapshot`](prudent_admission::verifier::AdmissionSnapshot)
    /// file the poller re-reads each tick for live revocation status.
    pub status_snapshot: PathBuf,
    /// Pinned status-signer Ed25519 verifying keys, one per issuing Site. Every
    /// roster member's `issuer` DID must have a pinned key here; the file-backed
    /// status provider verifies each fetched bucket against them.
    pub pinned_status_keys: Vec<PinnedStatusKey>,
    /// Poll interval in seconds (default 30, floored 1). A revoked member is
    /// evicted within one interval of the operator rewriting the snapshot.
    #[serde(default)]
    pub poll_interval_secs: Option<u64>,
}

/// One pinned issuer → status-signer key binding.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedStatusKey {
    /// Issuing Site DID (matches roster members' `issuer`).
    pub issuer: String,
    /// The Site's status-signer Ed25519 verifying key, 64 lowercase hex.
    pub ed25519: String,
}

fn default_stats_socket() -> PathBuf {
    PathBuf::from(DEFAULT_STATS_SOCKET)
}

/// A config validation failure (L11).
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum ConfigError {
    #[error("config file exceeds {MAX_CONFIG_BYTES} bytes: {0}")]
    TooLarge(usize),
    #[error("TOML parse error: {0}")]
    Parse(String),
    #[error("field `{field}` exceeds {max} bytes")]
    FieldTooLong { field: &'static str, max: usize },
    #[error("group_id_hex must be 32 lowercase hex chars, got {0}")]
    BadGroupId(usize),
    #[error("`{0}` is required unless substrate = \"disabled\"")]
    MissingIface(&'static str),
    /// Both the static `peers_file` and the live `[admission]` feed were
    /// configured; they are mutually exclusive membership sources. Rejecting
    /// at parse time avoids the silent-precedence foot-gun of one quietly
    /// winning (ADR-0068 §4 no-silent-degradation posture).
    #[error("`peers_file` and `[admission]` are mutually exclusive membership sources")]
    PeersAndAdmission,
    /// The `[admission]` feed named no pinned status-signer keys; the
    /// file-backed status provider would then verify no bucket and admit
    /// nobody. Fail loud rather than boot an admits-nobody daemon.
    #[error("`[admission]` requires at least one `pinned_status_keys` entry")]
    NoPinnedStatusKeys,
    /// Too many pinned status-signer keys.
    #[error("too many pinned_status_keys: {0} > {MAX_PINNED_STATUS_KEYS}")]
    TooManyPinnedKeys(usize),
}

/// Parse + L7-validate a config from a TOML string.
pub fn parse_config_str(s: &str) -> Result<DaemonConfig, ConfigError> {
    if s.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::TooLarge(s.len()));
    }
    let cfg: DaemonConfig = toml::from_str(s).map_err(|e| ConfigError::Parse(e.to_string()))?;
    cfg.validate()?;
    Ok(cfg)
}

impl DaemonConfig {
    /// Per-field L7 caps + semantic checks.
    pub fn validate(&self) -> Result<(), ConfigError> {
        check_path(&self.keys_dir, "keys_dir")?;
        check_path(&self.stats_socket, "stats_socket")?;
        if let Some(pf) = &self.peers_file {
            check_path(pf, "peers_file")?;
        }
        // The static peers file and the live admission feed are mutually
        // exclusive: exactly one membership source, chosen explicitly.
        if self.peers_file.is_some() && self.admission.is_some() {
            return Err(ConfigError::PeersAndAdmission);
        }
        if let Some(adm) = &self.admission {
            adm.validate()?;
        }
        check_iface(&self.bridge_iface, "bridge_iface")?;
        check_iface(&self.substrate_iface, "substrate_iface")?;
        check_iface(&self.batman_mesh_iface, "batman_mesh_iface")?;
        // Both TAP names are load-bearing once a kernel device is opened;
        // only `Disabled` (control-plane-only) may omit them.
        if self.substrate != SubstrateKind::Disabled {
            if self.bridge_iface.is_none() {
                return Err(ConfigError::MissingIface("bridge_iface"));
            }
            if self.substrate_iface.is_none() {
                return Err(ConfigError::MissingIface("substrate_iface"));
            }
        }
        // group_id must be 32 lowercase hex chars → 16 bytes.
        if self.group_id_hex.len() != 32
            || !self
                .group_id_hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(ConfigError::BadGroupId(self.group_id_hex.len()));
        }
        Ok(())
    }

    /// The configured TAP MTU, defaulting to 1500 when unset.
    pub fn mtu(&self) -> u16 {
        self.mtu.unwrap_or(1500)
    }

    /// The control-plane emit interval, defaulting to 30 s (floored at 1 s so
    /// a mis-set `0` cannot spin the emit loop). This is a slow **keepalive**
    /// backstop — join-triggered targeted replay (a new peer's boot
    /// announcement wakes the emit tick) handles fast convergence, so the
    /// periodic sweep can be infrequent.
    pub fn control_interval(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.control_interval_secs.unwrap_or(30).max(1))
    }

    /// The batman-adv mesh interface for the TT resolver, defaulting to
    /// `bat0`.
    pub fn batman_mesh_iface(&self) -> &str {
        self.batman_mesh_iface.as_deref().unwrap_or("bat0")
    }

    /// The batman-adv TT re-scrape interval, defaulting to 5 s (floored at
    /// 1 s so a mis-set `0` cannot spin the refresh loop).
    pub fn tt_refresh(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.tt_refresh_secs.unwrap_or(5).max(1))
    }

    /// The 16-byte group id decoded from `group_id_hex`.
    ///
    /// Returns [`ConfigError::BadGroupId`] rather than panicking if
    /// `group_id_hex` is not exactly 32 hex chars — the `pub` fields let
    /// a caller build or deserialize a `DaemonConfig` without going
    /// through [`validate`](Self::validate), so the invariant cannot be
    /// assumed here.
    pub fn group_id(&self) -> Result<[u8; 16], ConfigError> {
        let len = self.group_id_hex.len();
        let bytes = self.group_id_hex.as_bytes();
        if bytes.len() != 32 {
            return Err(ConfigError::BadGroupId(len));
        }
        let mut out = [0u8; 16];
        for (i, chunk) in bytes.chunks_exact(2).enumerate() {
            let hi = (chunk[0] as char)
                .to_digit(16)
                .ok_or(ConfigError::BadGroupId(len))? as u8;
            let lo = (chunk[1] as char)
                .to_digit(16)
                .ok_or(ConfigError::BadGroupId(len))? as u8;
            out[i] = (hi << 4) | lo;
        }
        Ok(out)
    }
}

impl AdmissionConfig {
    /// Per-field L7 caps + semantic checks for the live-feed table.
    pub fn validate(&self) -> Result<(), ConfigError> {
        check_path(&self.roster_file, "admission.roster_file")?;
        check_path(&self.status_snapshot, "admission.status_snapshot")?;
        if self.pinned_status_keys.is_empty() {
            return Err(ConfigError::NoPinnedStatusKeys);
        }
        if self.pinned_status_keys.len() > MAX_PINNED_STATUS_KEYS {
            return Err(ConfigError::TooManyPinnedKeys(
                self.pinned_status_keys.len(),
            ));
        }
        for k in &self.pinned_status_keys {
            if k.issuer.len() > MAX_PINNED_ISSUER_LEN {
                return Err(ConfigError::FieldTooLong {
                    field: "admission.pinned_status_keys.issuer",
                    max: MAX_PINNED_ISSUER_LEN,
                });
            }
            if k.ed25519.len() > MAX_PINNED_KEY_HEX {
                return Err(ConfigError::FieldTooLong {
                    field: "admission.pinned_status_keys.ed25519",
                    max: MAX_PINNED_KEY_HEX,
                });
            }
        }
        Ok(())
    }

    /// The poll interval, defaulting to 30 s (floored at 1 s so a mis-set `0`
    /// cannot spin the poller).
    pub fn poll_interval(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.poll_interval_secs.unwrap_or(30).max(1))
    }
}

fn check_path(p: &Path, field: &'static str) -> Result<(), ConfigError> {
    if p.as_os_str().len() > MAX_PATH_BYTES {
        return Err(ConfigError::FieldTooLong {
            field,
            max: MAX_PATH_BYTES,
        });
    }
    Ok(())
}

fn check_iface(iface: &Option<String>, field: &'static str) -> Result<(), ConfigError> {
    if let Some(name) = iface {
        if name.len() > MAX_IFACE_BYTES {
            return Err(ConfigError::FieldTooLong {
                field,
                max: MAX_IFACE_BYTES,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
        keys_dir = "/etc/prudent-l2/keys"
        group_id_hex = "0123456789abcdef0123456789abcdef"
        distributor = true
        substrate = "batman_adv"
        bridge_iface = "br-lan"
        substrate_iface = "prdt-sub"
        stats_socket = "/run/prudent-l2d.sock"
    "#;

    #[test]
    fn parses_and_validates_sample() {
        let cfg = parse_config_str(SAMPLE).expect("parse");
        assert!(cfg.distributor);
        assert_eq!(cfg.substrate, SubstrateKind::BatmanAdv);
        assert_eq!(cfg.group_id().unwrap()[0], 0x01);
        assert_eq!(cfg.group_id().unwrap()[15], 0xef);
    }

    #[test]
    fn rejects_bad_group_id() {
        let bad = SAMPLE.replace("0123456789abcdef0123456789abcdef", "xyz");
        assert!(matches!(
            parse_config_str(&bad),
            Err(ConfigError::BadGroupId(_))
        ));
    }

    #[test]
    fn group_id_errors_instead_of_panicking_on_unvalidated_input() {
        // The pub fields let a caller build a config without going
        // through validate(); group_id() must return a discriminated
        // error, not panic (odd length would index past a 1-byte chunk;
        // a non-hex byte would blow the old `.expect("validated hex")`).
        let base = DaemonConfig {
            keys_dir: PathBuf::from("/k"),
            group_id_hex: "abc".to_string(), // odd length
            distributor: false,
            substrate: SubstrateKind::Disabled,
            bridge_iface: None,
            substrate_iface: None,
            mtu: None,
            peers_file: None,
            control_interval_secs: None,
            batman_mesh_iface: None,
            tt_refresh_secs: None,
            stats_socket: PathBuf::from(DEFAULT_STATS_SOCKET),
            metrics_listen: None,
            admission: None,
        };
        assert!(matches!(base.group_id(), Err(ConfigError::BadGroupId(_))));

        // 32 chars but non-hex — exercises the to_digit path.
        let non_hex = DaemonConfig {
            group_id_hex: "zz23456789abcdef0123456789abcdef".to_string(),
            ..base
        };
        assert!(matches!(
            non_hex.group_id(),
            Err(ConfigError::BadGroupId(_))
        ));
    }

    #[test]
    fn requires_ifaces_for_non_disabled_substrate() {
        // batman_adv/flat_l2 must name both TAPs; disabled may omit them.
        let no_sub = SAMPLE.replace("substrate_iface = \"prdt-sub\"\n", "");
        assert!(matches!(
            parse_config_str(&no_sub),
            Err(ConfigError::MissingIface("substrate_iface"))
        ));
        let disabled = r#"
            keys_dir = "/k"
            group_id_hex = "0123456789abcdef0123456789abcdef"
            substrate = "disabled"
        "#;
        assert!(parse_config_str(disabled).is_ok());
    }

    #[test]
    fn rejects_unknown_field() {
        let bad = format!("{SAMPLE}\nbogus_field = 1\n");
        assert!(matches!(parse_config_str(&bad), Err(ConfigError::Parse(_))));
    }

    #[test]
    fn rejects_oversize_config() {
        let big = format!("{}\n# {}", SAMPLE, "x".repeat(MAX_CONFIG_BYTES));
        assert!(matches!(
            parse_config_str(&big),
            Err(ConfigError::TooLarge(_))
        ));
    }

    const ADMISSION_SAMPLE: &str = r#"
        keys_dir = "/etc/prudent-l2/keys"
        group_id_hex = "0123456789abcdef0123456789abcdef"
        substrate = "batman_adv"
        bridge_iface = "br-lan"
        substrate_iface = "prdt-sub"

        [admission]
        roster_file = "/etc/prudent-l2/roster.toml"
        status_snapshot = "/var/lib/prudent-l2/admission-snapshot.cbor"
        poll_interval_secs = 15
        pinned_status_keys = [
            { issuer = "did:web:site.example", ed25519 = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff" },
        ]
    "#;

    #[test]
    fn parses_admission_feed() {
        let cfg = parse_config_str(ADMISSION_SAMPLE).expect("parse");
        let adm = cfg.admission.as_ref().expect("admission present");
        assert_eq!(adm.pinned_status_keys.len(), 1);
        assert_eq!(adm.poll_interval(), std::time::Duration::from_secs(15));
        assert!(cfg.peers_file.is_none());
    }

    #[test]
    fn rejects_peers_and_admission_together() {
        // `peers_file` must precede the `[admission]` table, else TOML folds it
        // into the table (where `deny_unknown_fields` would reject it first).
        let both = ADMISSION_SAMPLE.replace(
            "substrate = \"batman_adv\"",
            "substrate = \"batman_adv\"\n        peers_file = \"/etc/prudent-l2/peers.toml\"",
        );
        assert!(matches!(
            parse_config_str(&both),
            Err(ConfigError::PeersAndAdmission)
        ));
    }

    #[test]
    fn rejects_admission_without_pinned_keys() {
        let no_keys = ADMISSION_SAMPLE.replace(
            "pinned_status_keys = [\n            { issuer = \"did:web:site.example\", ed25519 = \"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\" },\n        ]",
            "pinned_status_keys = []",
        );
        assert!(matches!(
            parse_config_str(&no_keys),
            Err(ConfigError::NoPinnedStatusKeys)
        ));
    }

    #[test]
    fn admission_poll_interval_floors_at_one_second() {
        let zero = ADMISSION_SAMPLE.replace("poll_interval_secs = 15", "poll_interval_secs = 0");
        let cfg = parse_config_str(&zero).expect("parse");
        assert_eq!(
            cfg.admission.unwrap().poll_interval(),
            std::time::Duration::from_secs(1)
        );
    }

    #[test]
    fn defaults_stats_socket() {
        let minimal = r#"
            keys_dir = "/k"
            group_id_hex = "0123456789abcdef0123456789abcdef"
            substrate = "disabled"
        "#;
        let cfg = parse_config_str(minimal).unwrap();
        assert_eq!(cfg.stats_socket, PathBuf::from(DEFAULT_STATS_SOCKET));
        assert!(!cfg.distributor);
    }
}
