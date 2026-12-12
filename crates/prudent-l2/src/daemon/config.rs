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
    /// 16-byte L2 group ID, lowercase hex (32 chars). All peers in one
    /// group use the same value for control-frame authentication.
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
