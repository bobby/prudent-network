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

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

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

/// L7 cap on the hex-encoded `network_gid` field. `NetworkGid` is a
/// 40-bit RFC 4193 ULA prefix (5 raw bytes ⇒ 10 hex chars); cap
/// generously to absorb formatting whitespace.
pub const MAX_NETWORK_GID_BYTES: usize = 64;

/// Raw byte length of a `NetworkGid` (`prudent_core::address::NetworkGid`).
const NETWORK_GID_BYTES: usize = 5;

/// Errors surfaced by [`load_config`] / [`validate_config`].
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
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
    #[error(
        "network_gid must be {} hex chars ({NETWORK_GID_BYTES} bytes); got {chars} chars",
        NETWORK_GID_BYTES * 2
    )]
    NetworkGidLen { chars: usize },
    #[error("network_gid hex decode failed at byte {pos}: {ch:?}")]
    NetworkGidHex { pos: usize, ch: char },
    #[error("member_vc_paths exceeds cap: {len} > {}", MAX_MEMBER_VC_PATHS)]
    TooManyVcPaths { len: usize },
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

    /// CBOR file: signed bootstrap list (ADR-0064).
    #[serde(deserialize_with = "de_capped_path_req")]
    bootstrap_list_path: PathBuf,

    /// One or more CBOR-encoded Member VC files. The daemon presents
    /// these to peers during the post-handshake VC negotiation
    /// (ADR-0059).
    #[serde(deserialize_with = "de_capped_path_vec")]
    member_vc_paths: Vec<PathBuf>,

    /// UDS path for the stats query surface (ADR-0068 decision 6).
    #[serde(default, deserialize_with = "de_capped_path")]
    stats_socket: Option<PathBuf>,

    /// 16-byte network GID, hex-encoded. Identifies the federation
    /// the daemon is participating in.
    #[serde(deserialize_with = "de_capped_string_gid")]
    network_gid: String,
}

/// Validated daemon config — every field has a concrete value (defaults
/// applied), every string is within its cap, and the network_gid is
/// decoded into raw bytes.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub listen: SocketAddr,
    pub keys_dir: PathBuf,
    pub site_root_pubkey_path: PathBuf,
    pub bootstrap_list_path: PathBuf,
    pub member_vc_paths: Vec<PathBuf>,
    pub stats_socket: PathBuf,
    pub network_gid: [u8; NETWORK_GID_BYTES],
}

impl DaemonConfigRaw {
    fn validate(self) -> Result<DaemonConfig, ConfigError> {
        if self.member_vc_paths.len() > MAX_MEMBER_VC_PATHS {
            return Err(ConfigError::TooManyVcPaths {
                len: self.member_vc_paths.len(),
            });
        }

        let listen_str = self
            .listen
            .unwrap_or_else(|| format!("[::]:{DEFAULT_LISTEN_PORT}"));
        let listen: SocketAddr = listen_str.parse()?;

        let keys_dir = self.keys_dir.unwrap_or_else(|| PathBuf::from("./keys"));
        let stats_socket = self
            .stats_socket
            .unwrap_or_else(|| PathBuf::from(DEFAULT_STATS_SOCKET));

        let network_gid = decode_network_gid(&self.network_gid)?;

        Ok(DaemonConfig {
            listen,
            keys_dir,
            site_root_pubkey_path: self.site_root_pubkey_path,
            bootstrap_list_path: self.bootstrap_list_path,
            member_vc_paths: self.member_vc_paths,
            stats_socket,
            network_gid,
        })
    }
}

fn decode_network_gid(s: &str) -> Result<[u8; NETWORK_GID_BYTES], ConfigError> {
    let cleaned: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if cleaned.len() != NETWORK_GID_BYTES * 2 {
        return Err(ConfigError::NetworkGidLen {
            chars: cleaned.len(),
        });
    }
    let mut out = [0u8; NETWORK_GID_BYTES];
    let bytes = cleaned.as_bytes();
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2], i * 2)?;
        let lo = hex_nibble(bytes[i * 2 + 1], i * 2 + 1)?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(byte: u8, pos: usize) -> Result<u8, ConfigError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(ConfigError::NetworkGidHex {
            pos,
            ch: byte as char,
        }),
    }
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

fn de_capped_string_gid<'de, D>(de: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let s: String = String::deserialize(de)?;
    if s.len() > MAX_NETWORK_GID_BYTES {
        return Err(serde::de::Error::custom(format!(
            "network_gid string exceeds cap: {} > {MAX_NETWORK_GID_BYTES}",
            s.len()
        )));
    }
    Ok(s)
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
        network_gid           = "0011223344"
    "#;

    #[test]
    fn minimal_config_parses_with_defaults() {
        let cfg = parse_config_str(MINIMAL).expect("parse minimal");
        assert_eq!(cfg.listen.port(), DEFAULT_LISTEN_PORT);
        assert!(cfg.listen.is_ipv6());
        assert_eq!(cfg.keys_dir, PathBuf::from("./keys"));
        assert_eq!(cfg.stats_socket, PathBuf::from(DEFAULT_STATS_SOCKET));
        assert_eq!(cfg.member_vc_paths.len(), 1);
        assert_eq!(cfg.network_gid, [0x00, 0x11, 0x22, 0x33, 0x44]);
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
            network_gid           = "ffeeddccbb"
        "#;
        let cfg = parse_config_str(s).expect("parse");
        assert_eq!(cfg.listen.port(), 9999);
        assert_eq!(cfg.keys_dir, PathBuf::from("/var/lib/prudent-mesh/keys"));
        assert_eq!(cfg.stats_socket, PathBuf::from("/run/prudent-meshd.sock"));
        assert_eq!(cfg.member_vc_paths.len(), 2);
        assert_eq!(cfg.network_gid[0], 0xff);
        assert_eq!(cfg.network_gid[4], 0xbb);
    }

    #[test]
    fn unknown_field_is_rejected() {
        let s = r#"
            site_root_pubkey_path = "/x/site.cbor"
            bootstrap_list_path   = "/x/bootstrap.cbor"
            member_vc_paths       = ["/x/v.cbor"]
            network_gid           = "0011223344"
            future_knob           = true
        "#;
        let err = parse_config_str(s).unwrap_err();
        assert!(matches!(err, ConfigError::Toml(_)), "got {err:?}");
    }

    #[test]
    fn missing_required_field_is_rejected() {
        // network_gid removed.
        let s = r#"
            site_root_pubkey_path = "/x/site.cbor"
            bootstrap_list_path   = "/x/bootstrap.cbor"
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
                network_gid           = "0011223344"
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
                network_gid           = "0011223344"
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

    #[test]
    fn network_gid_wrong_length_is_rejected() {
        // 6 hex chars = 3 bytes ≠ NETWORK_GID_BYTES (5).
        let s = r#"
            site_root_pubkey_path = "/x/site.cbor"
            bootstrap_list_path   = "/x/bootstrap.cbor"
            member_vc_paths       = ["/x/v.cbor"]
            network_gid           = "001122"
        "#;
        let err = parse_config_str(s).unwrap_err();
        assert!(
            matches!(err, ConfigError::NetworkGidLen { chars: 6 }),
            "got {err:?}"
        );
    }

    #[test]
    fn network_gid_non_hex_is_rejected() {
        let s = r#"
            site_root_pubkey_path = "/x/site.cbor"
            bootstrap_list_path   = "/x/bootstrap.cbor"
            member_vc_paths       = ["/x/v.cbor"]
            network_gid           = "001122334X"
        "#;
        let err = parse_config_str(s).unwrap_err();
        assert!(
            matches!(err, ConfigError::NetworkGidHex { ch: 'X', .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn network_gid_accepts_whitespace_formatting() {
        let s = r#"
            site_root_pubkey_path = "/x/site.cbor"
            bootstrap_list_path   = "/x/bootstrap.cbor"
            member_vc_paths       = ["/x/v.cbor"]
            network_gid           = "00 11 22 33 44"
        "#;
        let cfg = parse_config_str(s).expect("whitespace-separated hex");
        assert_eq!(cfg.network_gid[0], 0x00);
        assert_eq!(cfg.network_gid[4], 0x44);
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
            network_gid           = "0011223344"
        "#;
        let cfg = parse_config_str(s).expect("v4 listen parses");
        assert!(cfg.listen.is_ipv4());
    }
}
