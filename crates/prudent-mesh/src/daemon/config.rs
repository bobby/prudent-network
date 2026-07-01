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

/// Errors surfaced by [`load_config`] / [`validate_config`](super::validate_config).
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

    /// CBOR file: bootstrap list. Currently a static unsigned
    /// `BootstrapList` (operator already has fs-level trust over the
    /// bytes); 3-D.3c will swap this to a `SignedBootstrapList`
    /// (ADR-0064) verified against trust anchors. Either way the
    /// daemon extracts the inner `network_gid` from here (Wave C —
    /// ADR-0068 decision 1) so operators do not configure it twice.
    #[serde(deserialize_with = "de_capped_path_req")]
    bootstrap_list_path: PathBuf,

    /// One or more CBOR-encoded Member VC files. The daemon presents
    /// these to peers during the post-handshake VC negotiation
    /// (ADR-0059).
    #[serde(deserialize_with = "de_capped_path_vec")]
    member_vc_paths: Vec<PathBuf>,

    /// Optional CBOR file: seeded [`AdmissionSnapshot`](crate::trust::AdmissionSnapshot)
    /// (M4.1, ADR-0080). When set AND the `admission-trust` feature is on,
    /// the daemon builds a **functional** verifier from it (status buckets +
    /// STH + LogId) instead of the fail-closed stub. Absent → the daemon
    /// keeps the fail-closed stub + boot warn (admits nobody). Ignored
    /// entirely in non-`admission-trust` (TOFU) builds.
    #[serde(default, deserialize_with = "de_capped_path")]
    admission_snapshot_path: Option<PathBuf>,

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
}

/// Validated daemon config — every field has a concrete value (defaults
/// applied) and every string is within its cap.
///
/// `network_gid` is intentionally absent: the daemon derives it from the
/// `network_gid` field inside the operator's bootstrap list file
/// (per `MESH_ROUTING.md §5.2`), so the operator does not type it
/// twice (ADR-0068 decision 1).
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub listen: SocketAddr,
    pub keys_dir: PathBuf,
    pub site_root_pubkey_path: PathBuf,
    pub bootstrap_list_path: PathBuf,
    pub member_vc_paths: Vec<PathBuf>,
    /// Optional seeded admission snapshot (M4.1, ADR-0080) — the daemon's
    /// functional-verifier provisioning source. Set from the raw config's
    /// `admission_snapshot_path` TOML key.
    pub admission_snapshot_path: Option<PathBuf>,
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

        Ok(DaemonConfig {
            listen,
            keys_dir,
            site_root_pubkey_path: self.site_root_pubkey_path,
            bootstrap_list_path: self.bootstrap_list_path,
            member_vc_paths: self.member_vc_paths,
            admission_snapshot_path: self.admission_snapshot_path,
            stats_socket,
            data_plane: self.data_plane,
            gateway: self.gateway,
            mdns: self.mdns,
        })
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
    "#;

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
