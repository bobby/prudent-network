//! `prudent-l2d` host-I/O half (ADR-0084 §1 — plane-tier daemon).
//!
//! Config load + validation, the stats UDS, key/peers loading, and the
//! signal-driven run loop with a SIGHUP dry-run reload — mirroring the
//! meshd daemon shape. For a non-`Disabled` substrate, [`run_daemon`] opens
//! the two kernel TAPs and spawns the full datapath: the egress/ingress
//! seal-open loops + the control-plane emit tick (`daemon::datapath`),
//! verifying control frames against the [`peers`] directory. `export_pubkeys_block`
//! backs the `export-pubkeys` subcommand that builds a `peers_file`. The
//! batman-adv resolver reads the translation table through `batctl` and
//! resolves client-behind-node unicast to the owning originator. A real
//! roaming and convergence exercise remains **Gate V4** work.

#![cfg(all(unix, not(madsim)))]

pub mod config;
pub mod datapath;
pub mod peers;
pub mod signals;
pub mod stats;

use std::path::Path;
use std::sync::Arc;

use self::config::{DaemonConfig, SubstrateKind};
use self::signals::{ShutdownReason, SignalEvent, SignalHandles};
use crate::counters::L2Counters;

/// Errors from the daemon runtime.
#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    #[error("read config {path}: {source}")]
    ReadConfig {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid config: {0}")]
    Config(#[from] config::ConfigError),
    #[error("keys_dir does not exist or is unreadable: {0}")]
    KeysDirMissing(String),
    #[error("stats UDS: {0}")]
    Stats(#[from] stats::StatsError),
    #[error("signal install: {0}")]
    Signal(#[source] std::io::Error),
    #[error("load L15 keyset from {dir}: {source}")]
    Keyset {
        dir: String,
        #[source]
        source: prudent_core::identity::KeyfileError,
    },
    #[error("derive originator thumbprint: {0}")]
    Thumbprint(String),
    #[error("build l2-shim control-plane agent: {0}")]
    Agent(String),
    #[error("open kernel TAP `{iface}`: {source}")]
    Device {
        iface: String,
        #[source]
        source: crate::device::L2DeviceError,
    },
    /// A kernel L2 substrate bridge was requested on a platform without a
    /// [`crate::device::KernelL2Device`] (only Linux + macOS have one).
    /// We refuse to start rather than silently degrade to control-plane-
    /// only — the meshd precedent (no silent fallback).
    #[error("substrate `{0:?}` needs a kernel TAP, only supported on Linux/macOS")]
    UnsupportedPlatform(SubstrateKind),
    #[error("load peers file: {0}")]
    Peers(#[from] peers::PeersError),
}

/// Load + validate a config file from disk.
pub fn load_config(path: &Path) -> Result<DaemonConfig, DaemonError> {
    let text = std::fs::read_to_string(path).map_err(|source| DaemonError::ReadConfig {
        path: path.display().to_string(),
        source,
    })?;
    Ok(config::parse_config_str(&text)?)
}

/// `check-config` subcommand: validate the config file and the on-disk
/// artifacts it references, without starting the daemon. Returns the
/// parsed config on success.
pub fn check_config(path: &Path) -> Result<DaemonConfig, DaemonError> {
    let cfg = load_config(path)?;
    // The four L15 key files live under keys_dir (as emitted by
    // `prudent-meshd generate-keys`). Validate the directory is present
    // and readable; the full PKCS#8 parse into a SecretKeyBundle is the
    // run path's job.
    let md = std::fs::metadata(&cfg.keys_dir)
        .map_err(|_| DaemonError::KeysDirMissing(cfg.keys_dir.display().to_string()))?;
    if !md.is_dir() {
        return Err(DaemonError::KeysDirMissing(
            cfg.keys_dir.display().to_string(),
        ));
    }
    // If a peers file is configured, fully parse it now so a malformed
    // membership source (bad hex, wrong key length, two distributors) is
    // caught at `check-config` time, not at first frame on the bench.
    if let Some(pf) = &cfg.peers_file {
        peers::load_peers(pf)?;
    }
    Ok(cfg)
}

/// Render this node's four **public** keys (loaded from `keys_dir`) as a
/// `[[peer]]` TOML block for a `peers_file` (ADR-0084 §3) — the body of the
/// `export-pubkeys` subcommand.
///
/// The operator runs this on each board, concatenates the blocks into one
/// `peers.toml`, and flags exactly one node `distributor = true`. The block
/// is produced by `peers::peer_block`, the inverse of the peers loader, so
/// the output is by construction exactly what [`check_config`] accepts.
pub fn export_pubkeys_block(
    keys_dir: &Path,
    name: &str,
    distributor: bool,
) -> Result<String, DaemonError> {
    use prudent_core::identity::{keyset_from_secrets, load_keyset, KeySetBytes};
    let secrets = load_keyset(keys_dir).map_err(|source| DaemonError::Keyset {
        dir: keys_dir.display().to_string(),
        source,
    })?;
    let typed = keyset_from_secrets(&secrets);
    let kb: KeySetBytes = (&typed).into();
    Ok(peers::peer_block(name, distributor, &kb))
}

/// How long to wait for the datapath loops to drain on shutdown before
/// giving up and letting the process exit (the loops select biased on the
/// shutdown broadcast, so a clean drain is near-immediate; the budget only
/// guards a device read wedged in a non-cancellable state).
const DRAIN_BUDGET: std::time::Duration = std::time::Duration::from_secs(5);

/// Run the daemon. Sets up the counter registry + stats UDS, opens the
/// kernel L2 datapath (Gate V2) for a non-`Disabled` substrate, and blocks
/// on the signal loop until shutdown. `Disabled` runs the control-plane
/// scaffolding only (no kernel bridge).
pub async fn run_daemon(config_path: &Path) -> Result<(), DaemonError> {
    let cfg = check_config(config_path)?;
    tracing::info!(
        substrate = ?cfg.substrate,
        distributor = cfg.distributor,
        "prudent-l2d starting"
    );

    let counters = Arc::new(L2Counters::new());
    let stats_handle = stats::spawn_stats_listener(&cfg.stats_socket, Arc::clone(&counters))?;

    // The datapath loops watch this broadcast; a SIGTERM/SIGINT fires it
    // and the loops return (biased-select), then we await their drain.
    let (shutdown_tx, _) = tokio::sync::broadcast::channel::<()>(1);

    let handles = match cfg.substrate {
        SubstrateKind::Disabled => {
            tracing::info!("substrate = disabled — control plane only (no kernel bridge)");
            Vec::new()
        }
        _ => spawn_datapath(&cfg, &counters, &shutdown_tx)?,
    };

    let mut signals = SignalHandles::install().map_err(DaemonError::Signal)?;
    loop {
        match signals.next().await {
            SignalEvent::Reload => {
                // SIGHUP dry-run: re-validate the config + artifacts, log
                // the outcome, keep running (the meshd pattern). Hot reload
                // of the running datapath (rekeying / re-opening TAPs) is a
                // later phase; this is a validation-only reload.
                match check_config(config_path) {
                    Ok(_) => tracing::info!("SIGHUP: config re-validated OK"),
                    Err(e) => tracing::error!(error = %e, "SIGHUP: config re-validation FAILED"),
                }
            }
            SignalEvent::Shutdown(reason) => {
                let r = match reason {
                    ShutdownReason::Sigterm => "SIGTERM",
                    ShutdownReason::Sigint => "SIGINT",
                };
                tracing::info!(signal = r, "prudent-l2d shutting down");
                let _ = shutdown_tx.send(());
                break;
            }
        }
    }

    // Drain the datapath loops before tearing down the stats socket.
    if !handles.is_empty() {
        let drain = async {
            for h in handles {
                let _ = h.await;
            }
        };
        if tokio::time::timeout(DRAIN_BUDGET, drain).await.is_err() {
            tracing::warn!("datapath loops did not drain within {DRAIN_BUDGET:?}");
        }
    }

    stats_handle.abort();
    let _ = std::fs::remove_file(&cfg.stats_socket);
    Ok(())
}

/// Build the L15 identity + control-plane agent, open the two kernel TAPs
/// (client bridge + substrate), and spawn the egress/ingress loops. Returns
/// their join handles for the shutdown drain.
///
/// Linux/macOS only — [`crate::device::KernelL2Device`] exists on no other
/// platform, so a non-`Disabled` substrate elsewhere is a hard
/// [`DaemonError::UnsupportedPlatform`] (no silent control-plane-only
/// fallback).
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn spawn_datapath(
    cfg: &DaemonConfig,
    counters: &Arc<L2Counters>,
    shutdown_tx: &tokio::sync::broadcast::Sender<()>,
) -> Result<Vec<tokio::task::JoinHandle<()>>, DaemonError> {
    use prudent_admission::agents::l2_shim::{L2ShimAgent, L2ShimAgentConfig};
    use prudent_core::clock::{Clock, SystemClock};
    use prudent_core::identity::{keyset_from_secrets, load_keyset, KeySetBytes};
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use zeroize::Zeroize as _;

    use self::datapath::{
        batman_tt_refresh_loop, control_tick_loop, egress_loop, ingress_loop,
        member_set_from_directory, IngressState,
    };
    use crate::control::local_mac_from_thumbprint;
    use crate::device::KernelL2Device;
    use crate::resolver::{BatmanTtResolver, IdentityResolver, SubstrateResolver};

    // 1. Load the four-key L15 identity and derive the originator MAC.
    let secrets = load_keyset(&cfg.keys_dir).map_err(|source| DaemonError::Keyset {
        dir: cfg.keys_dir.display().to_string(),
        source,
    })?;
    let typed = keyset_from_secrets(&secrets);
    let kb: KeySetBytes = (&typed).into();
    let thumb = kb
        .thumbprint()
        .map_err(|e| DaemonError::Thumbprint(e.to_string()))?;
    let my_mac = local_mac_from_thumbprint(&thumb);

    // 2. Build the control-plane agent. The RNG is the L26 system boundary
    //    — seed a ChaCha20 CSPRNG from the kernel (rand_core 0.10 dropped
    //    `OsRng`); the agent draws its initial DEK + boot nonce from it.
    let group_id = cfg.group_id()?;
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("kernel RNG must not fail");
    let rng = Box::new(ChaCha20Rng::from_seed(seed));
    seed.zeroize();
    let agent_cfg = L2ShimAgentConfig::new(group_id, my_mac, cfg.distributor);
    let agent = Arc::new(
        L2ShimAgent::new(agent_cfg, &kb, secrets, rng)
            .map_err(|e| DaemonError::Agent(e.to_string()))?,
    );

    // 3. Open the two TAPs. `validate()` guarantees both names are present
    //    for a non-`Disabled` substrate, so the `expect` cannot fire.
    let bridge_name = cfg
        .bridge_iface
        .as_deref()
        .expect("validate() requires bridge_iface for non-disabled substrate");
    let substrate_name = cfg
        .substrate_iface
        .as_deref()
        .expect("validate() requires substrate_iface for non-disabled substrate");
    let mtu = cfg.mtu();
    // The substrate carries sealed data frames AND large control frames
    // (a `PairwiseResp` is ~5 KiB); size it to fit either, batman-adv
    // fragments downstream (see `datapath::SUBSTRATE_MTU`).
    let substrate_mtu = mtu.saturating_add(64).max(datapath::SUBSTRATE_MTU);
    let bridge = Arc::new(
        KernelL2Device::open(bridge_name, my_mac, mtu).map_err(|source| DaemonError::Device {
            iface: bridge_name.to_string(),
            source,
        })?,
    );
    let substrate = Arc::new(
        KernelL2Device::open(substrate_name, my_mac, substrate_mtu).map_err(|source| {
            DaemonError::Device {
                iface: substrate_name.to_string(),
                source,
            }
        })?,
    );
    tracing::info!(
        bridge = bridge_name,
        substrate = substrate_name,
        mac = %format_mac(&my_mac),
        bridge_mtu = mtu,
        substrate_mtu,
        distributor = cfg.distributor,
        "prudent-l2 datapath TAPs opened"
    );

    // 4. Load the member directory (the bench membership source). The
    //    control plane verifies every inbound control frame against it; the
    //    authorized distributor defaults to this node when unspecified (a
    //    self-distributor deployment). Without a peers file the directory is
    //    empty and all peers' control frames drop as unknown senders.
    let (directory, authorized_distributor) = match &cfg.peers_file {
        Some(pf) => {
            let loaded = peers::load_peers(pf)?;
            let dist = loaded.authorized_distributor.unwrap_or(thumb);
            tracing::info!(
                peers = loaded.count,
                self_is_distributor = (dist == thumb),
                "loaded peer directory"
            );
            (Arc::new(loaded.directory), dist)
        }
        None => {
            tracing::warn!(
                "no peers_file configured — control-frame verification will drop all peers \
                 (self only); set peers_file to admit members"
            );
            (Arc::new(crate::control::MemberDirectory::new()), thumb)
        }
    };

    // 5. Seed the ingress lookup state with this node's own boot nonce +
    //    directory entry. Peer entries are learned at runtime from verified
    //    boot-nonce / epoch control frames. Seeding self keeps the node able
    //    to open its own frames (and matches the round-trip datapath test).
    let own_boot = agent.with_datapath(|_e, _s, b| *b);
    let mut istate = IngressState::default();
    istate.boots.insert(my_mac, own_boot);
    istate.mac_to_thumb.insert(my_mac, thumb);

    // 6. Project the directory into the emit tick's member set (skip self).
    let members = Arc::new(member_set_from_directory(&directory, &thumb));

    // 7. Build the substrate resolver (client-MAC → owning-originator, used
    //    to select the pairwise SA for client-behind-node unicast). batman-adv
    //    mirrors the translation table into a capped cache refreshed by a
    //    dedicated loop; flat substrates (nodes are the endpoints) use the
    //    identity resolver. A `Vec` of extra loop handles collects the refresh
    //    loop so it shuts down with the rest.
    let mut extra: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    let resolver: Arc<dyn SubstrateResolver> = match cfg.substrate {
        SubstrateKind::BatmanAdv => {
            let batman = Arc::new(BatmanTtResolver::new());
            // The refresh loop shells out to `batctl`; only meaningful on
            // Linux with a real `bat0`. Off-Linux the cache stays empty and
            // resolve() falls back to node-to-node (dst) — no failing-scrape
            // log spam on a dev host.
            if cfg!(target_os = "linux") {
                extra.push(tokio::spawn(batman_tt_refresh_loop(
                    Arc::clone(&batman),
                    cfg.batman_mesh_iface().to_string(),
                    cfg.tt_refresh(),
                    shutdown_tx.subscribe(),
                )));
            }
            batman
        }
        SubstrateKind::FlatL2 | SubstrateKind::Disabled => Arc::new(IdentityResolver),
    };

    // 8. Spawn the three loops under the shutdown broadcast + a real clock.
    //    `peer_joined` is the ingress→tick join signal for targeted replay:
    //    when ingress learns a new peer, it wakes the emit tick.
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let peer_joined = Arc::new(tokio::sync::Notify::new());
    let eg = tokio::spawn(egress_loop(
        Arc::clone(&bridge),
        Arc::clone(&substrate),
        Arc::clone(&agent),
        Arc::clone(&directory),
        resolver,
        Arc::clone(counters),
        Arc::clone(&clock),
        my_mac,
        shutdown_tx.subscribe(),
    ));
    let ctl = tokio::spawn(control_tick_loop(
        Arc::clone(&substrate),
        Arc::clone(&agent),
        members,
        my_mac,
        Arc::clone(counters),
        Arc::clone(&clock),
        cfg.control_interval(),
        Arc::clone(&peer_joined),
        shutdown_tx.subscribe(),
    ));
    let ing = tokio::spawn(ingress_loop(
        substrate,
        bridge,
        agent,
        istate,
        directory,
        authorized_distributor,
        clock,
        Arc::clone(counters),
        peer_joined,
        my_mac,
        shutdown_tx.subscribe(),
    ));
    let mut handles = vec![eg, ctl, ing];
    handles.append(&mut extra);
    Ok(handles)
}

/// Non-Linux/macOS stub: there is no kernel L2 device, so refuse to start
/// a substrate bridge rather than silently running control-plane-only.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn spawn_datapath(
    cfg: &DaemonConfig,
    _counters: &Arc<L2Counters>,
    _shutdown_tx: &tokio::sync::broadcast::Sender<()>,
) -> Result<Vec<tokio::task::JoinHandle<()>>, DaemonError> {
    Err(DaemonError::UnsupportedPlatform(cfg.substrate))
}

/// Render a MAC as the conventional colon-separated lowercase hex, for
/// logs. (`MacAddr` has no `Display`; the daemon only needs it here.)
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn format_mac(mac: &prudent_core::l2::MacAddr) -> String {
    let b = mac.0;
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `[[peer]]` block `export-pubkeys` emits from a real keyset on disk
    /// is exactly what the peers loader accepts — the emitted thumbprint +
    /// distributor flag round-trip through `parse_peers_str`.
    #[test]
    fn export_pubkeys_block_round_trips_through_peers_loader() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (typed, secrets) = prudent_core::identity::derive_keyset_from_seed([0x42; 32]);
        prudent_core::identity::write_keyset(dir.path(), &secrets).expect("write keys");
        let expected = {
            let kb: prudent_core::identity::KeySetBytes = (&typed).into();
            kb.thumbprint().expect("thumbprint")
        };

        let block = export_pubkeys_block(dir.path(), "node-a", true).expect("export");
        let loaded = peers::parse_peers_str(&block).expect("loader accepts the exported block");
        assert_eq!(loaded.count, 1);
        assert_eq!(loaded.authorized_distributor, Some(expected));
        assert!(loaded.directory.get(&expected).is_some());
    }

    /// A non-distributor export omits the distributor from the loaded set.
    #[test]
    fn export_pubkeys_block_non_distributor() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (_typed, secrets) = prudent_core::identity::derive_keyset_from_seed([0x55; 32]);
        prudent_core::identity::write_keyset(dir.path(), &secrets).expect("write keys");
        let block = export_pubkeys_block(dir.path(), "member", false).expect("export");
        let loaded = peers::parse_peers_str(&block).expect("parse");
        assert_eq!(loaded.count, 1);
        assert_eq!(loaded.authorized_distributor, None);
    }
}
