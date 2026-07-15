//! `prudent-l2d` host-I/O half (ADR-0084 §1 — plane-tier daemon).
//!
//! Config load + validation, the stats UDS, key/membership loading, and the
//! signal-driven run loop with a SIGHUP dry-run reload — mirroring the
//! meshd daemon shape. For a non-`Disabled` substrate, [`run_daemon`] opens
//! the two kernel TAPs and spawns the full datapath: the egress/ingress
//! seal-open loops + the control-plane emit tick (`daemon::datapath`),
//! verifying control frames against the member directory.
//!
//! The member directory has two sources (mutually exclusive):
//! - the **live admission feed** (`[admission]`, #50): a
//!   [`RevocationPoller`](prudent_admission::agents::RevocationPoller) drives an
//!   [`AgentState`](prudent_admission::agents::AgentState) channel off the
//!   [`roster`] + status snapshot, and `datapath::admission_feed_loop` rebuilds
//!   + hot-swaps the directory as members are revoked/expire — no restart; or
//! - the static [`peers`] file (the bench bridge). `export_pubkeys_block` backs
//!   the `export-pubkeys` subcommand that builds a `peers_file`.
//!
//! The batman-adv TT resolver (client-MAC→originator for client-behind-node
//! unicast, #49) is wired; its live-roam convergence on real `bat0` is the
//! remaining **Gate V4** hardware validation.

#![cfg(all(unix, not(madsim)))]

pub mod config;
pub mod datapath;
pub mod hexfield;
pub mod peers;
pub mod roster;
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
    #[error("load admission roster: {0}")]
    Roster(#[from] roster::RosterError),
    #[error("pinned status key `{issuer}`: {msg}")]
    PinnedKey { issuer: String, msg: String },
    #[error("build admission status provider from {path}: {source}")]
    AdmissionProvider {
        path: String,
        #[source]
        source: prudent_admission::verifier::AdmissionSnapshotError,
    },
    #[error("admission poller initial tick failed: {0}")]
    AdmissionTick(String),
    /// A roster member's `issuer` DID has no matching entry in
    /// `[admission].pinned_status_keys`. The file-backed status provider can
    /// only verify a bucket signed by a pinned key, so this member's status
    /// could never be checked and every poll tick would fail its bucket fetch —
    /// caught here at load rather than as a fatal first-tick surprise.
    #[error("roster member issuer `{issuer}` has no pinned status-signer key")]
    RosterIssuerUnpinned { issuer: String },
    /// `distributor` in the top-level config disagrees with the roster's
    /// `distributor = true` flag: either this node is the roster's authorized
    /// distributor but `distributor = false` (so no node emits group epochs), or
    /// `distributor = true` while the roster names a different distributor (so
    /// peers reject this node's envelopes). Group traffic would silently never
    /// key; fail loud instead.
    #[error(
        "distributor role mismatch: config distributor = {cfg_distributor}, but the roster {roster_side}"
    )]
    DistributorRoleMismatch {
        cfg_distributor: bool,
        roster_side: &'static str,
    },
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
    // Same for the live admission feed: fully parse the roster and decode
    // every pinned status-signer key now, so a malformed roster or a bad
    // pinned key is a `check-config` failure rather than a first-tick surprise.
    // (The status snapshot itself is validated lazily on the first poll — a
    // missing/corrupt snapshot surfaces as a fatal initial-tick error at `run`
    // time, path-attributed, per ADR-0068 §4.)
    if let Some(adm) = &cfg.admission {
        let roster = roster::load_roster(&adm.roster_file)?;
        let pinned = build_pinned_status_keys(&adm.pinned_status_keys)?;
        check_roster_issuers_pinned(&roster, &pinned)?;
    }
    Ok(cfg)
}

/// Every roster member's `issuer` DID must have a pinned status-signer key, or
/// its status bucket can never be verified and every poll tick fails. Enforce
/// the invariant the `[admission]` docs assert but the loaders don't, so a
/// missing pin is a `check-config` failure rather than a fatal first-tick error.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn check_roster_issuers_pinned(
    roster: &roster::LoadedRoster,
    pinned: &std::collections::HashMap<
        prudent_core::credentials::DidUri,
        ed25519_dalek::VerifyingKey,
    >,
) -> Result<(), DaemonError> {
    for m in &roster.members {
        if !pinned.contains_key(&m.issuer) {
            return Err(DaemonError::RosterIssuerUnpinned {
                issuer: m.issuer.as_str().to_string(),
            });
        }
    }
    Ok(())
}

/// Non-Linux/macOS stub: `build_pinned_status_keys` returns `()` there, so the
/// cross-check is a no-op (the `run` path that needs the map is Linux/macOS only).
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn check_roster_issuers_pinned(
    _roster: &roster::LoadedRoster,
    _pinned: &(),
) -> Result<(), DaemonError> {
    Ok(())
}

/// Decode the `[admission]` table's pinned status-signer keys into the
/// `{issuer_did → VerifyingKey}` map the file-backed status provider verifies
/// each fetched status bucket against. Every key is exactly 32 bytes
/// (Ed25519); a bad DID, bad hex, wrong length, or a non-canonical point is a
/// path-attributed [`DaemonError::PinnedKey`].
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn build_pinned_status_keys(
    keys: &[config::PinnedStatusKey],
) -> Result<
    std::collections::HashMap<prudent_core::credentials::DidUri, ed25519_dalek::VerifyingKey>,
    DaemonError,
> {
    use prudent_core::credentials::DidUri;
    let mut out = std::collections::HashMap::new();
    for k in keys {
        let issuer = DidUri::new(&k.issuer).map_err(|e| DaemonError::PinnedKey {
            issuer: k.issuer.clone(),
            msg: format!("invalid DID: {e}"),
        })?;
        let arr =
            hexfield::decode_hex_fixed::<32>(&k.ed25519).map_err(|e| DaemonError::PinnedKey {
                issuer: k.issuer.clone(),
                msg: e.msg(),
            })?;
        let vk =
            ed25519_dalek::VerifyingKey::from_bytes(&arr).map_err(|e| DaemonError::PinnedKey {
                issuer: k.issuer.clone(),
                msg: format!("not a valid Ed25519 point: {e}"),
            })?;
        out.insert(issuer, vk);
    }
    Ok(out)
}

/// Non-Linux/macOS build without the check-config validator for pinned keys —
/// the `run` path (which needs the map) only exists on Linux/macOS, so a
/// stub keeps `check_config` compiling everywhere without the dep surface.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn build_pinned_status_keys(_keys: &[config::PinnedStatusKey]) -> Result<(), DaemonError> {
    Ok(())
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
    use arc_swap::ArcSwap;
    use tokio::sync::watch;

    use prudent_admission::agents::l2_shim::{L2ShimAgent, L2ShimAgentConfig};
    use prudent_admission::agents::{AgentState, PollerConfig, RevocationPoller};
    use prudent_core::clock::{Clock, SystemClock};
    use prudent_core::identity::{keyset_from_secrets, load_keyset, KeySetBytes};
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use zeroize::Zeroize as _;

    use self::datapath::{
        admission_feed_loop, batman_tt_refresh_loop, build_directory_from_members,
        control_tick_loop, egress_loop, ingress_loop, member_set_from_directory, poller_drive_loop,
        IngressState, CONTROL_GENERATION,
    };
    use crate::control::{local_mac_from_thumbprint, MemberDirectory};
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

    // 4. Seed the ingress lookup state with this node's own boot nonce +
    //    directory entry. Peer entries are learned at runtime from verified
    //    boot-nonce / epoch control frames. Seeding self keeps the node able
    //    to open its own frames (and matches the round-trip datapath test).
    let own_boot = agent.with_datapath(|_e, _s, b| *b);
    let mut istate = IngressState::default();
    istate.boots.insert(my_mac, own_boot);
    istate.mac_to_thumb.insert(my_mac, thumb);

    // The clock + the extra-loop handle collector (batman TT refresh, and — in
    // live-feed mode — the poller + admission feed loop).
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let mut extra: Vec<tokio::task::JoinHandle<()>> = Vec::new();

    // 5. Wire the membership source. Three shapes:
    //    - **Live admission feed** (`[admission]`, #50): a `RevocationPoller`
    //      drives a `watch<AgentState>` off the roster + status snapshot; the
    //      `admission_feed_loop` rebuilds + hot-swaps the directory as members
    //      are revoked/expire, and the emit tick reads the live snapshot.
    //    - **Static peers file** (the bench bridge): one fixed directory, one
    //      fixed emit-tick snapshot.
    //    - **Neither**: an empty directory (self only) + a loud warn.
    //    The control-frame directory is an `ArcSwap` so the live path can swap
    //    it lock-free; the static paths simply never swap it.
    let directory: Arc<ArcSwap<MemberDirectory>> =
        Arc::new(ArcSwap::from_pointee(MemberDirectory::new()));
    let authorized_distributor;
    // The emit tick's admission-state feed. Live mode: the poller's channel.
    // Static mode: a single fixed snapshot whose sender is dropped (the tick
    // disables its feed arm and drives emission off the periodic tick / join).
    let control_state_rx: watch::Receiver<AgentState>;

    if let Some(adm) = &cfg.admission {
        // ---- Live admission feed (#50) ----
        let loaded = roster::load_roster(&adm.roster_file)?;
        // If the roster explicitly names a distributor, the top-level
        // `distributor` flag (which decides whether this node actually emits
        // group epochs) must agree with whether that named distributor is this
        // node. Otherwise group traffic silently never keys — either no node
        // emits, or this node emits envelopes every peer rejects. (No explicit
        // roster flag → fall back to `thumb` and don't cross-check, matching the
        // static peers path where `distributor` stands alone.)
        if let Some(roster_dist) = loaded.authorized_distributor {
            let self_is_roster_distributor = roster_dist == thumb;
            if cfg.distributor != self_is_roster_distributor {
                return Err(DaemonError::DistributorRoleMismatch {
                    cfg_distributor: cfg.distributor,
                    roster_side: if self_is_roster_distributor {
                        "flags this node as the distributor (set distributor = true)"
                    } else {
                        "names a different distributor (set distributor = false)"
                    },
                });
            }
        }
        authorized_distributor = loaded.authorized_distributor.unwrap_or(thumb);
        let pinned = build_pinned_status_keys(&adm.pinned_status_keys)?;
        let provider =
            prudent_admission::verifier::build_file_status_provider(&adm.status_snapshot, pinned)
                .map_err(|source| DaemonError::AdmissionProvider {
                path: adm.status_snapshot.display().to_string(),
                source,
            })?;
        // `PollerConfig::interval` is only read by `RevocationPoller::run()`,
        // which we never spawn — `poller_drive_loop` owns the cadence and ticks
        // the poller itself (so a SIGTERM drains it promptly). Leave `interval`
        // at its default rather than set it here, so the poll cadence has a
        // single source of truth (`adm.poll_interval()`, passed to the drive
        // loop below) and the two can't silently diverge.
        let (poller, feed_rx) =
            RevocationPoller::new(provider, PollerConfig::default(), Arc::clone(&clock));
        // Register every roster member. A rejected registration (poller cap)
        // means that member is untracked and cannot be evicted on a later
        // revocation — a silent-drop path made loud (L28), not a hard failure.
        let roster_count = loaded.count;
        for view in loaded.members {
            if let Err(e) = poller.register_member(view) {
                counters
                    .admission_register_failed
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                tracing::warn!(error = %e, "admission feed: register_member failed (member untracked)");
            }
        }
        // Seed the initial directory from a synchronous first tick so a member
        // already revoked in the snapshot is never admitted, even briefly. A
        // failed first tick (unreadable/corrupt snapshot, cap overflow) is
        // fatal at boot per ADR-0068 §4 — refuse to start rather than run an
        // admits-nobody daemon whose cause is invisible.
        let now = clock.now_ms();
        let initial = poller
            .tick(now)
            .map_err(|e| DaemonError::AdmissionTick(e.to_string()))?;
        let dir0 = build_directory_from_members(&initial.members, counters);
        counters
            .admission_members_active
            .store(dir0.len() as u64, std::sync::atomic::Ordering::Relaxed);
        // An admits-nobody live feed (empty roster, or every member already
        // revoked/expired in the snapshot) is a loud warn, not a quiet info —
        // matching the static no-membership arm below. Otherwise a mis-populated
        // roster silently drops every peer's control frames as
        // `ctrl_unknown_sender` with no signal (ADR-0068 §4 no-silent-degradation).
        if dir0.is_empty() {
            tracing::warn!(
                roster = roster_count,
                "admission live feed admits no members (empty roster or all revoked/expired) — \
                 control-frame verification will drop all peers (self only)"
            );
        }
        tracing::info!(
            roster = roster_count,
            active = dir0.len(),
            poll_interval_secs = adm.poll_interval().as_secs(),
            self_is_distributor = (authorized_distributor == thumb),
            "admission live feed active"
        );
        directory.store(Arc::new(dir0));
        control_state_rx = poller.subscribe();
        // Feed loop: rebuild + hot-swap the directory on each membership change.
        // Seed it with the boot snapshot's generation so it skips re-processing
        // the snapshot `dir0` was already built from.
        extra.push(tokio::spawn(admission_feed_loop(
            Arc::clone(&directory),
            feed_rx,
            initial.generation,
            Arc::clone(counters),
            shutdown_tx.subscribe(),
        )));
        // Drive the poller on its interval, cancellable on shutdown (the
        // poller's own `run()` has no shutdown hook — see `poller_drive_loop`).
        extra.push(tokio::spawn(poller_drive_loop(
            poller,
            adm.poll_interval(),
            Arc::clone(&clock),
            Arc::clone(counters),
            shutdown_tx.subscribe(),
        )));
    } else {
        // ---- Static peers file / bench path ----
        let (dir0, dist) = match &cfg.peers_file {
            Some(pf) => {
                let loaded = peers::load_peers(pf)?;
                let dist = loaded.authorized_distributor.unwrap_or(thumb);
                tracing::info!(
                    peers = loaded.count,
                    self_is_distributor = (dist == thumb),
                    "loaded peer directory (static membership source)"
                );
                (loaded.directory, dist)
            }
            None => {
                tracing::warn!(
                    "no peers_file or [admission] configured — control-frame verification will \
                     drop all peers (self only); set peers_file or [admission] to admit members"
                );
                (MemberDirectory::new(), thumb)
            }
        };
        authorized_distributor = dist;
        // A single fixed emit-tick snapshot (members projected from the static
        // directory, self excluded). Drop the sender so the tick disables the
        // feed arm and drives emission off the periodic tick / peer-join.
        let members = member_set_from_directory(&dir0, &thumb);
        directory.store(Arc::new(dir0));
        let static_state = AgentState::new_synthetic(
            members,
            clock.now_ms(),
            std::collections::HashSet::new(),
            CONTROL_GENERATION,
        )
        .map_err(|e| DaemonError::Agent(e.to_string()))?;
        let (state_tx, state_rx) = watch::channel(static_state);
        drop(state_tx);
        control_state_rx = state_rx;
    }

    // 6. Build the substrate resolver (client-MAC → owning-originator, used
    //    to select the pairwise SA for client-behind-node unicast). batman-adv
    //    mirrors the translation table into a capped cache refreshed by a
    //    dedicated loop; flat substrates (nodes are the endpoints) use the
    //    identity resolver. The `extra` handle collector (declared above) also
    //    holds the refresh loop so it shuts down with the rest.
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

    // 7. Spawn the three loops under the shutdown broadcast + the real clock.
    //    `peer_joined` is the ingress→tick join signal for targeted replay:
    //    when ingress learns a new peer, it wakes the emit tick.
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
        control_state_rx,
        my_mac,
        thumb,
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

    /// The pinned status-signer key decoder accepts a valid 32-byte Ed25519
    /// point and rejects a wrong-length hex or a malformed DID with a
    /// path-attributed [`DaemonError::PinnedKey`].
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn build_pinned_status_keys_decodes_and_rejects() {
        use config::PinnedStatusKey;
        let (ks, _) = prudent_core::identity::derive_keyset_from_seed([0x33; 32]);
        let kb: prudent_core::identity::KeySetBytes = (&ks).into();
        // A real derived Ed25519 pubkey is a valid verifying point.
        let good = PinnedStatusKey {
            issuer: "did:web:site.example".to_string(),
            ed25519: hex::encode(kb.ed25519),
        };
        let map = build_pinned_status_keys(std::slice::from_ref(&good)).expect("valid key");
        assert_eq!(map.len(), 1);

        let short = PinnedStatusKey {
            issuer: "did:web:site.example".to_string(),
            ed25519: "aabb".to_string(),
        };
        assert!(matches!(
            build_pinned_status_keys(&[short]),
            Err(DaemonError::PinnedKey { .. })
        ));

        let bad_did = PinnedStatusKey {
            issuer: "not-a-did".to_string(),
            ed25519: hex::encode(kb.ed25519),
        };
        assert!(matches!(
            build_pinned_status_keys(&[bad_did]),
            Err(DaemonError::PinnedKey { .. })
        ));
    }

    /// `check_config` accepts a well-formed `[admission]` live-feed config: the
    /// roster parses and every pinned key decodes. (The status snapshot is
    /// validated lazily on the first poll, so it need not exist here.)
    #[test]
    fn check_config_accepts_admission_feed() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let keys_dir = tmp.path().join("keys");
        std::fs::create_dir(&keys_dir).expect("mkdir keys");
        let (_t, secrets) = prudent_core::identity::derive_keyset_from_seed([0x11; 32]);
        prudent_core::identity::write_keyset(&keys_dir, &secrets).expect("write keys");

        let (member_ks, _) = prudent_core::identity::derive_keyset_from_seed([0x22; 32]);
        let kb: prudent_core::identity::KeySetBytes = (&member_ks).into();
        let roster = format!(
            "[[member]]\nname = \"m\"\nissuer = \"did:web:site.example\"\n\
             status_url = \"https://site.example/status/0.cbor\"\nstatus_index = 0\n\
             valid_until = 1900000000000\ned25519 = \"{}\"\nmldsa = \"{}\"\n\
             x25519 = \"{}\"\nmlkem = \"{}\"\n",
            hex::encode(kb.ed25519),
            hex::encode(&kb.mldsa),
            hex::encode(kb.x25519),
            hex::encode(&kb.mlkem),
        );
        let roster_path = tmp.path().join("roster.toml");
        std::fs::write(&roster_path, roster).expect("write roster");
        let snap_path = tmp.path().join("admission-snapshot.cbor");

        let cfg_text = format!(
            "keys_dir = \"{}\"\ngroup_id_hex = \"0123456789abcdef0123456789abcdef\"\n\
             substrate = \"disabled\"\n\n[admission]\nroster_file = \"{}\"\n\
             status_snapshot = \"{}\"\npinned_status_keys = [{{ issuer = \"did:web:site.example\", ed25519 = \"{}\" }}]\n",
            keys_dir.display(),
            roster_path.display(),
            snap_path.display(),
            hex::encode(kb.ed25519),
        );
        let cfg_path = tmp.path().join("l2d.toml");
        std::fs::write(&cfg_path, cfg_text).expect("write config");

        let cfg = check_config(&cfg_path).expect("admission config validates");
        assert!(cfg.admission.is_some());
        assert!(cfg.peers_file.is_none());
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
