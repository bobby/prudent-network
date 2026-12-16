//! `prudent-meshd` daemon support — ADR-0068.
//!
//! Library code shared with `bin/prudent-meshd.rs`: TOML config
//! parsing, PEM keyfile I/O, shutdown-signal handling, the local
//! UDS stats query surface, and the top-level `run_daemon` entry
//! that ties them together.
//!
//! **Scope of the 3-D.2 sub-batch.** `run_daemon` loads the
//! config + key bundle, builds a hybrid self-signed cert from the
//! four long-term keys, binds the QUIC [`crate::quic::PeerEndpoint`],
//! spawns the stats UDS listener, and blocks on
//! `signals::shutdown_signal`. It does **NOT** yet spawn a
//! production `TreeRunner` or run accept/connect loops — those are
//! 3-D.3's work. The 3-D.2 daemon is "the outer ring": it proves
//! the keyfile + cert + endpoint + signal + stats chain end-to-end,
//! but does not yet participate in the mesh.
//!
//! Gated behind the `daemon` feature so library consumers that only
//! want the routing surface don't pay the toml / serde / pkcs8 cost
//! (L22 lane stays clean).

#[cfg(all(feature = "admission-trust", unix, not(madsim)))]
mod authority_refresh;
#[cfg(feature = "admission-trust")]
pub mod checkpoint;
pub mod config;
pub mod keyfile;
// NB: no outer `///` doc here on purpose. `provision.rs`'s own `//!`
// documents the module; adding an outer doc at this `pub mod` site makes
// rustdoc resolve the inner doc's intra-doc links in *this* (`daemon`)
// scope rather than `provision`'s, breaking every `[`item`]` link.
pub mod provision;

// The `not(madsim)` gate on the modules below is load-bearing, not
// incidental. Two reasons compound: (a) they bind real Unix I/O
// (quinn UDP sockets, UDS listeners, kernel TUN) that the madsim
// runtime does not provide; (b) `runtime::run_runtime` mints
// production nonces with an *internal* `getrandom::fill` (see
// `mint_nonce` there) — a non-deterministic input that, if compiled
// into the madsim lane, would violate the L18 / ADR-0009 determinism
// self-check. The determinism-safe path is the caller-supplied
// `NonceMaterial` exercised by the madsim TreeRunner tests; the
// daemon's real-RNG mint stays out of that lane by construction. Do
// not relax these gates to `cfg(unix)` alone without first routing
// the daemon's nonce source through a swappable trait (cf. the
// `Clock` trait at `prudent_admission::agents::common::clock`).
#[cfg(all(unix, not(madsim)))]
pub mod runtime;

#[cfg(all(unix, not(madsim)))]
pub mod signals;

#[cfg(all(unix, not(madsim)))]
pub mod stats;

#[cfg(all(unix, not(madsim)))]
pub mod trust_anchors;

#[cfg(all(feature = "nebula-enrollment", unix, not(madsim)))]
pub mod nebula_reconcile;

// The daemon-hosted MLS group data path (ADR-0078 M3.4c/d). Requires the
// `group` feature (pulls `mls-rs` + the hybrid provider) on top of `daemon`;
// a daemon build without `group` has no group task and inbound `GroupFrame`s
// fall through to the runner's count-and-drop arm.
#[cfg(all(unix, not(madsim), feature = "group"))]
pub mod group;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use prudent_core::identity::{KeySetBytes, SecretKeyBundle};
use tokio::sync::broadcast;

use crate::bootstrap::{BootstrapError, BootstrapList};
use crate::metrics::MeshMetrics;
use crate::quic::PeerEndpoint;
use crate::tls::{build_self_signed_hybrid_cert, HybridCertParams};

pub use config::{load_config, parse_config_str, ConfigError, DaemonConfig};
pub use keyfile::{keyset_from_secrets, load_keyset, write_keyset, KeyfileError};

/// Errors surfaced by the top-level daemon entry points.
///
/// Each variant carries a discriminated cause so operators reading
/// `journalctl` / `logread` see the actual failure mode, not a generic
/// "io error" wrapper (L11).
#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    #[cfg(feature = "nebula-enrollment")]
    #[error("Nebula enrollment: {0}")]
    NebulaEnrollment(&'static str),
    #[cfg(all(feature = "nebula-enrollment", unix, not(madsim)))]
    #[error("Nebula authority time: {0}")]
    NebulaAuthorityTime(#[source] prudent_admission::local_time::LocalTimeError),

    #[cfg(feature = "nebula-enrollment")]
    #[error("could not publish the Nebula issuance manifest: {0}")]
    NebulaEnrollmentOutput(#[source] std::io::Error),
    #[error("TLS key/serial entropy failed: {0}")]
    TlsEntropy(getrandom::Error),
    #[error("startup I/O worker failed: {0}")]
    BlockingStartup(&'static str),
    #[cfg(feature = "admission-trust")]
    #[error("status history at {path}: {source}")]
    StatusHistory {
        path: PathBuf,
        #[source]
        source: Box<prudent_admission::verifier::StatusError>,
    },
    #[cfg(feature = "admission-trust")]
    #[error("status history differs from the independently retained fingerprint")]
    StatusHistoryFingerprintMismatch,
    #[cfg(feature = "admission-trust")]
    #[error("invalid issuer or bucket reference for status inspection")]
    StatusHistoryInspectionReference,
    #[cfg(feature = "admission-trust")]
    #[error("could not encode status inspection output: {0}")]
    StatusHistoryInspectionOutput(#[source] serde_json::Error),
    #[cfg(feature = "admission-trust")]
    #[error("checkpoint history differs from the independently retained fingerprint")]
    CheckpointHistoryFingerprintMismatch,
    #[error("history restore requires admission trust and a configured admission snapshot")]
    HistoryRestoreWithoutAdmissionSnapshot,
    #[cfg(feature = "admission-trust")]
    #[error("status history namespace entropy failed: {0}")]
    StatusHistoryEntropy(String),
    #[cfg(feature = "admission-trust")]
    #[error("checkpoint history at {path}: {source}")]
    CheckpointHistory {
        path: PathBuf,
        #[source]
        source: Box<prudent_admission::transparency::CheckpointHistoryError>,
    },
    #[cfg(feature = "admission-trust")]
    #[error("checkpoint input at {path}: {source}")]
    CheckpointInput {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[cfg(feature = "admission-trust")]
    #[error("configured checkpoint pin does not match the snapshot log ID")]
    CheckpointLogMismatch,
    #[cfg(feature = "admission-trust")]
    #[error("checkpoint observation time is in the future")]
    CheckpointObservationInFuture,
    #[cfg(all(feature = "admission-trust", unix, not(madsim)))]
    #[error("checkpoint source refresh: {0}")]
    CheckpointRefresh(#[source] Box<prudent_admission::transparency::CheckpointTileError>),
    #[cfg(feature = "admission-trust")]
    #[error("HTTPS status source configuration: {source}")]
    HttpsStatus {
        #[source]
        source: Box<prudent_admission::verifier::StatusError>,
    },
    #[error("config: {0}")]
    Config(#[from] ConfigError),

    #[cfg(feature = "admission-trust")]
    #[error("duplicate status issuer {issuer} in key file {path}")]
    DuplicateStatusIssuer {
        path: PathBuf,
        issuer: prudent_core::credentials::DidUri,
    },
    #[error("keyfile: {0}")]
    Keyfile(#[from] KeyfileError),
    /// Bootstrap-list file failed to load, decode, or validate. The
    /// daemon reads this file at startup to extract its `network_gid`
    /// (Wave C — operator does not configure the GID separately;
    /// MESH_ROUTING §5.2), so a failure here is a fatal startup error.
    #[error("bootstrap list: {0}")]
    Bootstrap(#[from] BootstrapError),
    #[error("public bootstrap directory: {0}")]
    PublicBootstrap(#[from] crate::bootstrap::public_directory::PublicDirectoryError),
    #[error("could not create public bootstrap directory {path}: {source}")]
    PublicBootstrapOutput {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("Nebula withdrawals: {0}")]
    NebulaWithdrawalTool(String),
    #[error("hybrid cert build: {0}")]
    Cert(#[from] crate::tls::CertBuildError),
    #[error("QUIC endpoint bind: {0}")]
    Quic(#[from] crate::quic::QuicError),
    #[error("system time before unix epoch (clock skew): {0}")]
    Clock(#[from] std::time::SystemTimeError),
    #[error("authority time: {0}")]
    AuthorityTime(#[from] prudent_core::clock::DecisionTimeError),
    #[cfg(all(feature = "admission-trust", unix, not(madsim)))]
    #[error("native admission authenticated time: {0}")]
    NativeAuthenticatedTime(#[from] prudent_admission::authenticated_time::PollError),
    #[cfg(all(unix, not(madsim)))]
    #[error("stats UDS: {0}")]
    Stats(#[from] stats::StatsError),
    /// Signal-handler installation failed at daemon start (e.g., a
    /// sandbox without permission to install SIGTERM/SIGINT handlers).
    /// Reserved for the actual `tokio::signal` install call site —
    /// don't reuse for unrelated IO failures.
    #[cfg(all(unix, not(madsim)))]
    #[error("signal handler install: {0}")]
    Signal(std::io::Error),
    /// Tokio runtime build failed inside `cmd_run`.
    #[error("tokio runtime build: {0}")]
    Runtime(std::io::Error),
    /// Client-side `prudent-meshd stats` failure — discriminated by
    /// `op` ("connect" | "write" | "shutdown" | "read") so the operator
    /// sees which step of the UDS exchange broke.
    #[error("stats client {op}: {source}")]
    StatsClient {
        op: &'static str,
        #[source]
        source: std::io::Error,
    },
    /// Operator gesture refused: a keyset is already present in the
    /// target directory and `--force` was not given. Distinct from a
    /// keyfile I/O failure so the exit message reads correctly.
    #[error("keyset already present in {dir} (use --force to overwrite)")]
    KeysetPresent { dir: std::path::PathBuf },
    /// M5 (scoped federation adverts): the host-supplied federated-prefix
    /// set exceeded `MAX_FEDERATED_PREFIXES` (L7 produce-side parity with
    /// the advert decode cap). A startup config error — fail loudly
    /// rather than emit an advert every peer rejects.
    #[error("federated prefixes: {0}")]
    FederatedPrefixes(prudent_core::routing::RoutingWireError),
    /// Subcommand not supported on the current build target (used by
    /// the non-unix / madsim stubs of `run` / `stats`).
    #[error("subcommand not supported on this build: {0}")]
    UnsupportedPlatform(&'static str),
    /// Bench / operator provisioning helper failure — the `node-info`,
    /// `gen-bootstrap`, or `gen-stub-site-root` subcommands. See
    /// [`provision`].
    #[error("provision: {0}")]
    Provision(#[from] provision::ProvisionError),
    /// 3-D.3a.2: the accept loop failed to extract a peer
    /// [`prudent_core::identity::PubkeyThumbprint`] from an
    /// otherwise-successful handshake. In practice unreachable
    /// because the `HybridCertVerifier` already validated the cert
    /// at handshake time; surfaced rather than panicked so a
    /// regression in the cert/verifier wiring fails with a useful
    /// operator log.
    #[error("accept loop: peer identity extraction failed: {0}")]
    AcceptPeerIdentity(crate::quic::QuicError),
    /// 3-D.3a.2: the runner mailbox `mpsc::Receiver` was dropped
    /// before the accept loop could deliver a `PeerUp` /
    /// `PeerDown` / `Frame` event. Indicates the runner exited
    /// first; the accept loop cannot proceed without somewhere to
    /// deliver inbound events.
    #[error("runner mailbox closed: {0}")]
    MailboxClosed(String),
    /// 3-D.3b.2: deriving the local node's L15 IPv6 address from
    /// the self-keyset + network GID failed inside
    /// [`runtime::run_runtime`]. Unreachable in practice (the
    /// keyset is the same one `build_self_signed_hybrid_cert`
    /// already accepted) but surfaced as a discriminated startup
    /// error rather than panicked per L11.
    #[error("self IPv6 derivation: {0}")]
    SelfAddressDerive(prudent_core::address::AddressError),
    /// 3-D.3b.4: opening the kernel TUN device failed at startup
    /// (operator likely lacks `CAP_NET_ADMIN` on Linux or root
    /// equivalence on macOS). The daemon refuses to start rather
    /// than silently falling back to a no-op TUN — operators get
    /// the discriminated cause in their journald, and ADR-0069
    /// §5's "no silent 'daemon runs but ping6 fails'" rule
    /// stays honored.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[error("kernel TUN open failed: {0}")]
    KernelTunOpen(crate::tun::TunError),
    /// 3-D.3c.0b: reading or decoding the Site root pubkey file
    /// at `cfg.site_root_pubkey_path` failed. Per ADR-0068 §4
    /// the daemon refuses to start. `path` is captured so the
    /// operator's journald entry points at the offending file
    /// rather than at a path-less wrapper.
    #[error("site_root_pubkey at {path}: {source}")]
    SiteRootLoad {
        path: std::path::PathBuf,
        #[source]
        source: crate::trust::SiteRootError,
    },
    #[cfg(feature = "admission-trust")]
    #[error("Site root lineage at {path}: {source}")]
    SiteRootLineage {
        path: PathBuf,
        #[source]
        source: Box<prudent_admission::verifier::root_lineage::SiteRootLineageError>,
    },
    #[cfg(feature = "admission-trust")]
    #[error("admission state rejected the active Site root: {0}")]
    RootAdmission(#[source] Box<prudent_admission::verifier::VerifierError>),
    #[cfg(feature = "admission-trust")]
    #[error("Site root transition proof at {path}: {source}")]
    SiteRootProofIo {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// 3-D.3c.0c: reading or decoding a Member VC envelope file
    /// at one of `cfg.member_vc_paths` failed. Per ADR-0068 §4
    /// the daemon refuses to start. Structural decode only — the
    /// admission `Verifier` runs its 8-step pipeline at
    /// `vc_negotiate` time (3-D.3c.2+).
    #[error("member_vc at {path}: {source}")]
    MemberVcLoad {
        path: std::path::PathBuf,
        #[source]
        source: trust_anchors::MemberVcError,
    },
    /// M4.1 (ADR-0080): reading/decoding the seeded admission snapshot
    /// at `cfg.admission_snapshot_path` failed, or one of its status
    /// buckets failed site-signature verification against the trusted
    /// Site root. Per ADR-0068 §4 the daemon refuses to start — a
    /// tampered / stale provisioning file is fatal at boot, not deferred
    /// to first peer admission.
    #[cfg(feature = "admission-trust")]
    #[error("admission_snapshot at {path}: {source}")]
    AdmissionSnapshotLoad {
        path: std::path::PathBuf,
        #[source]
        source: crate::trust::AdmissionSnapshotError,
    },
    /// 3-D.3a.3 (review followup): `bootstrap_loop` was handed a
    /// bootstrap-peer list larger than
    /// [`crate::bootstrap::MAX_BOOTSTRAP_PEERS`]. Per
    /// `feedback_cap_caller_iteration.md`, every public `pub fn`
    /// that iterates a caller-supplied `Vec<T>` needs an explicit
    /// cap + discriminated error variant so callers can't ride past
    /// the file-load layer's L7 cap by constructing the Vec
    /// directly. Loader-built lists already pass through
    /// `BootstrapList::validate`, so this variant should not fire in
    /// production.
    #[error("too many bootstrap peers handed to bootstrap_loop: {0} > {1}")]
    TooManyBootstrapPeers(usize, usize),
    /// 3-D.3c.3: the daemon was built with the `admission-trust`
    /// feature on but `cfg.member_vc_paths` was empty — the daemon
    /// has nothing to present to peers under the post-handshake VC
    /// negotiation protocol (ADR-0069 §6) and would reject every
    /// incoming connection at the gate. Fail-fast at startup per
    /// ADR-0068 §4 "no silent degradation" rather than running a
    /// gated daemon that admits zero peers.
    #[cfg(feature = "admission-trust")]
    #[error("admission-trust feature requires at least one entry in member_vc_paths")]
    AdmissionTrustWithoutMemberVc,
    /// 3-D.3c.3 (review followup): the daemon was built with
    /// `admission-trust` on and `cfg.member_vc_paths` contains more
    /// than one entry. Multi-VC selection-by-peer-scope is a deferred
    /// follow-up; until it lands the daemon would silently advertise
    /// only `member_vc_paths[0]` and ignore the rest. ADR-0068 §4
    /// "no silent degradation" → refuse to start until the operator
    /// either provisions exactly one VC or selection-by-scope ships.
    #[cfg(feature = "admission-trust")]
    #[error("admission-trust feature requires exactly one entry in member_vc_paths (got {count}); multi-VC selection-by-peer-scope is a deferred follow-up — see 3-D.3c roadmap")]
    MultipleMemberVcsNotYetSupported { count: usize },
    /// 3-D.3c.3: re-encoding the loaded Member VC envelope into a
    /// `VcPresentation` failed. Unreachable in practice (the bytes
    /// were just decoded successfully under dCBOR's deterministic
    /// profile so the round-trip is byte-equal by construction);
    /// surfaced rather than panicked so a regression in
    /// `HybridEnvelope44::encode` fails with a useful operator log
    /// instead of a panic in the spawn task.
    #[cfg(feature = "admission-trust")]
    #[error("member VC envelope encode for vc_negotiate presentation: {0}")]
    MemberVcEncode(prudent_core::transparency::BundleError),
    #[cfg(feature = "admission-trust")]
    #[error("could not create credential presentation {path}: {source}")]
    CredentialPresentationOutput {
        path: PathBuf,
        source: std::io::Error,
    },
    #[cfg(feature = "admission-trust")]
    #[error("credential presentation {path}: {source}")]
    CredentialPresentationLoad {
        path: PathBuf,
        source: trust_anchors::CredentialPresentationError,
    },
}

/// Generate a fresh four-algorithm keyset from a random 32-byte seed
/// (`OsRng`) and write it to `out_dir` as four mode-0600 PEM files.
/// Used by `prudent-meshd genkey`. Caller is responsible for
/// `--force` semantics: this function does not refuse to overwrite.
///
/// The `OsRng` consumption here is the L18 system-boundary where
/// non-determinism legitimately enters — `genkey` is an admin one-
/// shot, not exercised by the madsim determinism lane.
pub fn generate_keys(out_dir: &Path) -> Result<(), DaemonError> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("kernel RNG must not fail");
    let (_keyset, secrets) = prudent_core::identity::derive_keyset_from_seed(seed);
    write_keyset(out_dir, &secrets)?;
    // Zero the seed before returning — the keys are now on disk; the
    // raw seed shouldn't linger in memory.
    use zeroize::Zeroize as _;
    seed.zeroize();
    Ok(())
}

/// Parse + validate a config from disk. Trivial wrapper around
/// [`load_config`] kept here as the canonical entry point for
/// `prudent-meshd check-config`.
pub fn validate_config(path: &Path) -> Result<DaemonConfig, DaemonError> {
    Ok(load_config(path)?)
}

// `keyset_from_secrets` moved to `prudent_core::identity::keyfile`
// alongside the PKCS#8 I/O; re-exported below for API stability.

/// Start the configured authority clock. One-shot commands keep the
/// authenticated observation for their decision without running a poll loop.
#[cfg(all(feature = "admission-trust", unix, not(madsim)))]
pub async fn configured_authority_clock(
    cfg: &DaemonConfig,
) -> Result<
    (
        prudent_core::clock::DecisionTimeSource,
        Option<prudent_admission::authenticated_time::Poller>,
    ),
    DaemonError,
> {
    use prudent_admission::authenticated_time::Poller;
    use prudent_core::clock::{DecisionTimeSource, RegressionCheckedClock, SystemClock};

    if let Some(config) = cfg.authenticated_time.clone() {
        let poller = Poller::new(config)?;
        poller.refresh().await?;
        Ok((DecisionTimeSource::Interval(poller.clock()), Some(poller)))
    } else {
        Ok((
            DecisionTimeSource::Point(Arc::new(RegressionCheckedClock::new(Arc::new(SystemClock)))),
            None,
        ))
    }
}

/// Daemon entry point for `prudent-meshd run`.
///
/// Loads the config + keys + bootstrap list, builds the hybrid
/// cert, binds the QUIC endpoint, spawns the stats UDS, then
/// delegates to [`runtime::run_runtime`] for the production
/// `TreeRunner` + accept-loop + bootstrap-loop orchestration. Runs
/// the signal loop alongside the runtime: SIGTERM/SIGINT fires the
/// runtime's shutdown channel and waits for it to drain; SIGHUP
/// triggers the Wave D sanity-check reload without affecting the
/// running runtime.
///
/// `config_path` is the on-disk source for `cfg`; it is held so
/// that SIGHUP can re-validate the config file itself (not just
/// the files it references) — see `handle_sighup_reload`.
///
/// On `SIGTERM` / `SIGINT`: closes the QUIC endpoint with a clean
/// goodbye, aborts the stats listener, awaits the runtime drain
/// with [`runtime::RUNTIME_SHUTDOWN_BUDGET`], runs zeroize drops,
/// returns `Ok(())`.
#[cfg(all(unix, not(madsim)))]
pub async fn run_daemon(
    config_path: PathBuf,
    cfg: DaemonConfig,
    expected_history: Option<trust_anchors::ExpectedHistoryFingerprints>,
) -> Result<(), DaemonError> {
    #[cfg(feature = "admission-trust")]
    let audience = cfg
        .admission_snapshot_path
        .as_ref()
        .map(|_| {
            cfg.native_admission_audience
                .and_then(|bytes| prudent_core::credentials::AdmissionAudience::new(bytes).ok())
                .ok_or(config::ConfigError::MissingNativeAdmissionAudience)
        })
        .transpose()?;
    let worker_threads = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    tracing::info!(
        listen = %cfg.listen,
        keys_dir = %cfg.keys_dir.display(),
        stats_socket = %cfg.stats_socket.display(),
        tokio_worker_threads = worker_threads,
        "prudent-meshd starting"
    );

    let secrets = load_keyset(&cfg.keys_dir)?;
    let keyset = keyset_from_secrets(&secrets);

    #[cfg(not(feature = "admission-trust"))]
    let clock = {
        use prudent_core::clock::{DecisionTimeSource, RegressionCheckedClock, SystemClock};
        DecisionTimeSource::Point(Arc::new(RegressionCheckedClock::new(Arc::new(SystemClock))))
    };
    #[cfg(feature = "admission-trust")]
    let (clock, time_poller) = configured_authority_clock(&cfg).await?;
    // JoinSet also cancels refresh if a later startup step fails.
    #[cfg(feature = "admission-trust")]
    let mut time_refresh = tokio::task::JoinSet::new();
    #[cfg(feature = "admission-trust")]
    if let Some(poller) = time_poller {
        time_refresh.spawn(prudent_admission::authenticated_time::run(Some(poller)));
    }
    let authority = {
        let cfg = cfg.clone();
        let time = clock.decision();
        tokio::task::spawn_blocking(move || trust_anchors::load_site_authority(&cfg, &time))
            .await
            .map_err(|_| DaemonError::BlockingStartup("load Site authority"))??
    };
    let site_root = &authority.root;
    let (bootstrap, bootstrap_validity) = load_daemon_bootstrap(&cfg, site_root, clock.clone())?;
    let gid = bootstrap.network_gid;
    tracing::info!(
        network_gid = %hex::encode(gid.as_bytes()),
        peers = bootstrap.peers.len(),
        bootstrap_path = %cfg.bootstrap_list_path.display(),
        "bootstrap list loaded"
    );

    tracing::info!(
        site_did = %site_root.site_did.as_str(),
        site_root_path = %cfg.site_root_pubkey_path.display(),
        "site root pubkey loaded"
    );

    // 3-D.3c.0c: load + structurally-decode every Member VC at
    // `cfg.member_vc_paths`. Structural decode only — admission
    // verification (chain walk, hybrid sig verify, status list,
    // Rekor inclusion) lands at `vc_negotiate` time when the
    // `admission-trust` feature is on (3-D.3c.2+). Until then the
    // load is a startup-time canary: a corrupt file fails fast
    // before peers connect.
    let member_vcs = trust_anchors::load_member_vcs(&cfg.member_vc_paths)?;
    tracing::info!(count = member_vcs.len(), "member VC envelope(s) loaded");

    // Validate the local presentation before the startup source can make
    // outbound requests. Every recipient presentation uses the configured member.
    #[cfg(feature = "admission-trust")]
    let (presentation, recipient_presentations) = {
        if member_vcs.len() > 1 {
            return Err(DaemonError::MultipleMemberVcsNotYetSupported {
                count: member_vcs.len(),
            });
        }
        let first_vc = member_vcs
            .first()
            .ok_or(DaemonError::AdmissionTrustWithoutMemberVc)?;
        let vc_cbor = first_vc.encode().map_err(DaemonError::MemberVcEncode)?;
        let recipient_presentations =
            trust_anchors::load_recipient_presentations(&cfg.credential_presentations, first_vc)?;
        (
            crate::trust::VcPresentation {
                vc_cbor,
                chain_cbor: Vec::new(),
                federation_groups_cbor: Vec::new(),
            },
            recipient_presentations,
        )
    };

    let startup_trust = trust_anchors::build_trust_mode_async(
        authority,
        cfg.admission_snapshot_path.clone(),
        cfg.status_history.clone(),
        cfg.checkpoint_history.clone(),
        cfg.status_source,
        clock.clone(),
        expected_history,
    )
    .await?;

    #[cfg(feature = "admission-trust")]
    let admission_context = {
        let revocation_source =
            startup_trust
                .status_provider
                .map(|provider| runtime::RevocationSource {
                    provider,
                    poll_interval: std::time::Duration::from_millis(
                        runtime::REVOCATION_POLL_INTERVAL_MS,
                    ),
                });
        Some(runtime::AdmissionContext {
            local_vc: Arc::new(presentation),
            credential_recipients: Arc::new(cfg.credential_recipients.clone()),
            recipient_presentations: Arc::new(recipient_presentations),
            clock: clock.clone(),
            revocation_source,
            admitted_members: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        })
    };

    let cert_params = build_cert_params()?;
    let cert_bundle = build_self_signed_hybrid_cert(&keyset, &secrets, gid, cert_params)?;
    tracing::info!("hybrid self-signed cert built");

    let metrics = Arc::new(MeshMetrics::new());

    let trust_mode = startup_trust.mode;
    #[cfg(feature = "admission-trust")]
    let trust_mode = match (trust_mode, audience) {
        (
            crate::trust::TrustMode::AdmissionGated {
                verifier,
                required_scope,
            },
            Some(audience),
        ) => crate::trust::TrustMode::AdmissionGated {
            verifier: Arc::new(verifier.with_admission_audience(audience)),
            required_scope,
        },
        (mode, _) => mode,
    };
    let trust_label = trust_anchors::trust_mode_label(&trust_mode);

    let endpoint = PeerEndpoint::bind(
        cfg.listen,
        cert_bundle,
        gid,
        trust_mode,
        Arc::clone(&metrics),
    )?;
    tracing::info!(
        local = ?endpoint.local_addr().ok(),
        trust = trust_label,
        "QUIC endpoint bound"
    );

    let stats_handle = stats::spawn_stats_listener(&cfg.stats_socket, Arc::clone(&metrics))?;

    // Install signal handlers.
    let mut signal_handles = signals::install_signal_handlers().map_err(DaemonError::Signal)?;

    // Build the self_keyset projection for the runner (KeySetBytes
    // is the canonical wire-side form; KeySetTyped is the typed
    // derivation we hold here).
    let self_keyset_bytes = KeySetBytes::from(&keyset);
    let self_thumb = keyset.thumbprint();

    // Spawn `run_runtime` in a background task driven by its own
    // shutdown channel. SIGTERM/SIGINT fire this channel; the
    // runtime drains in-flight QUIC connections, awaits sub-tasks
    // with `RUNTIME_SHUTDOWN_BUDGET`, then returns.
    //
    // **TUN selection (3-D.3b.4).** `cfg.data_plane` decides
    // between `KernelTunDevice` (production; opens a real TUN at
    // the L15-derived IPv6) and `NoOpTunDevice` (headless;
    // discards outbound IPv6 + never receives). Operators select
    // explicitly per ADR-0069 §5's "no silent degradation"
    // discipline. Tests that spawn the daemon binary without
    // root (`tests/daemon_sighup_reload.rs`) set
    // `data_plane = "disabled"` in their config TOML.
    let (runtime_shutdown_tx, runtime_shutdown_rx) = broadcast::channel::<()>(4);
    let runtime_endpoint = endpoint.clone();
    let runtime_metrics = Arc::clone(&metrics);
    let bootstrap_peers = match bootstrap_validity {
        Some(validity) => runtime::BootstrapPeers::with_deadline(bootstrap.peers, validity),
        None => bootstrap.peers.into(),
    };

    // Topology 2 self-assembly (M1): when mDNS is enabled, advertise this node
    // and browse for radio-adjacent neighbours on the 802.11s segment, feeding
    // discovered peers into `bootstrap_loop`. Static bootstrap peers still flow
    // via `bootstrap_peers`; the manager contributes mDNS candidates only
    // (`static_list_path = None`). Disabled => `None` (static list only). The
    // manager task detaches and lives as long as the runtime holds `rx`.
    let candidates_rx: Option<tokio::sync::mpsc::Receiver<crate::bootstrap::BootstrapCandidate>> =
        if cfg.mdns {
            let (_mgr_handle, rx) = crate::bootstrap::BootstrapManager::spawn(
                crate::bootstrap::BootstrapConfig {
                    static_list_path: None,
                    mdns_enabled: true,
                    admission_enabled: false,
                },
                gid,
                self_thumb,
                cfg.listen.port(),
            );
            tracing::info!("mdns discovery enabled; advertising + browsing for neighbours");
            Some(rx)
        } else {
            None
        };

    // ADR-0077 gateway hot-reload: the host role-manager flips `gateway`
    // in the config + SIGHUPs us; the SIGHUP handler re-reads the config
    // and pushes the new value here so the running runtime swaps its role
    // (egress vs forward-to-gateway + advertised `is_gateway`) with no
    // restart. The initial value matches the startup `cfg.gateway` so the
    // runtime's first read is a no-op. `gateway_rx` is moved into whichever
    // data-plane arm spawns the runtime (exclusive — both arms may move it).
    let (gateway_tx, gateway_rx) = tokio::sync::watch::channel::<bool>(cfg.gateway);
    // M5.1c federated-prefix hot-reload: same contract as the gateway
    // channel above — SIGHUP re-reads the config and pushes the new set;
    // initial value matches startup so the runtime's first read is a no-op.
    let (federated_tx, federated_rx) = tokio::sync::watch::channel::<
        Vec<prudent_core::address::Ipv6Prefix>,
    >(cfg.federated_prefixes.clone());

    let runtime_handle = match cfg.data_plane {
        config::DataPlaneKind::Disabled => {
            tracing::info!(
                "data_plane = disabled; using NoOpTunDevice (headless mode — control plane only, no IPv6 carriage)"
            );
            let tun = Arc::new(crate::tun::NoOpTunDevice::new());
            tokio::spawn(runtime::run_runtime(
                self_thumb,
                self_keyset_bytes,
                secrets,
                bootstrap_peers,
                candidates_rx,
                runtime_endpoint,
                tun,
                runtime_metrics,
                cfg.gateway,
                gateway_rx,
                cfg.federated_prefixes.clone(),
                federated_rx,
                #[cfg(feature = "admission-trust")]
                admission_context.clone(),
                runtime_shutdown_rx,
            ))
        }
        config::DataPlaneKind::Kernel => spawn_kernel_runtime(
            self_thumb,
            self_keyset_bytes,
            secrets,
            bootstrap_peers,
            candidates_rx,
            runtime_endpoint,
            gid,
            runtime_metrics,
            cfg.gateway,
            gateway_rx,
            cfg.federated_prefixes.clone(),
            federated_rx,
            #[cfg(feature = "admission-trust")]
            admission_context.clone(),
            runtime_shutdown_rx,
        )?,
    };

    #[cfg(feature = "admission-trust")]
    let checkpoint_refresh = startup_trust.checkpoint_refresh.map(|(source, interval)| {
        tokio::spawn(authority_refresh::run_checkpoint(
            source,
            interval,
            clock.clone(),
            runtime_shutdown_tx.subscribe(),
        ))
    });

    #[cfg(feature = "admission-trust")]
    let status_refresh = startup_trust.status_refresh.map(|source| {
        tokio::spawn(authority_refresh::run_status(
            source,
            runtime_shutdown_tx.subscribe(),
        ))
    });

    // Block on signals. SIGTERM/SIGINT exit the loop; SIGHUP
    // triggers a sanity-check reload (Wave D) without affecting
    // the running runtime.
    let shutdown_reason = loop {
        match signal_handles.next().await {
            signals::SignalEvent::Shutdown(reason) => break reason,
            signals::SignalEvent::Reload => {
                tracing::info!("SIGHUP received; sanity-check reload (Wave D)");
                // Move the synchronous reload off the async worker.
                // `BootstrapList::load_from_file` and the keyset/PEM
                // reads are bounded (≤ 64 KiB list, four small PEMs)
                // so the blocking window is tiny — but the daemon's
                // policy is "no inline blocking I/O in async paths."
                let path_for_reload = config_path.clone();
                let cfg_for_reload = cfg.clone();
                let clock_for_reload = clock.clone();
                match tokio::task::spawn_blocking(move || {
                    handle_sighup_reload(&path_for_reload, &cfg_for_reload, clock_for_reload)
                })
                .await
                {
                    // ADR-0077 / M5.1c hot-reload: the reload returns the
                    // newly parsed `gateway` flag + `federated_prefixes`
                    // set (None if the config re-parse failed — in which
                    // case we leave the running roles untouched, same as
                    // every other field). On an actual change, push it to
                    // the running runtime; the runtime guards on its live
                    // value, so a redundant send is a no-op there too.
                    Ok(Some((new_gateway, new_prefixes))) => {
                        if *gateway_tx.borrow() != new_gateway {
                            tracing::info!(
                                gateway = new_gateway,
                                "reload: gateway flag changed; applying to running runtime (no restart)"
                            );
                            let _ = gateway_tx.send(new_gateway);
                        }
                        // Set-compare (order-insensitive): a reorder-only
                        // config edit is a no-op — routing is
                        // longest-prefix-match, so element order carries no
                        // meaning, and the runtime guard applies the same
                        // rule (see `federated_prefix_sets_eq`).
                        if !runtime::federated_prefix_sets_eq(&federated_tx.borrow(), &new_prefixes)
                        {
                            tracing::info!(
                                prefixes = new_prefixes.len(),
                                "reload: federated_prefixes changed; applying to running runtime (no restart)"
                            );
                            let _ = federated_tx.send(new_prefixes);
                        }
                    }
                    Ok(None) => { /* config re-parse failed; running roles unchanged */ }
                    Err(e) => tracing::warn!(error = %e, "reload: spawn_blocking join failed"),
                }
                // continue loop — daemon stays up
            }
        }
    };
    tracing::info!(
        ?shutdown_reason,
        "shutdown signal received; draining runtime"
    );

    // Fire runtime shutdown + await drain. `run_runtime` itself
    // closes the endpoint + joins its sub-tasks with the
    // RUNTIME_SHUTDOWN_BUDGET; we just need to await the task
    // completion here.
    let _ = runtime_shutdown_tx.send(());
    match runtime_handle.await {
        Ok(Ok(())) => tracing::info!("runtime drained cleanly"),
        Ok(Err(e)) => {
            tracing::error!(error = %e, "runtime returned error during shutdown");
        }
        Err(e) => {
            tracing::error!(error = %e, "runtime task panicked or was cancelled");
        }
    }

    #[cfg(feature = "admission-trust")]
    time_refresh.shutdown().await;

    #[cfg(feature = "admission-trust")]
    if let Some(task) = checkpoint_refresh {
        if let Err(error) = task.await {
            tracing::error!(%error, "checkpoint refresh worker ended unexpectedly");
        }
    }

    #[cfg(feature = "admission-trust")]
    if let Some(task) = status_refresh {
        if let Err(error) = task.await {
            tracing::error!(%error, "status refresh worker ended unexpectedly");
        }
    }

    stats_handle.abort();

    // Best-effort socket-file cleanup so the next start doesn't see
    // a stale EADDRINUSE (the listener also unlinks at bind time).
    let _ = std::fs::remove_file(&cfg.stats_socket);

    tracing::info!("prudent-meshd exited cleanly");
    Ok(())
}

/// Spawn `run_runtime` with a real [`crate::tun::KernelTunDevice`].
/// Linux + macOS only — on unsupported platforms the daemon refuses
/// to start with `DaemonError::UnsupportedPlatform`.
///
/// Opens the TUN at the L15-derived IPv6 (the same address embedded
/// in the node's hybrid cert's `SubjectCN`) and brings the interface
/// up before handing the device to the runtime. `tun-rs` returns
/// `EPERM` if the operator lacks `CAP_NET_ADMIN` (Linux) or root
/// (macOS); the caller propagates that as `DaemonError::KernelTunOpen`.
#[cfg(all(unix, not(madsim), any(target_os = "linux", target_os = "macos")))]
#[allow(clippy::too_many_arguments)]
fn spawn_kernel_runtime(
    self_thumb: prudent_core::identity::PubkeyThumbprint,
    self_keyset: KeySetBytes,
    secrets: SecretKeyBundle,
    bootstrap_peers: runtime::BootstrapPeers,
    candidates_rx: Option<tokio::sync::mpsc::Receiver<crate::bootstrap::BootstrapCandidate>>,
    endpoint: PeerEndpoint,
    network_gid: prudent_core::address::NetworkGid,
    metrics: Arc<MeshMetrics>,
    gateway: bool,
    gateway_rx: tokio::sync::watch::Receiver<bool>,
    federated_prefixes: Vec<prudent_core::address::Ipv6Prefix>,
    federated_prefixes_rx: tokio::sync::watch::Receiver<Vec<prudent_core::address::Ipv6Prefix>>,
    #[cfg(feature = "admission-trust")] admission: Option<runtime::AdmissionContext>,
    shutdown_rx: broadcast::Receiver<()>,
) -> Result<tokio::task::JoinHandle<Result<(), DaemonError>>, DaemonError> {
    let self_address = prudent_core::address::derive_address_rfc4193(network_gid, &self_keyset)
        .map_err(DaemonError::SelfAddressDerive)?;
    // Pin the overlay interface name to `prdt0` on Linux so it matches
    // the spec + deployment config (the firewall `prudent` zone,
    // /etc/config/network, MESH_ROUTING §4.4). macOS requires a
    // `utun<N>` name, so dev builds there take the OS-assigned name.
    #[cfg(target_os = "linux")]
    let tun = crate::tun::KernelTunDevice::new_named("prdt0", self_address)
        .map_err(DaemonError::KernelTunOpen)?;
    #[cfg(not(target_os = "linux"))]
    let tun = crate::tun::KernelTunDevice::new(self_address).map_err(DaemonError::KernelTunOpen)?;
    let tun_name = tun
        .name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "<unknown>".into());
    tracing::info!(
        tun = %tun_name,
        address = %std::net::Ipv6Addr::from(self_address.0),
        "data_plane = kernel; KernelTunDevice opened"
    );
    Ok(tokio::spawn(runtime::run_runtime(
        self_thumb,
        self_keyset,
        secrets,
        bootstrap_peers,
        candidates_rx,
        endpoint,
        Arc::new(tun),
        metrics,
        gateway,
        gateway_rx,
        federated_prefixes,
        federated_prefixes_rx,
        #[cfg(feature = "admission-trust")]
        admission,
        shutdown_rx,
    )))
}

/// `data_plane = "kernel"` on a non-Linux-non-macOS host: refuse to
/// start per ADR-0069 §5. Operator gets a discriminated error
/// rather than a silent fallback to NoOp.
#[cfg(all(unix, not(madsim), not(any(target_os = "linux", target_os = "macos"))))]
#[allow(clippy::too_many_arguments)]
fn spawn_kernel_runtime(
    _self_thumb: prudent_core::identity::PubkeyThumbprint,
    _self_keyset: KeySetBytes,
    _secrets: SecretKeyBundle,
    _bootstrap_peers: runtime::BootstrapPeers,
    _candidates_rx: Option<tokio::sync::mpsc::Receiver<crate::bootstrap::BootstrapCandidate>>,
    _endpoint: PeerEndpoint,
    _network_gid: prudent_core::address::NetworkGid,
    _metrics: Arc<MeshMetrics>,
    _gateway: bool,
    _gateway_rx: tokio::sync::watch::Receiver<bool>,
    _federated_prefixes: Vec<prudent_core::address::Ipv6Prefix>,
    _federated_prefixes_rx: tokio::sync::watch::Receiver<Vec<prudent_core::address::Ipv6Prefix>>,
    #[cfg(feature = "admission-trust")] _admission: Option<runtime::AdmissionContext>,
    _shutdown_rx: broadcast::Receiver<()>,
) -> Result<tokio::task::JoinHandle<Result<(), DaemonError>>, DaemonError> {
    Err(DaemonError::UnsupportedPlatform(
        "data_plane = kernel requires Linux or macOS; set data_plane = \"disabled\" for control-plane-only operation",
    ))
}

#[cfg(all(unix, not(madsim)))]
fn load_daemon_bootstrap(
    cfg: &DaemonConfig,
    site: &crate::trust::SiteRootPubkey,
    clock: prudent_core::clock::DecisionTimeSource,
) -> Result<(BootstrapList, Option<prudent_core::clock::DecisionValidity>), DaemonError> {
    use crate::bootstrap::public_directory::{load_public_directory, PublicDirectoryError};
    use prudent_core::clock::DecisionValidity;

    if let Some(gid) = cfg.bootstrap_network_gid {
        let time = clock.decision();
        let list = load_public_directory(&cfg.bootstrap_list_path, site, gid, &time)?;
        let validity = DecisionValidity::new_interval(time, list.valid_until)
            .map_err(PublicDirectoryError::from)?;
        Ok((list, Some(validity)))
    } else {
        Ok((
            BootstrapList::load_from_file(&cfg.bootstrap_list_path)?,
            None,
        ))
    }
}

/// Sanity-check reload triggered by `SIGHUP` (Wave D).
///
/// Re-reads the same on-disk artifacts that [`run_daemon`] consumes at
/// startup — the TOML config itself, the key set, and the bootstrap
/// list — and probes the existence of the trust-anchor files. **The
/// running endpoint is unaffected**: no certs are rebuilt, no sockets
/// are rebound, no in-flight QUIC connections are disturbed. The
/// point is to surface operator-introduced errors (typo'd path,
/// over-cap field, corrupted CBOR, missing keyfile) loudly *before*
/// the operator restarts the daemon and discovers the breakage the
/// hard way.
///
/// If the config re-parse succeeds, subsequent probes use **the newly
/// parsed config's paths** so an operator edit that points at a new
/// bootstrap or VC file is exercised end-to-end. If the config
/// re-parse fails, probes fall back to the in-memory config so the
/// operator still sees the state of the files the running daemon is
/// actually consuming.
///
/// 3-D.3c will extend this to actually swap re-verified trust anchors
/// into the running `TreeRunner` once that surface exists. Until then
/// the only state this reload mutates on the running daemon is the
/// ADR-0077 `gateway` flag + the M5 `federated_prefixes` set (returned
/// here, applied by [`run_daemon`]); everything else stays read-only.
///
/// Returns `Some((gateway, federated_prefixes))` with the newly parsed
/// hot-reloadable roles when the config re-parse **succeeded**, so the
/// caller can hot-apply a change to the running runtime (no restart).
/// Returns `None` when the re-parse failed — the running roles are then
/// left untouched, exactly like every other field.
///
/// All outcomes go to `tracing` — successes at `info!`, failures at
/// `warn!`. Reload failure is never fatal: the daemon stays up with
/// its existing (working) state.
#[cfg(all(unix, not(madsim)))]
fn handle_sighup_reload(
    config_path: &Path,
    in_memory_cfg: &DaemonConfig,
    clock: prudent_core::clock::DecisionTimeSource,
) -> Option<(bool, Vec<prudent_core::address::Ipv6Prefix>)> {
    // 1. Re-parse + re-validate the TOML config from disk. Catches:
    //    operator edited config.toml with a typo, added an over-cap
    //    field, added an unknown key, removed a required field, or
    //    changed `bootstrap_list_path` to a path that would fail
    //    cap validation.
    let reloaded_cfg = match validate_config(config_path) {
        Ok(c) => {
            tracing::info!(config = %config_path.display(), "reload: config OK");
            Some(c)
        }
        Err(e) => {
            tracing::warn!(
                config = %config_path.display(),
                error = %e,
                "reload: config FAILED — next restart would refuse to start"
            );
            None
        }
    };
    let probe_cfg: &DaemonConfig = reloaded_cfg.as_ref().unwrap_or(in_memory_cfg);
    if probe_cfg.status_history != in_memory_cfg.status_history {
        tracing::warn!("reload: status history configuration changed; restart to apply");
    }

    if probe_cfg.credential_recipients != in_memory_cfg.credential_recipients
        || probe_cfg.credential_presentations != in_memory_cfg.credential_presentations
    {
        tracing::warn!("reload: credential recipients changed. Restart to apply");
    }

    if probe_cfg.site_root_lineage != in_memory_cfg.site_root_lineage
        || probe_cfg.checkpoint_history != in_memory_cfg.checkpoint_history
        || probe_cfg.status_source != in_memory_cfg.status_source
        || probe_cfg.admission_snapshot_path != in_memory_cfg.admission_snapshot_path
        || probe_cfg.native_admission_audience != in_memory_cfg.native_admission_audience
    {
        tracing::warn!("reload: admission source configuration changed. Restart to apply");
    }

    #[cfg(feature = "admission-trust")]
    if probe_cfg.authenticated_time != in_memory_cfg.authenticated_time {
        tracing::warn!("reload: authenticated time configuration changed. Restart to apply");
    }

    // 2. Re-load the key set. Catches: operator rotated keys to a
    //    bad PEM, removed a file, dropped mode 0600.
    match load_keyset(&probe_cfg.keys_dir) {
        Ok(_) => tracing::info!(keys_dir = %probe_cfg.keys_dir.display(), "reload: keyset OK"),
        Err(e) => tracing::warn!(
            keys_dir = %probe_cfg.keys_dir.display(),
            error = %e,
            "reload: keyset FAILED — next restart would refuse to start"
        ),
    }

    // Probe the Site pin and verify any signed bootstrap directory with it.
    let site_root = trust_anchors::load_site_authority(probe_cfg, &clock.decision())
        .map(|authority| authority.root);
    match &site_root {
        Ok(_) => tracing::info!(
            site_root_path = %probe_cfg.site_root_pubkey_path.display(),
            "reload: site_root_pubkey OK"
        ),
        Err(e) => tracing::warn!(
            site_root_path = %probe_cfg.site_root_pubkey_path.display(),
            error = %e,
            "reload: site_root_pubkey FAILED — next restart would refuse to start"
        ),
    }

    let bootstrap = if probe_cfg.bootstrap_network_gid.is_some() {
        site_root
            .and_then(|site| load_daemon_bootstrap(probe_cfg, &site, clock).map(|(list, _)| list))
    } else {
        BootstrapList::load_from_file(&probe_cfg.bootstrap_list_path).map_err(Into::into)
    };
    match bootstrap {
        Ok(list) => tracing::info!(
            network_gid = %hex::encode(list.network_gid.as_bytes()),
            peers = list.peers.len(),
            bootstrap_path = %probe_cfg.bootstrap_list_path.display(),
            "reload: bootstrap list OK"
        ),
        Err(e) => tracing::warn!(
            bootstrap_path = %probe_cfg.bootstrap_list_path.display(),
            error = %e,
            "reload: bootstrap list FAILED — next restart would refuse to start"
        ),
    }

    // 5. Member VC files: 3-D.3c.0c upgraded these from
    //    metadata-only probes to full HybridEnvelope44 decodes,
    //    same rationale as site_root_pubkey above. Per-VC
    //    failures are independent — one corrupt VC doesn't
    //    suppress the validation of the others.
    for (i, path) in probe_cfg.member_vc_paths.iter().enumerate() {
        match trust_anchors::validate_member_vc(path) {
            Ok(()) => tracing::info!(
                index = i,
                path = %path.display(),
                "reload: member_vc OK"
            ),
            Err(e) => tracing::warn!(
                index = i,
                path = %path.display(),
                error = %e,
                "reload: member_vc FAILED — next restart would refuse to start"
            ),
        }
    }

    // ADR-0077 / M5.1c: hand the caller the freshly parsed hot-reloadable
    // roles (gateway flag + federated-prefix set) so it can hot-apply a
    // change to the running runtime. `None` when the config re-parse
    // failed — the running roles are then left as-is.
    reloaded_cfg
        .as_ref()
        .map(|c| (c.gateway, c.federated_prefixes.clone()))
}

#[cfg(all(unix, not(madsim)))]
fn build_cert_params() -> Result<HybridCertParams, DaemonError> {
    use std::time::{SystemTime, UNIX_EPOCH};

    let now_secs = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let one_year_secs = 365 * 24 * 60 * 60;

    let mut serial = [0u8; 20];
    getrandom::fill(&mut serial).map_err(DaemonError::TlsEntropy)?;
    serial[0] &= 0x7F;
    if serial.iter().all(|byte| *byte == 0) {
        serial[19] = 1;
    }
    let mut tls_seed = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *tls_seed).map_err(DaemonError::TlsEntropy)?;

    Ok(HybridCertParams {
        not_before_unix_secs: now_secs,
        not_after_unix_secs: now_secs
            .checked_add(one_year_secs)
            .ok_or(crate::tls::CertBuildError::InvalidTimestamp)?,
        serial_number: serial,
        tls_mldsa_seed: *tls_seed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn keyset_from_secrets_matches_derive_from_seed() {
        // The L15 pairing check: secrets derived from a seed must
        // project to the public keyset that derive_keyset_from_seed
        // returns alongside them.
        let (typed, secrets) = prudent_core::identity::derive_keyset_from_seed([0x12; 32]);
        let projected = keyset_from_secrets(&secrets);
        assert_eq!(projected.ed25519, typed.ed25519);
        use ml_dsa::Keypair as _;
        // ML-DSA verifying keys compare via Debug equality through
        // their byte projection; `encode()` is the canonical bytes.
        assert_eq!(
            projected.mldsa.encode(),
            secrets.mldsa.verifying_key().encode()
        );
        assert_eq!(projected.x25519.as_bytes(), typed.x25519.as_bytes());
        assert_eq!(projected.mlkem, typed.mlkem);
    }

    #[test]
    fn generate_keys_writes_loadable_keyset() {
        let dir = tempdir().expect("tempdir");
        generate_keys(dir.path()).expect("genkey");
        // load_keyset must succeed against what we just wrote.
        let _bundle = load_keyset(dir.path()).expect("load");
    }

    #[cfg(all(unix, not(madsim)))]
    #[test]
    fn configured_public_directory_requires_a_signature_and_current_authority() {
        use crate::bootstrap::{public_directory::sign_public_directory, BootstrapList};
        use crate::trust::SiteRootPubkey;
        use prudent_core::address::NetworkGid;
        use prudent_core::clock::{
            Clock, DecisionTime, DecisionTimeError, FixedClock, RegressionCheckedClock,
        };
        use prudent_core::credentials::DidUri;
        use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes};

        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("public.cbor");
        let (keys, secrets) = derive_keyset_from_seed([0x57; 32]);
        let site = SiteRootPubkey::new(
            DidUri::new("did:web:relay.example").unwrap(),
            KeySetBytes::from(&keys),
        );
        let config = config::parse_config_str(&format!(
            "site_root_pubkey_path='/x/site.cbor'\nbootstrap_list_path='{}'\nmember_vc_paths=[]\nbootstrap_network_gid='0102030405'",
            path.display()
        )).unwrap();
        let list = BootstrapList {
            version: 1,
            network_gid: NetworkGid::new([1, 2, 3, 4, 5]),
            valid_from: 0,
            valid_until: 200,
            peers: vec![],
        };
        let signed = sign_public_directory(&list, &site, &secrets).unwrap();
        std::fs::write(&path, signed).unwrap();
        let wall = FixedClock::new(100);
        let clock: Arc<dyn Clock> = Arc::new(RegressionCheckedClock::new(Arc::new(wall.clone())));
        let (loaded, validity) = load_daemon_bootstrap(
            &config,
            &site,
            prudent_core::clock::DecisionTimeSource::Point(clock.clone()),
        )
        .unwrap();
        assert_eq!(loaded, list);
        let validity = validity.unwrap();
        assert_eq!(validity.valid_until(), list.valid_until);

        // A separate authority operation observes a higher time. The directory
        // cannot supply either a live lease or a new one after the regression.
        wall.set(201);
        assert_eq!(DecisionTime::new(clock.clone()).now_ms(), Ok(201));
        wall.set(150);
        assert_eq!(
            validity.check(),
            Err(DecisionTimeError::Regression {
                now: 150,
                last: 201
            })
        );
        assert!(matches!(
            load_daemon_bootstrap(
                &config,
                &site,
                prudent_core::clock::DecisionTimeSource::Point(clock.clone())
            ),
            Err(DaemonError::PublicBootstrap(
                crate::bootstrap::public_directory::PublicDirectoryError::Time(
                    DecisionTimeError::Regression { .. }
                )
            ))
        ));

        wall.set(201);
        std::fs::write(&path, list.encode()).unwrap();
        assert!(matches!(
            load_daemon_bootstrap(
                &config,
                &site,
                prudent_core::clock::DecisionTimeSource::Point(clock)
            ),
            Err(DaemonError::PublicBootstrap(_))
        ));
    }

    #[test]
    fn validate_config_round_trips_a_minimal_config() {
        let dir = tempdir().expect("tempdir");
        let cfg_path = dir.path().join("prudent-meshd.toml");
        std::fs::write(
            &cfg_path,
            r#"
                site_root_pubkey_path = "/etc/prudent-mesh/site-root.cbor"
                bootstrap_list_path   = "/etc/prudent-mesh/bootstrap.cbor"
                member_vc_paths       = ["/etc/prudent-mesh/vc.cbor"]
            "#,
        )
        .expect("write config");
        let cfg = validate_config(&cfg_path).expect("validate");
        // Wave C: network_gid is no longer in the config — derived
        // from the bootstrap list at run_daemon() time.
        assert_eq!(
            cfg.bootstrap_list_path.to_str(),
            Some("/etc/prudent-mesh/bootstrap.cbor")
        );
    }
}
