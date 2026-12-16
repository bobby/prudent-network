//! `prudent-meshd` — production daemon entry point. ADR-0068.
//!
//! clap-derive subcommands per ADR-0068 decision 2:
//!
//! ```text
//! prudent-meshd run --config <path>
//! prudent-meshd genkey --out-dir <path> [--force]
//! prudent-meshd check-config <path>
//! prudent-meshd stats [--socket <path>] <query>
//! ```
//!
//! H1 hardware-bench provisioning helpers (TOFU two-node bring-up, no
//! admission control plane):
//!
//! ```text
//! prudent-meshd node-info --keys-dir <dir> [--network-gid <hex10>]
//! prudent-meshd gen-bootstrap --out <file> --network-gid <hex10> \
//!     --peer <THUMBHEX@ADDR[,ADDR…]> [--peer …]
//! prudent-meshd gen-stub-site-root --out <file> [--did <did>] [--seed-hex <hex32>]
//! ```
//!
//! Logs to stderr via `tracing-subscriber` with `RUST_LOG`-controlled
//! filtering (ADR-0068 decision 6). On `SIGTERM` / `SIGINT` the `run`
//! subcommand drains the QUIC endpoint, aborts the stats listener,
//! and exits 0 (ADR-0068 decision 3).
//!
//! **3-D.2 scope:** the `run` subcommand binds the QUIC endpoint +
//! spawns stats + waits for a signal, but does NOT yet wire the
//! `TreeRunner` accept loop / connect-on-demand / admission
//! integration. That's 3-D.3. The 3-D.2 daemon is "the outer ring"
//! — it proves the keyfile + cert + endpoint + signal + stats path
//! end-to-end.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

use prudent_mesh::daemon::{generate_keys, validate_config, DaemonError};

#[cfg(all(unix, not(madsim)))]
use prudent_mesh::daemon::run_daemon;
#[cfg(all(feature = "admission-trust", unix, not(madsim)))]
use prudent_mesh::daemon::trust_anchors::ExpectedHistoryFingerprints;

#[cfg(all(unix, not(madsim)))]
#[path = "prudent-meshd/nebula_withdrawals.rs"]
mod nebula_withdrawals;

#[cfg(all(feature = "nebula-enrollment", unix, not(madsim)))]
#[path = "prudent-meshd/nebula_host_key.rs"]
mod nebula_host_key;

#[derive(Parser, Debug)]
#[command(
    name = "prudent-meshd",
    version,
    about = "Prudent Mesh production daemon (ADR-0068)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Initialize the configured protected Site root lineage from its genesis pin.
    #[cfg(all(feature = "admission-trust", unix, not(madsim)))]
    InitSiteRootLineage {
        #[arg(long, value_name = "FILE")]
        config: PathBuf,
    },
    /// Verify and commit a Site root proof. Prints the new independent floor.
    #[cfg(all(feature = "admission-trust", unix, not(madsim)))]
    ApplySiteRootTransition {
        #[arg(long, value_name = "FILE")]
        config: PathBuf,
        #[arg(long, value_name = "PROOF_BUNDLE")]
        proof: PathBuf,
    },

    /// Explicitly initialize a new protected status history. Refuses overwrite.
    #[cfg(feature = "admission-trust")]
    InitStatusHistory {
        #[arg(long, value_name = "ABSOLUTE_FILE")]
        out: PathBuf,
    },
    /// Fingerprint authenticated retained status, optionally comparing it to an independent copy.
    #[cfg(all(feature = "admission-trust", unix, not(madsim)))]
    StatusHistoryFingerprint {
        #[arg(long, value_name = "FILE")]
        config: PathBuf,
        #[arg(long, value_name = "SHA256", value_parser = parse_history_fingerprint)]
        expected: Option<[u8; 32]>,
    },
    /// Read the last authenticated observation for one retained status bucket.
    #[cfg(all(feature = "admission-trust", unix, not(madsim)))]
    StatusHistoryInspect {
        #[arg(long, value_name = "FILE")]
        config: PathBuf,
        #[arg(long)]
        issuer: String,
        #[arg(long)]
        bucket_url: String,
        #[arg(long)]
        bucket: u32,
    },
    /// Fingerprint the retained checkpoint and ancestry for recovery comparison.
    #[cfg(feature = "admission-trust")]
    CheckpointHistoryFingerprint {
        #[arg(long, value_name = "FILE")]
        config: PathBuf,
        #[arg(long, value_name = "SHA256", value_parser = parse_history_fingerprint)]
        expected: Option<[u8; 32]>,
    },
    /// Initialize the configured history with a trusted checkpoint observation.
    #[cfg(feature = "admission-trust")]
    InitCheckpointHistory {
        #[arg(long, value_name = "FILE")]
        config: PathBuf,
        #[arg(long, value_name = "SIGNED_NOTE")]
        note: PathBuf,
        #[arg(long)]
        observed_at_seconds: u64,
    },
    /// Advance the configured history using an append-only consistency proof.
    #[cfg(feature = "admission-trust")]
    AdvanceCheckpointHistory {
        #[arg(long, value_name = "FILE")]
        config: PathBuf,
        #[arg(long, value_name = "SIGNED_NOTE")]
        note: PathBuf,
        #[arg(long, value_name = "BINARY_PATH")]
        proof: PathBuf,
    },
    /// Fetch and verify a checkpoint advance from a C2SP tiled log.
    #[cfg(all(feature = "admission-trust", unix, not(madsim)))]
    RefreshCheckpointHistory {
        #[arg(long, value_name = "FILE")]
        config: PathBuf,
        #[arg(long, value_name = "HTTPS_PREFIX")]
        log_url: String,
    },
    /// Assemble a recipient presentation from logged member, trust and Group bundles.
    #[cfg(all(feature = "admission-trust", unix, not(madsim)))]
    BuildCredentialPresentation {
        #[arg(long, value_name = "FILE")]
        member: PathBuf,
        /// Trust credential bundles in anchor-to-issuer order.
        #[arg(long, value_name = "FILE")]
        chain: Vec<PathBuf>,
        /// Applicable Federation Group bundles.
        #[arg(long, value_name = "FILE")]
        group: Vec<PathBuf>,
        #[arg(long, value_name = "NEW_FILE")]
        out: PathBuf,
    },
    /// Sign a credential-free public directory from a bootstrap list.
    #[cfg(all(unix, not(madsim)))]
    SignBootstrapDirectory {
        #[arg(long, value_name = "FILE")]
        list: PathBuf,
        #[arg(long, value_name = "FILE")]
        site_root: PathBuf,
        #[arg(long, value_name = "DIR")]
        keys_dir: PathBuf,
        #[arg(long, value_name = "NEW_FILE")]
        out: PathBuf,
    },
    /// Authorize the deployment's separately generated Nebula public key.
    #[cfg(all(feature = "nebula-enrollment", unix, not(madsim)))]
    AuthorizeNebulaHostKey {
        #[arg(long, value_name = "HEX32")]
        deployment: String,
        #[arg(long, value_name = "DIR")]
        member_keys_dir: PathBuf,
        #[arg(long, value_name = "NEBULA_PUBLIC_KEY")]
        nebula_public_key: PathBuf,
        #[arg(long, value_name = "NEW_FILE")]
        out: PathBuf,
    },
    /// Fingerprint the issuing Site's complete Delta set before independent transfer.
    #[cfg(all(feature = "nebula-enrollment", unix, not(madsim)))]
    NebulaDeltaFingerprint {
        #[arg(long, value_name = "LOGGED_MEMBER")]
        member: PathBuf,
        #[arg(long, value_name = "HEX32")]
        deployment: String,
        #[command(flatten)]
        deltas: DeltaFiles,
        /// Explicit issuer confirmation that this credential has no active Deltas.
        #[arg(long, conflicts_with = "delta", required_unless_present = "delta")]
        empty: bool,
    },
    /// Project a witnessed device's verified admission into a Nebula issuance manifest.
    #[cfg(all(feature = "nebula-enrollment", unix, not(madsim)))]
    ProjectNebulaEnrollment(Box<NebulaProjection>),
    /// Check the recorded device for an authenticated withdrawal and spool its marker.
    #[cfg(all(feature = "nebula-enrollment", unix, not(madsim)))]
    ReconcileNebulaWithdrawal {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        deployment: String,
        #[arg(
            long,
            required_unless_present = "records_dir",
            conflicts_with = "records_dir"
        )]
        withdrawal_record: Option<PathBuf>,
        #[arg(long)]
        records_dir: Option<PathBuf>,
        /// Compare valid directory records against a private JSON roster on stdin.
        #[arg(long, requires = "records_dir")]
        check_inventory_roster: bool,
        #[arg(long)]
        spool: PathBuf,
        /// Refresh only with usable authenticated time from this private socket.
        #[arg(long, value_name = "SOCKET")]
        authority_time_socket: Option<PathBuf>,
    },
    /// Sign a local inventory for a configured Nebula deployment.
    #[cfg(all(unix, not(madsim)))]
    SignNebulaWithdrawals {
        #[arg(long)]
        snapshot: PathBuf,
        #[arg(long)]
        deployment: String,
        #[arg(long)]
        publisher: PathBuf,
        #[arg(long)]
        keys_dir: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify a Nebula withdrawal snapshot and emit the verified receiver input.
    #[cfg(all(unix, not(madsim)))]
    VerifyNebulaWithdrawals {
        #[arg(long)]
        snapshot: PathBuf,
        #[arg(long)]
        deployment: String,
        #[arg(long)]
        publisher: PathBuf,
    },
    /// Run the daemon. Loads the config, derives the hybrid cert from
    /// the on-disk PEM keyset, binds the QUIC endpoint, exposes the
    /// stats UDS, and blocks until SIGTERM / SIGINT.
    Run {
        #[arg(long, value_name = "FILE")]
        config: PathBuf,
        #[cfg(all(feature = "admission-trust", unix, not(madsim)))]
        #[command(flatten)]
        recovery: RecoveryFingerprints,
    },
    /// Generate a fresh four-algorithm PEM keyset into `--out-dir`.
    /// Files: `{ed25519,mldsa,x25519,mlkem}.pem`, each mode 0600.
    /// Without `--force`, refuses to clobber an existing keyset.
    Genkey {
        #[arg(long, value_name = "DIR")]
        out_dir: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Parse + validate a config file. Reports first error and exits
    /// non-zero; on success prints a one-line "ok" summary.
    CheckConfig {
        #[arg(value_name = "FILE")]
        config: PathBuf,
    },
    /// Send a query to a running daemon's stats UDS. The query is
    /// either `list` (enumerate counter names) or `get <name>` (read
    /// one counter's value).
    Stats {
        #[arg(long, default_value = "/tmp/prudent-meshd.sock", value_name = "PATH")]
        socket: PathBuf,
        #[arg(value_name = "QUERY")]
        query: Vec<String>,
    },
    /// Print this node's pubkey thumbprint (and, with `--network-gid`,
    /// its derived RFC 4193 IPv6 address) from an on-disk four-PEM
    /// keyset. Bench helper: the peer node's first-boot reads this to
    /// build its bootstrap list. Emits `key=value` lines on stdout.
    NodeInfo {
        #[arg(long, value_name = "DIR")]
        keys_dir: PathBuf,
        #[arg(long, value_name = "HEX10")]
        network_gid: Option<String>,
    },
    /// Generate a static bootstrap-list CBOR file. Each `--peer` is
    /// `THUMBHEX@ADDR[,ADDR,…]` (IPv6 needs brackets, e.g.
    /// `[fd00::1]:16384`). The daemon derives its `network_gid` from
    /// this file at `run` time, so the bench tooling must emit it.
    GenBootstrap {
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
        #[arg(long, value_name = "HEX10")]
        network_gid: String,
        #[arg(long = "peer", value_name = "THUMB@ADDR")]
        peers: Vec<String>,
        #[arg(long, default_value_t = 0, value_name = "EPOCH_MS")]
        valid_from: u64,
        // Default ≈ 2100-01-01T00:00:00Z in epoch-ms — effectively
        // "no expiry" for a bench list.
        #[arg(long, default_value_t = 4_102_444_800_000, value_name = "EPOCH_MS")]
        valid_until: u64,
    },
    /// Generate a minimal, decodable stub site-root CBOR. A TOFU build
    /// (no `admission-trust`) still requires a parseable
    /// `site_root_pubkey` file (ADR-0068 §4); this satisfies that
    /// invariant without a real admission control plane.
    GenStubSiteRoot {
        #[arg(long, value_name = "FILE")]
        out: PathBuf,
        #[arg(long, value_name = "DID")]
        did: Option<String>,
        #[arg(long, value_name = "HEX32")]
        seed_hex: Option<String>,
    },
}

fn main() -> ExitCode {
    init_tracing();
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            // Print the full error chain — operators reading systemd /
            // procd journal entries shouldn't have to guess at the
            // root cause.
            eprintln!("prudent-meshd: {err}");
            let mut source = std::error::Error::source(&err);
            while let Some(s) = source {
                eprintln!("  caused by: {s}");
                source = std::error::Error::source(s);
            }
            ExitCode::from(1)
        }
    }
}

#[cfg(all(feature = "nebula-enrollment", unix, not(madsim)))]
#[derive(clap::Args, Debug)]
struct DeltaFiles {
    #[arg(long)]
    delta_issued_at_ms: u64,
    #[arg(long)]
    delta_valid_until_ms: u64,
    /// Logged Capability Delta. Repeat in issuing Site order.
    #[arg(long, value_name = "FILE")]
    delta: Vec<PathBuf>,
}

#[cfg(all(feature = "nebula-enrollment", unix, not(madsim)))]
impl DeltaFiles {
    fn into_set(self) -> prudent_mesh::daemon::trust_anchors::NebulaDeltaSet {
        prudent_mesh::daemon::trust_anchors::NebulaDeltaSet {
            issued_at_ms: self.delta_issued_at_ms,
            valid_until_ms: self.delta_valid_until_ms,
            paths: self.delta,
        }
    }
}

#[cfg(all(feature = "nebula-enrollment", unix, not(madsim)))]
#[derive(clap::Args, Debug)]
struct NebulaProjection {
    #[command(flatten)]
    deltas: DeltaFiles,
    /// Independently authenticated current issuer fingerprint, including for an empty set.
    #[arg(long, value_name = "SHA256", value_parser = parse_history_fingerprint)]
    expected_delta_fingerprint: [u8; 32],
    #[arg(long, value_name = "FILE")]
    config: PathBuf,
    #[arg(long, value_name = "FILE")]
    presentation: PathBuf,
    /// Full device thumbprint obtained independently during enrollment.
    #[arg(long, value_name = "HEX32")]
    witnessed_device: String,
    #[arg(long, value_name = "HEX32")]
    deployment: String,
    #[arg(long, value_name = "PRIVATE_FILE")]
    withdrawal_record: PathBuf,
    #[arg(long, value_name = "AUTHORIZATION")]
    host_key_authorization: PathBuf,
    #[arg(long, value_name = "NEW_FILE")]
    out: PathBuf,
    /// Private enrollment operator socket on this host for authenticated time.
    #[arg(long, value_name = "SOCKET")]
    authority_time_socket: Option<PathBuf>,
    /// Maximum age of each required status bucket and the issuer Delta approval, from their respective issue times.
    #[arg(long, value_name = "MS", value_parser = parse_enrollment_status_age)]
    status_max_age_ms: Option<std::num::NonZeroU64>,
    /// Host-only Site DID permitted to publish a presented federation link. Repeat for each issuer.
    #[arg(long = "federation-publication-site", value_name = "DID")]
    federation_publication_sites: Vec<String>,
    #[command(flatten)]
    recovery: RecoveryFingerprints,
}

#[cfg(all(feature = "admission-trust", unix, not(madsim)))]
#[derive(clap::Args, Debug)]
struct RecoveryFingerprints {
    /// Independently retained fingerprint of the restored status history.
    #[arg(long, value_name = "SHA256", value_parser = parse_history_fingerprint, requires = "expected_checkpoint_fingerprint")]
    expected_status_fingerprint: Option<[u8; 32]>,
    /// Independently retained fingerprint of the restored checkpoint history.
    #[arg(long, value_name = "SHA256", value_parser = parse_history_fingerprint, requires = "expected_status_fingerprint")]
    expected_checkpoint_fingerprint: Option<[u8; 32]>,
}

#[cfg(all(feature = "admission-trust", unix, not(madsim)))]
impl RecoveryFingerprints {
    fn expected(self) -> Option<ExpectedHistoryFingerprints> {
        self.expected_status_fingerprint
            .zip(self.expected_checkpoint_fingerprint)
            .map(|(status, checkpoint)| ExpectedHistoryFingerprints { status, checkpoint })
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
}

#[cfg(feature = "admission-trust")]
fn parse_history_fingerprint(value: &str) -> Result<[u8; 32], &'static str> {
    let mut digest = [0; 32];
    hex::decode_to_slice(value, &mut digest)
        .map_err(|_| "expected a 64-character hexadecimal SHA-256 digest")?;
    Ok(digest)
}

#[cfg(feature = "admission-trust")]
fn maintenance_time(
    config: &prudent_mesh::daemon::DaemonConfig,
) -> Result<prudent_core::clock::DecisionTime, DaemonError> {
    #[cfg(all(unix, not(madsim)))]
    {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(DaemonError::Runtime)?;
        let (clock, _) =
            runtime.block_on(prudent_mesh::daemon::configured_authority_clock(config))?;
        Ok(clock.decision())
    }
    #[cfg(not(all(unix, not(madsim))))]
    {
        use prudent_core::clock::{DecisionTime, RegressionCheckedClock, SystemClock};
        let _ = config;
        Ok(DecisionTime::new(std::sync::Arc::new(
            RegressionCheckedClock::new(std::sync::Arc::new(SystemClock)),
        )))
    }
}

fn dispatch(cli: Cli) -> Result<(), DaemonError> {
    match cli.cmd {
        #[cfg(all(feature = "admission-trust", unix, not(madsim)))]
        Cmd::InitSiteRootLineage { config } => {
            let config = validate_config(&config)?;
            prudent_mesh::daemon::trust_anchors::initialize_site_root_lineage(&config)?;
            println!("initialized Site root lineage");
            Ok(())
        }
        #[cfg(all(feature = "admission-trust", unix, not(madsim)))]
        Cmd::ApplySiteRootTransition { config, proof } => {
            let config = validate_config(&config)?;
            let time = maintenance_time(&config)?;
            let floor = prudent_mesh::daemon::trust_anchors::apply_site_root_transition(
                &config, &proof, time,
            )?;
            println!(
                "active_epoch = {}\nactive_event = \"{}\"\ntime_floor_ms = {}",
                floor.epoch,
                hex::encode(floor.event_id),
                floor.time_floor_ms,
            );
            Ok(())
        }

        #[cfg(feature = "admission-trust")]
        Cmd::InitStatusHistory { out } => {
            let mut bytes = [0; 32];
            getrandom::fill(&mut bytes)
                .map_err(|e| DaemonError::StatusHistoryEntropy(e.to_string()))?;
            let id = prudent_admission::verifier::StatusHistoryId::new(bytes).map_err(|e| {
                DaemonError::StatusHistory {
                    path: out.clone(),
                    source: Box::new(e.into()),
                }
            })?;
            prudent_admission::verifier::StatusHistory::initialize(&out, id).map_err(|source| {
                DaemonError::StatusHistory {
                    path: out.clone(),
                    source: Box::new(source),
                }
            })?;
            println!(
                "initialized status history at {}\nstore_id={id}",
                out.display()
            );
            Ok(())
        }
        #[cfg(all(feature = "admission-trust", unix, not(madsim)))]
        Cmd::StatusHistoryFingerprint { config, expected } => {
            let config = validate_config(&config)?;
            let digest = prudent_mesh::daemon::trust_anchors::status_history_fingerprint(&config)?;
            if expected.is_some_and(|expected| expected != digest) {
                return Err(DaemonError::StatusHistoryFingerprintMismatch);
            }
            println!("{}", hex::encode(digest));
            Ok(())
        }
        #[cfg(all(feature = "admission-trust", unix, not(madsim)))]
        Cmd::StatusHistoryInspect {
            config,
            issuer,
            bucket_url,
            bucket,
        } => {
            use prudent_core::credentials::{DidUri, StatusListRef};

            let config = validate_config(&config)?;
            let issuer =
                DidUri::new(&issuer).map_err(|_| DaemonError::StatusHistoryInspectionReference)?;
            let reference = StatusListRef::new(&bucket_url, bucket, 0)
                .map_err(|_| DaemonError::StatusHistoryInspectionReference)?;
            let summary = prudent_mesh::daemon::trust_anchors::retained_status_summary(
                &config, &issuer, &reference,
            )?;
            println!(
                "{}",
                serde_json::to_string(&summary)
                    .map_err(DaemonError::StatusHistoryInspectionOutput)?
            );
            Ok(())
        }
        #[cfg(feature = "admission-trust")]
        Cmd::CheckpointHistoryFingerprint { config, expected } => {
            use prudent_mesh::daemon::checkpoint;

            let config = validate_config(&config)?;
            let digest = checkpoint::fingerprint(checkpoint::configured_history(&config)?)?;
            if expected.is_some_and(|expected| expected != digest) {
                return Err(DaemonError::CheckpointHistoryFingerprintMismatch);
            }
            println!("{}", hex::encode(digest));
            Ok(())
        }
        #[cfg(feature = "admission-trust")]
        Cmd::InitCheckpointHistory {
            config,
            note,
            observed_at_seconds,
        } => {
            use prudent_mesh::daemon::checkpoint;

            let config = validate_config(&config)?;
            let history = checkpoint::configured_history(&config)?;
            let time = maintenance_time(&config)?;
            checkpoint::initialize(history, &note, observed_at_seconds, time)?;
            println!(
                "initialized checkpoint history at {}",
                history.path.display()
            );
            Ok(())
        }
        #[cfg(feature = "admission-trust")]
        Cmd::AdvanceCheckpointHistory {
            config,
            note,
            proof,
        } => {
            use prudent_mesh::daemon::checkpoint;

            let config = validate_config(&config)?;
            let history = checkpoint::configured_history(&config)?;
            let time = maintenance_time(&config)?;
            let checkpoint = checkpoint::advance(history, &note, &proof, time)?;
            println!(
                "checkpoint tree size {} first observed at {}",
                checkpoint.tree_size, checkpoint.observed_at
            );
            Ok(())
        }
        #[cfg(all(feature = "admission-trust", unix, not(madsim)))]
        Cmd::RefreshCheckpointHistory { config, log_url } => {
            use prudent_mesh::daemon::checkpoint;

            let config = validate_config(&config)?;
            let history = checkpoint::configured_history(&config)?;
            let source = checkpoint::tile_source(history, &log_url)?;
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(DaemonError::Runtime)?;
            let checkpoint = runtime.block_on(async {
                let (clock, _) = prudent_mesh::daemon::configured_authority_clock(&config).await?;
                source
                    .refresh(clock.decision())
                    .await
                    .map_err(|source| DaemonError::CheckpointRefresh(Box::new(source)))
            })?;
            println!(
                "checkpoint tree size {} first observed at {}",
                checkpoint.tree_size, checkpoint.observed_at
            );
            Ok(())
        }
        #[cfg(all(feature = "admission-trust", unix, not(madsim)))]
        Cmd::BuildCredentialPresentation {
            member,
            chain,
            group,
            out,
        } => cmd_build_credential_presentation(&member, &chain, &group, &out),
        #[cfg(all(unix, not(madsim)))]
        Cmd::SignBootstrapDirectory {
            list,
            site_root,
            keys_dir,
            out,
        } => {
            let list = prudent_mesh::bootstrap::BootstrapList::load_from_file(list)?;
            let site = prudent_mesh::daemon::trust_anchors::load_site_root_pubkey(&site_root)?;
            let secrets = prudent_mesh::daemon::load_keyset(&keys_dir)?;
            let bytes = prudent_mesh::bootstrap::public_directory::sign_public_directory(
                &list, &site, &secrets,
            )?;
            publish_new_file(&out, &bytes)
                .map_err(|source| DaemonError::PublicBootstrapOutput { path: out, source })
        }
        #[cfg(all(feature = "nebula-enrollment", unix, not(madsim)))]
        Cmd::AuthorizeNebulaHostKey {
            deployment,
            member_keys_dir,
            nebula_public_key,
            out,
        } => nebula_host_key::authorize(&deployment, &member_keys_dir, &nebula_public_key, &out),
        #[cfg(all(feature = "nebula-enrollment", unix, not(madsim)))]
        Cmd::NebulaDeltaFingerprint {
            member,
            deployment,
            deltas,
            ..
        } => {
            let fingerprint = deltas
                .into_set()
                .fingerprint(nebula_deployment(&deployment)?, &member)?;
            println!("{}", hex::encode(fingerprint));
            Ok(())
        }
        #[cfg(all(feature = "nebula-enrollment", unix, not(madsim)))]
        Cmd::ProjectNebulaEnrollment(request) => cmd_project_nebula_enrollment(*request),
        #[cfg(all(feature = "nebula-enrollment", unix, not(madsim)))]
        Cmd::ReconcileNebulaWithdrawal {
            config,
            deployment,
            withdrawal_record,
            records_dir,
            check_inventory_roster,
            spool,
            authority_time_socket,
        } => {
            use prudent_mesh::daemon::nebula_reconcile::RecordSource;
            let records = match (withdrawal_record, records_dir) {
                (Some(path), None) => RecordSource::File(path),
                (None, Some(path)) => RecordSource::Directory(path),
                _ => {
                    return Err(DaemonError::NebulaEnrollment(
                        "select one withdrawal record source",
                    ))
                }
            };
            cmd_reconcile_nebula_withdrawal(
                &config,
                &deployment,
                records,
                check_inventory_roster,
                spool,
                authority_time_socket,
            )
        }
        #[cfg(all(unix, not(madsim)))]
        Cmd::SignNebulaWithdrawals {
            snapshot,
            deployment,
            publisher,
            keys_dir,
            out,
        } => nebula_withdrawals::sign(&snapshot, &deployment, &publisher, &keys_dir, &out),
        #[cfg(all(unix, not(madsim)))]
        Cmd::VerifyNebulaWithdrawals {
            snapshot,
            deployment,
            publisher,
        } => nebula_withdrawals::verify(&snapshot, &deployment, &publisher),
        Cmd::Run {
            config,
            #[cfg(all(feature = "admission-trust", unix, not(madsim)))]
            recovery,
        } => cmd_run(
            &config,
            #[cfg(all(feature = "admission-trust", unix, not(madsim)))]
            recovery.expected(),
        ),
        Cmd::Genkey { out_dir, force } => cmd_genkey(&out_dir, force),
        Cmd::CheckConfig { config } => cmd_check_config(&config),
        Cmd::Stats { socket, query } => cmd_stats(&socket, &query.join(" ")),
        Cmd::NodeInfo {
            keys_dir,
            network_gid,
        } => cmd_node_info(&keys_dir, network_gid.as_deref()),
        Cmd::GenBootstrap {
            out,
            network_gid,
            peers,
            valid_from,
            valid_until,
        } => cmd_gen_bootstrap(&out, &network_gid, valid_from, valid_until, &peers),
        Cmd::GenStubSiteRoot { out, did, seed_hex } => {
            cmd_gen_stub_site_root(&out, did.as_deref(), seed_hex.as_deref())
        }
    }
}

#[cfg(all(feature = "admission-trust", unix, not(madsim)))]
fn cmd_build_credential_presentation(
    member: &std::path::Path,
    chain: &[PathBuf],
    group: &[PathBuf],
    out: &std::path::Path,
) -> Result<(), DaemonError> {
    let bytes =
        prudent_mesh::daemon::trust_anchors::build_credential_presentation(member, chain, group)?;
    publish_new_file(out, &bytes).map_err(|source| DaemonError::CredentialPresentationOutput {
        path: out.to_path_buf(),
        source,
    })
}

#[cfg(all(feature = "nebula-enrollment", unix, not(madsim)))]
fn parse_enrollment_status_age(value: &str) -> Result<std::num::NonZeroU64, &'static str> {
    value
        .parse::<std::num::NonZeroU64>()
        .ok()
        .filter(|age| age.get() <= prudent_core::status_list::MAX_BUCKET_VALIDITY_MS)
        .ok_or("status age must be between 1 and 86400000 milliseconds")
}

#[cfg(all(feature = "nebula-enrollment", unix, not(madsim)))]
fn cmd_project_nebula_enrollment(request: NebulaProjection) -> Result<(), DaemonError> {
    let NebulaProjection {
        deltas,
        expected_delta_fingerprint,
        config,
        presentation,
        witnessed_device,
        deployment,
        withdrawal_record,
        host_key_authorization,
        out,
        authority_time_socket,
        status_max_age_ms,
        federation_publication_sites,
        recovery,
    } = request;
    use prudent_admission::agents::{
        nebula::{NebulaAgent, NebulaAgentConfig},
        MemberView,
    };
    use prudent_core::{credentials::DidUri, identity::PubkeyThumbprint};
    use prudent_mesh::daemon::{
        nebula_reconcile,
        trust_anchors::{verify_nebula_enrollment, WitnessedNebulaHost},
    };

    let invalid_site = || DaemonError::NebulaEnrollment("invalid federation publication Site");
    if federation_publication_sites.len() > prudent_admission::discovery::MAX_DISCOVERY_FETCHES {
        return Err(invalid_site());
    }
    let sites = federation_publication_sites
        .into_iter()
        .map(|site| DidUri::new(site).map_err(|_| invalid_site()))
        .collect::<Result<Vec<_>, _>>()?;
    let mut device = [0u8; 32];
    hex::decode_to_slice(&witnessed_device, &mut device).map_err(|_| {
        DaemonError::NebulaEnrollment("expected a full hexadecimal device thumbprint")
    })?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(DaemonError::Runtime)?;
    let config = validate_config(&config)?;
    let clock = match authority_time_socket {
        Some(path) => runtime
            .block_on(prudent_admission::local_time::load_operator_time(&path))
            .map_err(DaemonError::NebulaAuthorityTime)?,
        None => {
            runtime
                .block_on(prudent_mesh::daemon::configured_authority_clock(&config))?
                .0
        }
    };
    let deployment = nebula_deployment(&deployment)?;
    if withdrawal_record == out {
        return Err(DaemonError::NebulaEnrollment(
            "manifest and withdrawal record require different paths",
        ));
    }
    let authorization = nebula_host_key::read_authorization(&host_key_authorization)?;
    let (verified, host_key) = runtime.block_on(verify_nebula_enrollment(
        config.clone(),
        presentation,
        WitnessedNebulaHost {
            device: PubkeyThumbprint(device),
            deltas: deltas.into_set(),
            expected_delta_fingerprint,
            deployment,
            authorization,
        },
        clock,
        recovery.expected(),
        &sites,
        status_max_age_ms,
    ))?;
    let now = verified
        .check_interval()
        .map_err(|_| DaemonError::NebulaEnrollment("admission expired before projection"))?;

    let manifest = NebulaAgent::for_deployment(NebulaAgentConfig::new("."), deployment)
        .manifest_for_host_key(
            &MemberView::from_verified(&verified),
            now.earliest_ms(),
            &host_key,
        )
        .map_err(|_| DaemonError::NebulaEnrollment("cannot project an issuable certificate"))?;
    let bytes = serde_json::to_vec(&manifest)
        .map_err(|_| DaemonError::NebulaEnrollment("cannot encode the issuance manifest"))?;
    let record = nebula_reconcile::encode_record(&config, deployment, &verified)?;
    match publish_new_file(&withdrawal_record, &record) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let previous = nebula_reconcile::read_private_record(&withdrawal_record)
                .map_err(DaemonError::NebulaEnrollmentOutput)?;
            if previous != record {
                return Err(DaemonError::NebulaEnrollment(
                    "withdrawal record conflicts with enrollment",
                ));
            }
        }
        Err(error) => return Err(DaemonError::NebulaEnrollmentOutput(error)),
    }
    let record_directory = withdrawal_record
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    std::fs::File::open(record_directory)
        .and_then(|directory| directory.sync_all())
        .map_err(DaemonError::NebulaEnrollmentOutput)?;
    let release_time = verified
        .check_interval()
        .map_err(|_| DaemonError::NebulaEnrollment("admission expired before publication"))?;
    if release_time.latest_ms() >= manifest.not_after_ms {
        return Err(DaemonError::NebulaEnrollment(
            "manifest expired before publication",
        ));
    }
    publish_new_file(&out, &bytes).map_err(DaemonError::NebulaEnrollmentOutput)
}

#[cfg(all(feature = "nebula-enrollment", unix, not(madsim)))]
fn nebula_deployment(value: &str) -> Result<[u8; 32], DaemonError> {
    let mut deployment = [0u8; 32];
    hex::decode_to_slice(value, &mut deployment).map_err(|_| {
        DaemonError::NebulaEnrollment("expected a full hexadecimal deployment identifier")
    })?;
    if deployment == [0u8; 32] {
        return Err(DaemonError::NebulaEnrollment(
            "the deployment identifier cannot be zero",
        ));
    }
    Ok(deployment)
}

#[cfg(all(feature = "nebula-enrollment", unix, not(madsim)))]
fn cmd_reconcile_nebula_withdrawal(
    config: &std::path::Path,
    deployment: &str,
    records: prudent_mesh::daemon::nebula_reconcile::RecordSource,
    check_inventory_roster: bool,
    spool: PathBuf,
    authority_time_socket: Option<PathBuf>,
) -> Result<(), DaemonError> {
    use prudent_mesh::daemon::nebula_reconcile::EnrollmentRoster;

    let roster = check_inventory_roster
        .then(|| EnrollmentRoster::read(std::io::stdin().lock()))
        .transpose()?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(DaemonError::Runtime)?;
    let config = validate_config(config)?;
    let clock = match authority_time_socket {
        Some(path) => runtime
            .block_on(prudent_admission::local_time::load_operator_time(&path))
            .ok(),
        None => runtime
            .block_on(prudent_mesh::daemon::configured_authority_clock(&config))
            .ok()
            .map(|(clock, _)| clock),
    };
    let report = runtime.block_on(prudent_mesh::daemon::nebula_reconcile::reconcile(
        config,
        nebula_deployment(deployment)?,
        records,
        roster,
        spool,
        clock,
    ))?;
    println!(
        "{}",
        serde_json::to_string(&report)
            .map_err(|_| DaemonError::NebulaEnrollment("cannot encode withdrawal result"))?
    );
    Ok(())
}

#[cfg(all(unix, not(madsim)))]
fn publish_new_file(out: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    let directory = out
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(directory)?;
    temp.as_file()
        .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    temp.persist_noclobber(out).map_err(|error| error.error)?;
    Ok(())
}

#[cfg(all(unix, not(madsim)))]
fn cmd_run(
    config_path: &std::path::Path,
    #[cfg(feature = "admission-trust")] expected: Option<ExpectedHistoryFingerprints>,
) -> Result<(), DaemonError> {
    #[cfg(not(feature = "admission-trust"))]
    let expected = None;
    let cfg = validate_config(config_path)?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(DaemonError::Runtime)?;
    rt.block_on(run_daemon(config_path.to_path_buf(), cfg, expected))
}

#[cfg(not(all(unix, not(madsim))))]
fn cmd_run(_config_path: &std::path::Path) -> Result<(), DaemonError> {
    Err(DaemonError::UnsupportedPlatform(
        "prudent-meshd run requires a unix target without --cfg madsim",
    ))
}

fn cmd_genkey(out_dir: &std::path::Path, force: bool) -> Result<(), DaemonError> {
    if !force {
        let keys_present = ["ed25519.pem", "mldsa.pem", "x25519.pem", "mlkem.pem"]
            .iter()
            .any(|f| out_dir.join(f).exists());
        if keys_present {
            return Err(DaemonError::KeysetPresent {
                dir: out_dir.to_path_buf(),
            });
        }
    }
    generate_keys(out_dir)?;
    eprintln!(
        "prudent-meshd genkey: wrote 4 PEM files to {}",
        out_dir.display()
    );
    Ok(())
}

fn cmd_node_info(keys_dir: &std::path::Path, network_gid: Option<&str>) -> Result<(), DaemonError> {
    let info = prudent_mesh::daemon::provision::node_info(keys_dir, network_gid)?;
    // Data-emitting subcommand (like `stats`): write `key=value` lines to
    // stdout so a first-boot shell script can
    // `grep '^thumbprint=' | cut -d= -f2`.
    println!("thumbprint={}", hex::encode(info.thumbprint.as_bytes()));
    if let Some(addr) = info.address {
        println!("address={}", std::net::Ipv6Addr::from(addr.0));
    }
    Ok(())
}

fn cmd_gen_bootstrap(
    out: &std::path::Path,
    network_gid: &str,
    valid_from: u64,
    valid_until: u64,
    peers: &[String],
) -> Result<(), DaemonError> {
    let n = prudent_mesh::daemon::provision::gen_bootstrap(
        out,
        network_gid,
        valid_from,
        valid_until,
        peers,
    )?;
    eprintln!(
        "prudent-meshd gen-bootstrap: wrote {} peer(s) to {}",
        n,
        out.display()
    );
    Ok(())
}

fn cmd_gen_stub_site_root(
    out: &std::path::Path,
    did: Option<&str>,
    seed_hex: Option<&str>,
) -> Result<(), DaemonError> {
    prudent_mesh::daemon::provision::gen_stub_site_root(out, did, seed_hex)?;
    eprintln!(
        "prudent-meshd gen-stub-site-root: wrote stub site root to {}",
        out.display()
    );
    Ok(())
}

fn cmd_check_config(config_path: &std::path::Path) -> Result<(), DaemonError> {
    let cfg = validate_config(config_path)?;
    eprintln!(
        "prudent-meshd check-config: ok ({} — listen {}, {} member VC(s), keys_dir {})",
        config_path.display(),
        cfg.listen,
        cfg.member_vc_paths.len(),
        cfg.keys_dir.display(),
    );
    Ok(())
}

#[cfg(all(unix, not(madsim)))]
fn cmd_stats(socket: &std::path::Path, query: &str) -> Result<(), DaemonError> {
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    let mut stream = UnixStream::connect(socket).map_err(|source| DaemonError::StatsClient {
        op: "connect",
        source,
    })?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(5))).ok();
    stream
        .write_all(query.as_bytes())
        .and_then(|_| stream.write_all(b"\n"))
        .map_err(|source| DaemonError::StatsClient {
            op: "write",
            source,
        })?;
    // Half-close write side so the server's read_line completes.
    stream
        .shutdown(std::net::Shutdown::Write)
        .map_err(|source| DaemonError::StatsClient {
            op: "shutdown",
            source,
        })?;
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .map_err(|source| DaemonError::StatsClient { op: "read", source })?;
    // Print to stdout — `stats` is a data-emitting subcommand, the
    // only one in the binary, hence the only legitimate stdout user
    // (ADR-0068 decision 6 rationale point 3).
    print!("{response}");
    Ok(())
}

#[cfg(not(all(unix, not(madsim))))]
fn cmd_stats(_socket: &std::path::Path, _query: &str) -> Result<(), DaemonError> {
    Err(DaemonError::UnsupportedPlatform(
        "prudent-meshd stats requires a unix target without --cfg madsim",
    ))
}
