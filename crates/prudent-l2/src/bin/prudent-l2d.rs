//! `prudent-l2d` — the prudent-l2 data-plane daemon (ADR-0084).
//!
//! ```text
//! prudent-l2d run <config>
//! prudent-l2d check-config <config>
//! prudent-l2d export-pubkeys --keys-dir <dir> [--name <label>] [--distributor]
//! ```
//!
//! The L15 identity key files are the four PKCS#8 PEMs
//! `prudent-meshd generate-keys` emits (one identity, many planes), so
//! this daemon has no `genkey` of its own. `export-pubkeys` renders a
//! node's four public keys as a `[[peer]]` block for assembling a
//! `peers_file`. `run` opens the kernel TAPs and drives the full
//! seal/open datapath + control plane (see `daemon::run_daemon`).
//!
//! Logs to stderr via `tracing-subscriber` (`RUST_LOG`-controlled).

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "prudent-l2d",
    version,
    about = "prudent-l2 data-plane daemon (ADR-0084)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run the daemon against a config file.
    Run {
        /// Path to the TOML config.
        config: PathBuf,
    },
    /// Validate a config file + its referenced artifacts, then exit.
    CheckConfig {
        /// Path to the TOML config.
        config: PathBuf,
    },
    /// Print this node's four public keys as a `[[peer]]` TOML block for a
    /// `peers_file`. Run on each board, concatenate the blocks, and flag one
    /// node `--distributor`.
    ExportPubkeys {
        /// Directory holding the four PKCS#8 PEM key files (the L15 identity).
        #[arg(long)]
        keys_dir: PathBuf,
        /// Operator label for this peer (not load-bearing).
        #[arg(long, default_value = "node")]
        name: String,
        /// Flag this node as the group's epoch distributor (exactly one).
        #[arg(long)]
        distributor: bool,
    },
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    match cli.command {
        Command::CheckConfig { config } => match prudent_l2::daemon::check_config(&config) {
            Ok(cfg) => {
                println!(
                    "config OK: substrate={:?} distributor={} stats_socket={}",
                    cfg.substrate,
                    cfg.distributor,
                    cfg.stats_socket.display()
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("config INVALID: {e}");
                ExitCode::FAILURE
            }
        },
        Command::ExportPubkeys {
            keys_dir,
            name,
            distributor,
        } => match prudent_l2::daemon::export_pubkeys_block(&keys_dir, &name, distributor) {
            Ok(block) => {
                print!("{block}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("export-pubkeys failed: {e}");
                ExitCode::FAILURE
            }
        },
        Command::Run { config } => {
            let rt = match tokio::runtime::Runtime::new() {
                Ok(rt) => rt,
                Err(e) => {
                    eprintln!("failed to start tokio runtime: {e}");
                    return ExitCode::FAILURE;
                }
            };
            match rt.block_on(prudent_l2::daemon::run_daemon(&config)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("daemon exited with error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}
