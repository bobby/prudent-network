//! `prudent-meshd` — production daemon entry point. ADR-0068.
//!
//! clap-derive subcommands per ADR-0068 decision 2:
//!
//!   prudent-meshd run --config <path>
//!   prudent-meshd genkey --out-dir <path> [--force]
//!   prudent-meshd check-config <path>
//!   prudent-meshd stats [--socket <path>] <query>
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
    /// Run the daemon. Loads the config, derives the hybrid cert from
    /// the on-disk PEM keyset, binds the QUIC endpoint, exposes the
    /// stats UDS, and blocks until SIGTERM / SIGINT.
    Run {
        #[arg(long, value_name = "FILE")]
        config: PathBuf,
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

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
}

fn dispatch(cli: Cli) -> Result<(), DaemonError> {
    match cli.cmd {
        Cmd::Run { config } => cmd_run(&config),
        Cmd::Genkey { out_dir, force } => cmd_genkey(&out_dir, force),
        Cmd::CheckConfig { config } => cmd_check_config(&config),
        Cmd::Stats { socket, query } => cmd_stats(&socket, &query.join(" ")),
    }
}

#[cfg(all(unix, not(madsim)))]
fn cmd_run(config_path: &std::path::Path) -> Result<(), DaemonError> {
    let cfg = validate_config(config_path)?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(DaemonError::Signal)?;
    rt.block_on(run_daemon(cfg))
}

#[cfg(not(all(unix, not(madsim))))]
fn cmd_run(_config_path: &std::path::Path) -> Result<(), DaemonError> {
    Err(DaemonError::Signal(std::io::Error::other(
        "prudent-meshd run requires unix + non-madsim build",
    )))
}

fn cmd_genkey(out_dir: &std::path::Path, force: bool) -> Result<(), DaemonError> {
    if !force {
        let keys_present = ["ed25519.pem", "mldsa.pem", "x25519.pem", "mlkem.pem"]
            .iter()
            .any(|f| out_dir.join(f).exists());
        if keys_present {
            eprintln!(
                "prudent-meshd genkey: keyset present in {} — refusing without --force",
                out_dir.display()
            );
            return Err(DaemonError::Keyfile(
                prudent_mesh::daemon::KeyfileError::Io {
                    path: out_dir.to_path_buf(),
                    source: std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        "keyset already present (use --force to overwrite)",
                    ),
                },
            ));
        }
    }
    generate_keys(out_dir)?;
    eprintln!(
        "prudent-meshd genkey: wrote 4 PEM files to {}",
        out_dir.display()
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

    let mut stream = UnixStream::connect(socket).map_err(|e| {
        DaemonError::Signal(std::io::Error::other(format!(
            "connect {}: {e}",
            socket.display()
        )))
    })?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(5))).ok();
    stream
        .write_all(query.as_bytes())
        .and_then(|_| stream.write_all(b"\n"))
        .map_err(DaemonError::Signal)?;
    // Half-close write side so the server's read_line completes.
    stream
        .shutdown(std::net::Shutdown::Write)
        .map_err(DaemonError::Signal)?;
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .map_err(DaemonError::Signal)?;
    // Print to stdout — `stats` is a data-emitting subcommand, the
    // only one in the binary, hence the only legitimate stdout user
    // (ADR-0068 decision 6 rationale point 3).
    print!("{response}");
    Ok(())
}

#[cfg(not(all(unix, not(madsim))))]
fn cmd_stats(_socket: &std::path::Path, _query: &str) -> Result<(), DaemonError> {
    Err(DaemonError::Signal(std::io::Error::other(
        "prudent-meshd stats requires unix + non-madsim build",
    )))
}
