//! Local-UDS stats query surface (ADR-0068 decision 6).
//!
//! One UDS socket per running daemon. Each accepted connection is a
//! single line-based exchange — client writes one request line, the
//! server writes one response line, both sides close. No HTTP, no
//! TLS, no JSON. The socket file's filesystem permissions are the
//! access control (`mode 0600` on the socket itself).
//!
//! Supported queries (v1):
//!
//! - `list` — enumerates the counter names this build exposes,
//!   newline-separated.
//! - `get <name>` — returns the counter's current u64 value as a
//!   decimal string, or `err: unknown counter\n` if the name is not
//!   in the table.
//!
//! v1 deliberately doesn't paginate, doesn't return JSON, and
//! doesn't authenticate beyond filesystem permissions. A future
//! Prometheus exporter can wrap this surface without daemon
//! changes.
//!
//! Linux/macOS only — `tokio::net::UnixListener` doesn't exist on
//! Windows. The daemon binary itself is gated on Unix targets via
//! the same constraint, so the cfg-gate here mirrors that.

#![cfg(all(unix, not(madsim)))]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::task::JoinHandle;

use crate::metrics::MeshMetrics;

/// L7 cap on a single request line. Hard ceiling above the longest
/// supported query (`get <longest-counter-name>`); rejects anything
/// larger before allocating.
const MAX_REQUEST_BYTES: usize = 256;

#[derive(Debug, thiserror::Error)]
pub enum StatsError {
    #[error("UDS bind at {path}: {source}")]
    Bind {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("UDS chmod at {path}: {source}")]
    Chmod {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("UDS publish (rename) to {path}: {source}")]
    Publish {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// Spawn the stats UDS listener. Returns a `JoinHandle` so the
/// caller (`run_daemon`) can abort it on shutdown.
///
/// Removes any pre-existing socket at `path` before binding —
/// otherwise `bind` would fail with EADDRINUSE on a daemon
/// restart. The socket file is created `mode 0600` so non-owner
/// processes cannot connect.
pub fn spawn_stats_listener(
    path: &Path,
    metrics: Arc<MeshMetrics>,
) -> Result<JoinHandle<()>, StatsError> {
    // Best-effort unlink of a stale socket at the advertised path —
    // ignore "not found" so first-boot still works. Any other error
    // surfaces via the rename() below.
    let _ = std::fs::remove_file(path);

    // Create the socket born mode 0600 at the advertised `path` WITHOUT a
    // process-global umask. The kernel sets a socket inode's mode to
    // `~umask & 0o666` at bind() time, so the natural way to make it
    // born-0600 (closing the bind→chmod TOCTOU window) is to force umask
    // 0o177 around bind(). But umask is process-GLOBAL: any other thread
    // creating a filesystem object during that window inherits the mask —
    // e.g. a concurrent `tempfile::tempdir()` is born without its
    // owner-execute bit and becomes untraversable/unwritable. That is
    // benign in the production daemon (single-threaded at startup, no
    // concurrent file creation) but races the multi-threaded test harness
    // (#26), where it non-deterministically fails unrelated tests.
    //
    // Instead, publish atomically: bind at a sibling temp path, restrict
    // THAT inode to 0600, then `rename` it onto `path`. rename is atomic
    // within the directory, so a client connecting to the advertised
    // `path` only ever observes an already-0600 inode — the same "no
    // window at the advertised path" property the umask gave, with no
    // global side effect. (Residual: the non-advertised temp path is
    // mode-loose for the microseconds between its bind() and chmod; the
    // advertised name that clients actually connect to never is.)
    use std::os::unix::fs::PermissionsExt as _;
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(".tmp");
    let tmp_path = PathBuf::from(tmp_os);
    // A temp socket may linger from a previously-crashed bind; clear it so
    // our bind() below does not hit EADDRINUSE.
    let _ = std::fs::remove_file(&tmp_path);

    let listener = UnixListener::bind(&tmp_path).map_err(|e| StatsError::Bind {
        path: tmp_path.clone(),
        source: e,
    })?;
    // Restrict the inode before it is published under the advertised name.
    if let Err(e) = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600)) {
        // Don't leave a mode-loose socket lying around on the failure path.
        let _ = std::fs::remove_file(&tmp_path);
        return Err(StatsError::Chmod {
            path: tmp_path,
            source: e,
        });
    }
    // Atomic publish: the advertised path appears already at mode 0600.
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(StatsError::Publish {
            path: path.to_path_buf(),
            source: e,
        });
    }

    let path_for_log = path.to_path_buf();
    let handle = tokio::spawn(async move {
        tracing::info!(socket = %path_for_log.display(), "stats UDS listening");
        loop {
            match listener.accept().await {
                Ok((stream, _addr)) => {
                    let m = Arc::clone(&metrics);
                    tokio::spawn(async move {
                        if let Err(err) = handle_connection(stream, m).await {
                            tracing::warn!(error = %err, "stats UDS connection error");
                        }
                    });
                }
                Err(err) => {
                    // L11: visible failure. Continue the accept loop —
                    // a transient EMFILE shouldn't take down the daemon.
                    tracing::warn!(error = %err, "stats UDS accept failed; continuing");
                }
            }
        }
    });
    Ok(handle)
}

/// Handle one client connection: read one capped request line,
/// dispatch, write one response line, drop the stream.
async fn handle_connection(stream: UnixStream, metrics: Arc<MeshMetrics>) -> std::io::Result<()> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half).take(MAX_REQUEST_BYTES as u64 + 1);
    let mut line = String::new();
    let n = reader.read_line(&mut line).await?;
    if n > MAX_REQUEST_BYTES {
        write_half.write_all(b"err: request too large\n").await.ok();
        return Ok(());
    }
    let response = dispatch(line.trim_end_matches(['\n', '\r']), &metrics);
    write_half.write_all(response.as_bytes()).await?;
    write_half.write_all(b"\n").await?;
    Ok(())
}

/// Map a request line to a response string (no trailing newline —
/// the caller appends one).
pub(crate) fn dispatch(line: &str, metrics: &MeshMetrics) -> String {
    if line == "list" {
        return counter_names(metrics).join("\n");
    }
    if let Some(name) = line.strip_prefix("get ") {
        match lookup(name, metrics) {
            Some(value) => value.to_string(),
            None => format!("err: unknown counter {name:?}"),
        }
    } else if line.is_empty() {
        "err: empty request".to_string()
    } else {
        format!("err: unknown command {line:?} (try 'list' or 'get <name>')")
    }
}

/// The metric prefix for the internal render the UDS queries resolve
/// against. Any prefix works (it is stripped back off before matching);
/// using the production scrape prefix keeps debug output recognisable.
const RENDER_PREFIX: &str = "prudent_mesh";

/// Resolve `get <name>` against the SAME Prometheus render the scrape
/// endpoint serves ([`crate::metrics::render`]), so the UDS surface can
/// never drift from the metrics registry again. This used to be a
/// hand-maintained dispatch table, and it drifted TWICE: GitHub #19
/// added the ADR-0077 gateway counters after they shipped format-only,
/// and then the M3.4 group + M5 federation counters repeated the miss
/// (caught live on the bench: `get federation_advertised_total` →
/// "unknown counter" on a daemon that was advertising). Deriving both
/// `get` and `list` from the render makes the drift structurally
/// impossible: a counter exists on the UDS exactly when it renders.
///
/// Cost: one in-memory render (~10 KB) per query — irrelevant for a
/// human/scripted diagnostic surface.
fn lookup(name: &str, m: &MeshMetrics) -> Option<u64> {
    // Value lines are `<prefix>_<name> <value>`; HELP/TYPE lines start
    // with '#'. The trailing space in the needle makes the match
    // exact-name, so a name that is a prefix of another cannot collide.
    let body = crate::metrics::render(m, RENDER_PREFIX);
    let needle = format!("{RENDER_PREFIX}_{name} ");
    body.lines()
        .find(|l| !l.starts_with('#') && l.starts_with(needle.as_str()))
        .and_then(|l| l.rsplit(' ').next())
        .and_then(|v| v.parse::<u64>().ok())
}

/// Every name `get` resolves, derived from the same render as
/// [`lookup`] (see there for why this is not a hand-maintained list).
fn counter_names(m: &MeshMetrics) -> Vec<String> {
    let body = crate::metrics::render(m, RENDER_PREFIX);
    let strip = format!("{RENDER_PREFIX}_");
    body.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .filter_map(|l| l.split(' ').next())
        .filter_map(|n| n.strip_prefix(strip.as_str()))
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatch_list_returns_all_names() {
        let m = MeshMetrics::new();
        let response = dispatch("list", &m);
        let lines: Vec<&str> = response.lines().collect();
        assert_eq!(
            lines.len(),
            counter_names(&m).len(),
            "list response should mirror the render-derived name set"
        );
        // Anti-drift pins: one name per era that the old hand-maintained
        // table missed or nearly missed — the 3-D.3a production counters,
        // the ADR-0077 gateway set (GitHub #19), the M3.4 group set, and
        // the M5 federation set (both caught missing on the bench).
        for name in [
            "production_peer_connected_total",
            "production_bootstrap_discovered_total",
            "gateway_egress_total",
            "group_joined_total",
            "federation_advertised_total",
            "ula_no_route_drop_total",
            // ADR-0083 cadence-decoupling counters.
            "peer_advertisements_expedited_total",
            "peer_advertisement_expedited_rate_limited_total",
            "root_announcements_replayed_total",
            "root_announcement_replay_skipped_no_cache_total",
            "root_announcement_replay_skipped_stale_total",
        ] {
            assert!(lines.contains(&name), "list missing {name:?}");
        }
    }

    #[test]
    fn dispatch_get_known_counter_returns_zero_initially() {
        let m = MeshMetrics::new();
        let response = dispatch("get aem_ticks_elapsed_total", &m);
        assert_eq!(response, "0");
    }

    #[test]
    fn dispatch_get_unknown_counter_returns_err() {
        let m = MeshMetrics::new();
        let response = dispatch("get nope_not_real", &m);
        assert!(
            response.starts_with("err: unknown counter"),
            "got {response:?}"
        );
    }

    #[test]
    fn dispatch_empty_returns_err() {
        let m = MeshMetrics::new();
        assert_eq!(dispatch("", &m), "err: empty request");
    }

    #[test]
    fn dispatch_unknown_command_returns_err() {
        let m = MeshMetrics::new();
        let r = dispatch("delete all the things", &m);
        assert!(r.starts_with("err: unknown command"), "got {r:?}");
    }

    /// The no-drift invariant, both directions: every name `list`
    /// claims must resolve via `get`, and the set must equal the full
    /// render (every emitted metric is UDS-queryable). With both sides
    /// derived from the same render this is near-tautological — which
    /// is the point; it fails only if the derivation logic itself
    /// breaks (e.g. a render format change).
    #[test]
    fn every_listed_name_resolves_and_matches_the_render() {
        let m = MeshMetrics::new();
        let names = counter_names(&m);
        assert!(
            names.len() > 80,
            "suspiciously few counters ({}) — render parse broken?",
            names.len()
        );
        for name in &names {
            assert!(
                lookup(name, &m).is_some(),
                "list entry {name:?} not resolvable by lookup()"
            );
        }
        // A counter increment is visible through the UDS path.
        m.inc_federation_egress();
        assert_eq!(lookup("federation_egress_total", &m), Some(1));
    }

    /// End-to-end: spawn the real listener over a tempdir socket, send
    /// `list` / `get <known>` / `get <unknown>` over an actual
    /// `UnixStream`, and check responses + the socket file's mode bits.
    /// Exercises `spawn_stats_listener` + `handle_connection` +
    /// the atomic-rename publish path, which the dispatch-only tests skip.
    #[tokio::test(flavor = "current_thread")]
    async fn listener_round_trips_list_get_and_enforces_0600() {
        use std::os::unix::fs::PermissionsExt as _;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixStream;

        let dir = tempfile::tempdir().expect("tempdir");
        let socket_path = dir.path().join("stats.sock");
        let metrics = Arc::new(MeshMetrics::new());

        let handle =
            spawn_stats_listener(&socket_path, Arc::clone(&metrics)).expect("spawn listener");

        // Socket file mode must be 0o600 — the advertised path is published
        // via atomic rename of an already-chmod'd inode, so it is never
        // observable at a looser mode (closes the bind/chmod TOCTOU window).
        let mode = std::fs::metadata(&socket_path)
            .expect("socket metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "stats socket mode {mode:o} != 0600");

        async fn query(path: &std::path::Path, req: &str) -> String {
            let mut stream = UnixStream::connect(path).await.expect("connect");
            stream.write_all(req.as_bytes()).await.expect("write req");
            stream.write_all(b"\n").await.expect("write nl");
            stream
                .shutdown()
                .await
                .expect("half-close write so server's read_line returns");
            let mut buf = String::new();
            stream.read_to_string(&mut buf).await.expect("read");
            buf
        }

        let list = query(&socket_path, "list").await;
        let lines: Vec<&str> = list.lines().collect();
        assert_eq!(lines.len(), counter_names(&metrics).len());
        assert!(lines.contains(&"aem_ticks_elapsed_total"));

        let val = query(&socket_path, "get aem_ticks_elapsed_total").await;
        assert_eq!(val.trim_end_matches('\n'), "0");

        let err = query(&socket_path, "get definitely_not_a_counter").await;
        assert!(err.starts_with("err: unknown counter"), "got {err:?}");

        handle.abort();
        let _ = std::fs::remove_file(&socket_path);
    }
}
