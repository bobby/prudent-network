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

use crate::metrics::{FrameKind, MeshMetrics};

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
    // Best-effort unlink — ignore "not found" so first-boot still
    // works. Any other error surfaces via the subsequent bind() call.
    let _ = std::fs::remove_file(path);

    // Close the TOCTOU window: the kernel creates the socket inode at
    // bind() time with permissions `~umask & 0o666`. Force umask 0o177
    // briefly so the inode is created mode 0600 atomically. Without
    // this, the socket exists with default-umask perms (typically
    // mode 0755) between bind() and the explicit chmod, giving local
    // users a window to connect.
    //
    // process-global umask: only safe because no other thread in this
    // daemon is creating filesystem objects at this moment (the QUIC
    // endpoint was bound before this call; tokio workers are servicing
    // network IO, not file creation). Restored before the early-return
    // path of the `?` on `bind_result`.
    let restrictive = rustix::fs::Mode::from_bits_truncate(0o177);
    let prev_umask = rustix::process::umask(restrictive);
    let bind_result = UnixListener::bind(path);
    rustix::process::umask(prev_umask);
    let listener = bind_result.map_err(|e| StatsError::Bind {
        path: path.to_path_buf(),
        source: e,
    })?;

    // Belt-and-suspenders: defensively re-apply 0o600 in case some
    // exotic kernel / fs combination didn't honor the umask (e.g., a
    // network filesystem mounted with mode-overriding mount opts). This
    // is a no-op on the umask path that already produced 0o600.
    use std::os::unix::fs::PermissionsExt as _;
    let perms = std::fs::Permissions::from_mode(0o600);
    std::fs::set_permissions(path, perms).map_err(|e| StatsError::Chmod {
        path: path.to_path_buf(),
        source: e,
    })?;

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
        return COUNTER_NAMES.join("\n");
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

/// Hardcoded counter dispatch table. New counters need a
/// per-counter entry here. Single source of truth for both `list`
/// and `get`.
fn lookup(name: &str, m: &MeshMetrics) -> Option<u64> {
    Some(match name {
        // Election
        "root_elections_initiated_total" => m.root_elections_initiated_total(),
        "root_announcements_accepted_total" => m.root_announcements_accepted_total(),
        "root_grinding_alerts_total" => m.root_grinding_alerts_total(),
        // Peer table
        "peer_table_inserted_total" => m.peer_table_inserted_total(),
        "peer_table_refreshed_total" => m.peer_table_refreshed_total(),
        "peer_table_full_refused_total" => m.peer_table_full_refused_total(),
        "peer_table_stale_pruned_total" => m.peer_table_stale_pruned_total(),
        "direct_peer_cap_dropped_total" => m.direct_peer_cap_dropped_total(),
        // Forwarding
        "forwarding_local_total" => m.forwarding_local_total(),
        "forwarding_forward_total" => m.forwarding_forward_total(),
        "forwarding_drop_total" => m.forwarding_drop_total(),
        "forwarding_snake_fallback_total" => m.forwarding_snake_fallback_total(),
        // AEM
        "aem_ticks_elapsed_total" => m.aem_ticks_elapsed_total(),
        "aem_peer_demerited_total" => m.aem_peer_demerited_total(),
        "aem_peer_disconnected_total" => m.aem_peer_disconnected_total(),
        "aem_disconnect_close_failed_total" => m.aem_disconnect_close_failed_total(),
        // QUIC
        "quic_handshakes_succeeded_total" => m.quic_handshakes_succeeded_total(),
        "quic_handshakes_failed_total" => m.quic_handshakes_failed_total(),
        "quic_datagram_send_failed_total" => m.quic_datagram_send_failed_total(),
        "quic_stream_send_failed_total" => m.quic_stream_send_failed_total(),
        // Inter-peer frames (per FrameKind)
        "inter_peer_frame_root_announcement_received_total" => {
            m.inter_peer_frame_received_total(FrameKind::RootAnnouncement)
        }
        "inter_peer_frame_root_announcement_sent_total" => {
            m.inter_peer_frame_sent_total(FrameKind::RootAnnouncement)
        }
        "inter_peer_frame_peer_advertisement_received_total" => {
            m.inter_peer_frame_received_total(FrameKind::PeerAdvertisement)
        }
        "inter_peer_frame_peer_advertisement_sent_total" => {
            m.inter_peer_frame_sent_total(FrameKind::PeerAdvertisement)
        }
        "inter_peer_frame_aem_pinsketch_received_total" => {
            m.inter_peer_frame_received_total(FrameKind::AemPinSketch)
        }
        "inter_peer_frame_aem_pinsketch_sent_total" => {
            m.inter_peer_frame_sent_total(FrameKind::AemPinSketch)
        }
        "inter_peer_frame_aem_negentropy_received_total" => {
            m.inter_peer_frame_received_total(FrameKind::AemNegentropy)
        }
        "inter_peer_frame_aem_negentropy_sent_total" => {
            m.inter_peer_frame_sent_total(FrameKind::AemNegentropy)
        }
        "inter_peer_frame_group_unhandled_total" => {
            m.inter_peer_frame_group_unhandled_total()
        }
        "inter_peer_frame_decode_failed_total" => m.inter_peer_frame_decode_failed_total(),
        "inter_peer_frame_unknown_tag_total" => m.inter_peer_frame_unknown_tag_total(),
        // Election + AEM internals
        "ticks_elapsed_total" => m.ticks_elapsed_total(),
        "ticks_rejected_total" => m.ticks_rejected_total(),
        "peer_advertisements_emitted_total" => m.peer_advertisements_emitted_total(),
        "peer_advertisements_accepted_total" => m.peer_advertisements_accepted_total(),
        // Internet gateway (ADR-0077). Exposed on the stats UDS so an
        // operator can confirm gateway selection / egress / hot-reload from
        // the box (GitHub #19 — these were format-only before).
        "gateway_advertised_total" => m.gateway_advertised_total(),
        "gateway_selected_total" => m.gateway_selected_total(),
        "gateway_egress_total" => m.gateway_egress_total(),
        "gateway_no_gateway_known_drop_total" => m.gateway_no_gateway_known_drop_total(),
        "mesh_no_route_drop_total" => m.mesh_no_route_drop_total(),
        "hop_limit_exceeded_total" => m.hop_limit_exceeded_total(),
        "gateway_claim_unauthorized_total" => m.gateway_claim_unauthorized_total(),
        "gateway_reload_applied_total" => m.gateway_reload_applied_total(),
        // Daemon production runtime (3-D.3a, ADR-0069 §9).
        "production_accept_loop_iterations_total" => m.production_accept_loop_iterations_total(),
        "production_peer_connected_total" => m.production_peer_connected_total(),
        "production_peer_disconnected_total" => m.production_peer_disconnected_total(),
        "production_bootstrap_connect_attempts_total" => {
            m.production_bootstrap_connect_attempts_total()
        }
        "production_bootstrap_connect_failures_total" => {
            m.production_bootstrap_connect_failures_total()
        }
        "production_bootstrap_discovered_total" => m.production_bootstrap_discovered_total(),
        "production_vc_negotiation_peer_rejected_total" => {
            m.production_vc_negotiation_peer_rejected_total()
        }
        "production_vc_negotiation_peer_vc_invalid_total" => {
            m.production_vc_negotiation_peer_vc_invalid_total()
        }
        "production_vc_negotiation_stream_failed_total" => {
            m.production_vc_negotiation_stream_failed_total()
        }
        "production_vc_negotiation_codec_failed_total" => {
            m.production_vc_negotiation_codec_failed_total()
        }
        "production_vc_negotiation_timeout_total" => m.production_vc_negotiation_timeout_total(),
        "production_vc_negotiation_connection_closed_total" => {
            m.production_vc_negotiation_connection_closed_total()
        }
        "production_envelope_encode_failed_total" => m.production_envelope_encode_failed_total(),
        "production_nonce_mint_rng_failures_total" => m.production_nonce_mint_rng_failures_total(),
        "production_runner_mailbox_full_total" => m.production_runner_mailbox_full_total(),
        "production_peer_down_send_failed_total" => m.production_peer_down_send_failed_total(),
        _ => return None,
    })
}

/// Counter names recognised by [`lookup`]. Source of truth for the
/// `list` response. Keep in sync with the `lookup` match arms — a
/// future test pins both at the same length so they don't drift.
const COUNTER_NAMES: &[&str] = &[
    "root_elections_initiated_total",
    "root_announcements_accepted_total",
    "root_grinding_alerts_total",
    "peer_table_inserted_total",
    "peer_table_refreshed_total",
    "peer_table_full_refused_total",
    "peer_table_stale_pruned_total",
    "direct_peer_cap_dropped_total",
    "forwarding_local_total",
    "forwarding_forward_total",
    "forwarding_drop_total",
    "forwarding_snake_fallback_total",
    "aem_ticks_elapsed_total",
    "aem_peer_demerited_total",
    "aem_peer_disconnected_total",
    "aem_disconnect_close_failed_total",
    "quic_handshakes_succeeded_total",
    "quic_handshakes_failed_total",
    "quic_datagram_send_failed_total",
    "quic_stream_send_failed_total",
    "inter_peer_frame_root_announcement_received_total",
    "inter_peer_frame_root_announcement_sent_total",
    "inter_peer_frame_peer_advertisement_received_total",
    "inter_peer_frame_peer_advertisement_sent_total",
    "inter_peer_frame_aem_pinsketch_received_total",
    "inter_peer_frame_aem_pinsketch_sent_total",
    "inter_peer_frame_aem_negentropy_received_total",
    "inter_peer_frame_aem_negentropy_sent_total",
    "inter_peer_frame_decode_failed_total",
    "inter_peer_frame_unknown_tag_total",
    "ticks_elapsed_total",
    "ticks_rejected_total",
    "peer_advertisements_emitted_total",
    "peer_advertisements_accepted_total",
    // Internet gateway (ADR-0077) — see lookup() (GitHub #19).
    "gateway_advertised_total",
    "gateway_selected_total",
    "gateway_egress_total",
    "gateway_no_gateway_known_drop_total",
    "mesh_no_route_drop_total",
    "hop_limit_exceeded_total",
    "gateway_claim_unauthorized_total",
    "gateway_reload_applied_total",
    // Daemon production runtime (3-D.3a, ADR-0069 §9).
    "production_accept_loop_iterations_total",
    "production_peer_connected_total",
    "production_peer_disconnected_total",
    "production_bootstrap_connect_attempts_total",
    "production_bootstrap_connect_failures_total",
    "production_bootstrap_discovered_total",
    "production_vc_negotiation_peer_rejected_total",
    "production_vc_negotiation_peer_vc_invalid_total",
    "production_vc_negotiation_stream_failed_total",
    "production_vc_negotiation_codec_failed_total",
    "production_vc_negotiation_timeout_total",
    "production_vc_negotiation_connection_closed_total",
    "production_envelope_encode_failed_total",
    "production_nonce_mint_rng_failures_total",
    "production_runner_mailbox_full_total",
    "production_peer_down_send_failed_total",
];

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
            COUNTER_NAMES.len(),
            "list response should mirror COUNTER_NAMES length"
        );
        for name in COUNTER_NAMES {
            assert!(
                lines.contains(name),
                "list missing expected counter {name:?}"
            );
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

    /// Pin every counter in `COUNTER_NAMES` against `lookup` — protects
    /// against `list` claiming a name that `get` doesn't know.
    #[test]
    fn lookup_recognises_every_name_in_list() {
        let m = MeshMetrics::new();
        for name in COUNTER_NAMES {
            assert!(
                lookup(name, &m).is_some(),
                "COUNTER_NAMES entry {name:?} not handled by lookup()"
            );
        }
    }

    /// End-to-end: spawn the real listener over a tempdir socket, send
    /// `list` / `get <known>` / `get <unknown>` over an actual
    /// `UnixStream`, and check responses + the socket file's mode bits.
    /// Exercises `spawn_stats_listener` + `handle_connection` +
    /// the umask path, which the dispatch-only tests skip.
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

        // Socket file mode must be 0o600 — closes the bind/chmod TOCTOU
        // window the umask manipulation was added to fix.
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
        assert_eq!(lines.len(), COUNTER_NAMES.len());
        assert!(lines.contains(&"aem_ticks_elapsed_total"));

        let val = query(&socket_path, "get aem_ticks_elapsed_total").await;
        assert_eq!(val.trim_end_matches('\n'), "0");

        let err = query(&socket_path, "get definitely_not_a_counter").await;
        assert!(err.starts_with("err: unknown counter"), "got {err:?}");

        handle.abort();
        let _ = std::fs::remove_file(&socket_path);
    }
}
