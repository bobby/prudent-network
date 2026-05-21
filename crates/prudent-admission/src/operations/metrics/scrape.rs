//! HTTP `/metrics` scrape server (Phase 1D.5 / ADR-0036).
//!
//! A minimal HTTP/1.1 endpoint serving Prometheus-compatible
//! text-format payloads on `GET /metrics`. Built directly on
//! `tokio::net::TcpListener` — no `hyper` / `axum` / `warp`
//! dependency for a single endpoint serving a single response shape.
//!
//! # Surface
//!
//! - [`MetricsServer::bind`] — bind to a `SocketAddr` (typically
//!   `127.0.0.1:9090` per the Prometheus default).
//! - [`MetricsServer::local_addr`] — read the bound address (useful
//!   when binding to port 0 in tests).
//! - [`MetricsServer::serve_forever`] — `async`, returns `!`. Run
//!   under `tokio::spawn` from the daemon entry-point; cancel by
//!   aborting the task.
//!
//! # Trust + auth model
//!
//! No auth, no TLS. Bind to `127.0.0.1` or an operator-managed
//! private network address; expose externally via the operator's
//! existing reverse-proxy + cert / mTLS stack. The Prometheus
//! community standard is "bind locally, scrape from a privileged
//! collector" — this server matches that pattern.
//!
//! # Per-connection L7 bounds
//!
//! - [`MAX_REQUEST_BYTES`] — 8 KiB cap on the inbound request bytes
//!   read before parsing. Defends against a client that opens a
//!   socket and never sends `\r\n\r\n` from consuming unbounded
//!   memory.
//! - [`REQUEST_TIMEOUT_MS`] — 5 s read timeout. Connections that
//!   stall mid-request are dropped.
//! - [`RESPONSE_TIMEOUT_MS`] — 5 s write timeout. Slow-reader clients
//!   that read the response body at <1 byte/sec can't pin a
//!   per-connection task indefinitely.
//! - Any path other than `/metrics` is rejected with `404 Not
//!   Found`; any verb other than `GET` is rejected with `405 Method
//!   Not Allowed`. Both responses close the connection. Query
//!   strings (`/metrics?collect[]=foo`) are stripped before path
//!   comparison so standard Prometheus selectors still match.
//!
//! # Self-instrumentation
//!
//! Infrastructure-level failures (request read timeout, oversized
//! request, response write timeout / I/O error, `accept()` error)
//! bump [`MetricsRegistry::inc_scrape_error`]. Valid-but-rejected
//! requests (404 / 405) are NOT counted — those are normal HTTP
//! semantics, not pipeline failures. Operators alert on rate-of-
//! change of `prudent_metrics_scrape_errors_total`.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use super::format::render;
use super::registry::MetricsRegistry;

/// Max bytes read per connection before parsing the request line.
/// 8 KiB is generous for any well-formed scrape request and defends
/// against a stuck client (L7).
pub const MAX_REQUEST_BYTES: usize = 8 * 1024;

/// Per-connection read timeout (ms). Stalled connections are
/// dropped without consuming server cycles.
pub const REQUEST_TIMEOUT_MS: u64 = 5_000;

/// Per-connection write timeout (ms). Bounds `write_all` + shutdown
/// so a slow-reader client can't pin a server task indefinitely.
pub const RESPONSE_TIMEOUT_MS: u64 = 5_000;

/// Backoff (ms) applied between repeated `accept()` errors. Under
/// genuine FD exhaustion or OS-limit conditions the next `accept()`
/// fails immediately; a real sleep prevents a tight error loop.
pub const ACCEPT_BACKOFF_MS: u64 = 100;

/// HTTP server exposing `GET /metrics` against a shared
/// [`MetricsRegistry`].
pub struct MetricsServer {
    listener: TcpListener,
    registry: Arc<MetricsRegistry>,
}

impl MetricsServer {
    /// Bind to `addr` and prepare for `serve_forever`. Use
    /// `0.0.0.0:9090` for a public bind, `127.0.0.1:9090` for a
    /// localhost bind (operator-managed scrape), or `127.0.0.1:0`
    /// in tests to let the OS pick a port.
    pub async fn bind(addr: SocketAddr, registry: Arc<MetricsRegistry>) -> io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        Ok(Self { listener, registry })
    }

    /// Read the bound socket address. Useful in tests that bind to
    /// port 0 to let the OS pick an ephemeral port.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Run the accept loop forever. Each accepted connection is
    /// `tokio::spawn`'d so the accept loop stays hot. Aborts on
    /// task cancellation.
    ///
    /// Infrastructure failures (per-connection I/O timeout / write
    /// error / oversized request, `accept()` error) bump
    /// [`MetricsRegistry::inc_scrape_error`]; 4xx outcomes from a
    /// well-formed-but-wrong request do not (those are normal HTTP
    /// semantics). See module docs §"Self-instrumentation".
    pub async fn serve_forever(self) -> ! {
        loop {
            match self.listener.accept().await {
                Ok((stream, _peer)) => {
                    let registry = self.registry.clone();
                    tokio::spawn(async move {
                        if handle_connection(stream, registry.clone()).await.is_err() {
                            registry.inc_scrape_error();
                        }
                    });
                }
                Err(_) => {
                    // accept() errors are rare in practice (FD
                    // exhaustion, OS limits). Bump the error counter
                    // so operators see the condition, then sleep
                    // briefly — yield_now alone wouldn't add real
                    // delay and would burn CPU under a persistent
                    // failure.
                    self.registry.inc_scrape_error();
                    tokio::time::sleep(Duration::from_millis(ACCEPT_BACKOFF_MS)).await;
                }
            }
        }
    }
}

/// Handle one accepted connection.
///
/// Returns `Err` on **infrastructure** failure (request read timeout,
/// oversized request, response write timeout / I/O error) — the
/// caller (`serve_forever`) bumps `scrape_errors_total` on `Err`.
/// Returns `Ok(())` on every well-formed response, including 4xx
/// outcomes — those are normal HTTP semantics, not pipeline failures.
async fn handle_connection(
    mut stream: TcpStream,
    registry: Arc<MetricsRegistry>,
) -> io::Result<()> {
    // Read until headers complete (\r\n\r\n) or cap / timeout fire.
    let mut buf: Vec<u8> = Vec::with_capacity(512);
    let read_fut = async {
        let mut tmp = [0u8; 1024];
        loop {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.len() > MAX_REQUEST_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "request too large",
                ));
            }
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        Ok::<_, io::Error>(())
    };
    match timeout(Duration::from_millis(REQUEST_TIMEOUT_MS), read_fut).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(e),
        Err(_elapsed) => {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "request read timed out",
            ));
        }
    }

    // Parse just the request line: `METHOD SP PATH SP HTTP/x.y`.
    // A malformed request line is a client-side error; respond 400
    // and return Ok — the response itself is successful.
    let req = match parse_request_line(&buf) {
        Some(r) => r,
        None => {
            return write_response(
                &mut stream,
                "400 Bad Request",
                "text/plain; charset=utf-8",
                "bad request\n",
            )
            .await;
        }
    };
    if req.method != "GET" {
        return write_response(
            &mut stream,
            "405 Method Not Allowed",
            "text/plain; charset=utf-8",
            "method not allowed\n",
        )
        .await;
    }
    // Strip query string before path comparison — standard Prometheus
    // scrapers may append `?collect[]=foo` selectors.
    let path = match req.path.split_once('?') {
        Some((p, _)) => p,
        None => req.path,
    };
    if path != "/metrics" {
        return write_response(
            &mut stream,
            "404 Not Found",
            "text/plain; charset=utf-8",
            "not found\n",
        )
        .await;
    }

    let body = render(&registry);
    write_response(
        &mut stream,
        "200 OK",
        "text/plain; version=0.0.4; charset=utf-8",
        &body,
    )
    .await
}

#[derive(Debug)]
struct RequestLine<'a> {
    method: &'a str,
    path: &'a str,
}

fn parse_request_line(buf: &[u8]) -> Option<RequestLine<'_>> {
    // Find end of request line.
    let line_end = buf.windows(2).position(|w| w == b"\r\n")?;
    let line = core::str::from_utf8(&buf[..line_end]).ok()?;
    let mut tokens = line.splitn(3, ' ');
    let method = tokens.next()?;
    let path = tokens.next()?;
    // We don't validate the HTTP version token; some clients ship
    // `HTTP/1.0` or omit it entirely. Accept anything with the
    // METHOD + PATH structure.
    Some(RequestLine { method, path })
}

async fn write_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &str,
) -> io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {len}\r\n\
         Connection: close\r\n\
         \r\n\
         {body}",
        len = body.len(),
    );
    // Bound the write side — a slow-reader client at <1 byte/sec
    // cannot pin the per-connection task indefinitely (L7).
    let write_fut = async {
        stream.write_all(resp.as_bytes()).await?;
        stream.shutdown().await?;
        Ok::<(), io::Error>(())
    };
    match timeout(Duration::from_millis(RESPONSE_TIMEOUT_MS), write_fut).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(e),
        Err(_elapsed) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "response write timed out",
        )),
    }
}

// Scrape tests exercise real `tokio::net::TcpListener` / `TcpStream`
// loopback connections, which madsim-tokio doesn't model. Gate the
// tests off under the madsim lane — the registry + format modules
// (which the scrape body ultimately renders) are fully covered under
// both lanes, and the scrape server itself is intrinsically a real-
// network artifact (it serves an operator's Prometheus scraper).
#[cfg(all(test, not(madsim)))]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    /// Bind to localhost:0 (OS picks port), spawn `serve_forever`,
    /// return the bound address.
    async fn spawn_server(registry: Arc<MetricsRegistry>) -> SocketAddr {
        let server = MetricsServer::bind(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            registry,
        )
        .await
        .expect("bind");
        let addr = server.local_addr().expect("local_addr");
        tokio::spawn(server.serve_forever());
        addr
    }

    async fn raw_get(addr: SocketAddr, path: &str) -> (String, String) {
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.expect("write req");
        stream.shutdown().await.ok();
        let mut buf = String::new();
        AsyncReadExt::read_to_string(&mut stream, &mut buf)
            .await
            .expect("read resp");
        // Split status line + headers from body.
        let split = buf.find("\r\n\r\n").expect("response delimiter");
        let head = buf[..split].to_string();
        let body = buf[split + 4..].to_string();
        (head, body)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn get_metrics_returns_rendered_registry() {
        let registry = Arc::new(MetricsRegistry::new());
        registry.inc_vc_issuance();
        registry.inc_vc_issuance();
        registry.inc_partition_event();
        let addr = spawn_server(registry.clone()).await;

        let (head, body) = raw_get(addr, "/metrics").await;
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "status: {head}");
        assert!(
            head.contains("Content-Type: text/plain; version=0.0.4"),
            "content-type: {head}"
        );
        assert_eq!(body, render(&registry));
        assert!(body.contains("prudent_vc_issuance_total 2\n"));
        assert!(body.contains("prudent_partition_events_total 1\n"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn get_unknown_path_returns_404() {
        let addr = spawn_server(Arc::new(MetricsRegistry::new())).await;
        let (head, _) = raw_get(addr, "/healthz").await;
        assert!(head.starts_with("HTTP/1.1 404 Not Found\r\n"), "got {head}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn non_get_method_returns_405() {
        let addr = spawn_server(Arc::new(MetricsRegistry::new())).await;
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        stream
            .write_all(b"POST /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .expect("write");
        stream.shutdown().await.ok();
        let mut buf = String::new();
        AsyncReadExt::read_to_string(&mut stream, &mut buf)
            .await
            .expect("read");
        assert!(
            buf.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
            "got {buf}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn oversized_request_drops_connection_without_response() {
        let registry = Arc::new(MetricsRegistry::new());
        let addr = spawn_server(registry.clone()).await;
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        // 16 KiB header value — exceeds MAX_REQUEST_BYTES (8 KiB).
        // Send WITHOUT the \r\n\r\n terminator so the server's
        // header-end detection never fires and the byte cap is the
        // bound that closes the read.
        let payload = format!(
            "GET /metrics HTTP/1.1\r\nHost: localhost\r\nX-Big: {}",
            "A".repeat(16 * 1024),
        );
        stream.write_all(payload.as_bytes()).await.expect("write");
        stream.shutdown().await.ok();
        let mut buf = String::new();
        // Server closes without responding when the byte cap fires.
        let _ = AsyncReadExt::read_to_string(&mut stream, &mut buf).await;
        // Empty body OR a 400 — both acceptable. The important
        // assertion is that we don't echo metrics data back.
        assert!(
            !buf.contains("prudent_vc_issuance_total"),
            "metrics leaked on oversized request: {buf}"
        );
        // Allow the spawned per-connection task time to bump the
        // counter after the byte-cap error returns.
        for _ in 0..50 {
            if registry.scrape_errors_total() > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            registry.scrape_errors_total() >= 1,
            "scrape_errors_total should bump on oversized request"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn query_string_path_still_returns_metrics() {
        // Standard Prometheus scrapers may append `?collect[]=foo`
        // selectors; the server must strip the query string before
        // path comparison.
        let registry = Arc::new(MetricsRegistry::new());
        registry.inc_vc_issuance();
        let addr = spawn_server(registry.clone()).await;

        let (head, body) = raw_get(addr, "/metrics?collect%5B%5D=foo").await;
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "status: {head}");
        assert!(body.contains("prudent_vc_issuance_total 1\n"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn request_read_timeout_bumps_scrape_errors() {
        // Open a connection and never send \r\n\r\n. After
        // REQUEST_TIMEOUT_MS the server closes and bumps the counter.
        // Use a registry+server with a short body of inbound data to
        // keep the test fast — the 5-second timeout is fine here
        // (tokio's multi-thread runtime keeps test runtime small).
        let registry = Arc::new(MetricsRegistry::new());
        let addr = spawn_server(registry.clone()).await;
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        // Send a partial request — no \r\n\r\n. The server reads
        // these bytes, then blocks on the next read, then the
        // read-timeout fires.
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n")
            .await
            .expect("write");
        // Don't close — leave the half-open connection until the
        // server's REQUEST_TIMEOUT_MS fires.
        let mut buf = String::new();
        let _ = AsyncReadExt::read_to_string(&mut stream, &mut buf).await;
        // Poll up to 7s for the timeout-driven counter bump
        // (REQUEST_TIMEOUT_MS = 5_000ms plus scheduling slop).
        for _ in 0..70 {
            if registry.scrape_errors_total() > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            registry.scrape_errors_total() >= 1,
            "scrape_errors_total should bump on request read timeout"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn successful_scrape_does_not_bump_scrape_errors() {
        // A clean 200 OK round-trip — and a 4xx round-trip — must
        // leave scrape_errors_total at 0. Only infrastructure
        // failures count.
        let registry = Arc::new(MetricsRegistry::new());
        let addr = spawn_server(registry.clone()).await;
        let (head_ok, _) = raw_get(addr, "/metrics").await;
        assert!(head_ok.starts_with("HTTP/1.1 200 OK\r\n"));
        let (head_404, _) = raw_get(addr, "/healthz").await;
        assert!(head_404.starts_with("HTTP/1.1 404 Not Found\r\n"));
        // Give per-connection tasks a moment to settle.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            registry.scrape_errors_total(),
            0,
            "200 + 404 are normal HTTP outcomes, must not bump scrape_errors_total"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_scrapes_succeed() {
        // 8 concurrent /metrics requests against one server. Each
        // must receive a complete 200 OK with the expected body.
        let registry = Arc::new(MetricsRegistry::new());
        registry.inc_snapshot_signing();
        let addr = spawn_server(registry.clone()).await;
        let expected = render(&registry);
        let mut handles = Vec::with_capacity(8);
        for _ in 0..8 {
            let expected = expected.clone();
            handles.push(tokio::spawn(async move {
                let (head, body) = raw_get(addr, "/metrics").await;
                assert!(head.starts_with("HTTP/1.1 200 OK\r\n"));
                assert_eq!(body, expected);
            }));
        }
        for h in handles {
            h.await.expect("task");
        }
    }
}
