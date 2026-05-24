//! HTTP `/metrics` scrape server for `prudent-mesh` (Phase 2F.0,
//! ADR-0058).
//!
//! A minimal HTTP/1.1 endpoint serving Prometheus-compatible
//! text-format payloads on `GET /metrics`. Built directly on
//! `tokio::net::TcpListener` — no `hyper` / `axum` / `warp`
//! dependency for a single endpoint serving a single response shape.
//!
//! Copy-adapted from
//! `prudent_admission::operations::metrics::scrape` (ADR-0036) with
//! the registry type swapped to [`MeshMetrics`] and the renderer
//! swapped to [`super::format::render`].
//!
//! # Surface
//!
//! - [`MeshMetricsServer::bind`] — bind to a `SocketAddr` (typically
//!   `127.0.0.1:9091` so admission `:9090` and mesh `:9091` can
//!   coexist on the same node).
//! - [`MeshMetricsServer::local_addr`] — read the bound address.
//! - [`MeshMetricsServer::serve_forever`] — `async`, returns `!`. Run
//!   under `tokio::spawn` from the daemon entry-point; cancel by
//!   aborting the task.
//!
//! # Trust + auth model
//!
//! No auth, no TLS. Bind to `127.0.0.1` or an operator-managed
//! private network address; expose externally via the operator's
//! existing reverse-proxy + cert / mTLS stack.
//!
//! # Per-connection L7 bounds
//!
//! - [`MAX_REQUEST_BYTES`] — 8 KiB cap on the inbound request bytes.
//! - [`REQUEST_TIMEOUT_MS`] — 5 s read timeout.
//! - [`RESPONSE_TIMEOUT_MS`] — 5 s write timeout.
//! - Any path other than `/metrics` is rejected with `404 Not Found`;
//!   any verb other than `GET` is rejected with `405 Method Not Allowed`.
//!   Query strings are stripped before path comparison.
//!
//! # Self-instrumentation
//!
//! Infrastructure-level failures bump [`MeshMetrics::inc_scrape_error`].
//! Valid-but-rejected requests (404 / 405) are NOT counted.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use super::format::render;
use super::registry::MeshMetrics;

/// Max bytes read per connection before parsing the request line.
pub const MAX_REQUEST_BYTES: usize = 8 * 1024;

/// Per-connection read timeout (ms).
pub const REQUEST_TIMEOUT_MS: u64 = 5_000;

/// Per-connection write timeout (ms).
pub const RESPONSE_TIMEOUT_MS: u64 = 5_000;

/// Backoff (ms) applied between repeated `accept()` errors.
pub const ACCEPT_BACKOFF_MS: u64 = 100;

/// HTTP server exposing `GET /metrics` against a shared [`MeshMetrics`].
pub struct MeshMetricsServer {
    listener: TcpListener,
    metrics: Arc<MeshMetrics>,
}

impl MeshMetricsServer {
    /// Bind to `addr` and prepare for `serve_forever`. Use
    /// `127.0.0.1:9091` for mesh-side scrapes (admission typically
    /// binds `:9090`), or `127.0.0.1:0` in tests.
    pub async fn bind(addr: SocketAddr, metrics: Arc<MeshMetrics>) -> io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        Ok(Self { listener, metrics })
    }

    /// Read the bound socket address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Run the accept loop forever.
    pub async fn serve_forever(self) -> ! {
        loop {
            match self.listener.accept().await {
                Ok((stream, _peer)) => {
                    let metrics = self.metrics.clone();
                    tokio::spawn(async move {
                        let m = metrics.clone();
                        if handle_connection(stream, m).await.is_err() {
                            metrics.inc_scrape_error();
                        }
                    });
                }
                Err(_) => {
                    self.metrics.inc_scrape_error();
                    tokio::time::sleep(Duration::from_millis(ACCEPT_BACKOFF_MS)).await;
                }
            }
        }
    }
}

async fn handle_connection(mut stream: TcpStream, metrics: Arc<MeshMetrics>) -> io::Result<()> {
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

    let body = render(&metrics, "prudent_mesh");
    write_response(
        &mut stream,
        "200 OK",
        "text/plain; version=1.0.0; charset=utf-8",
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
    let line_end = buf.windows(2).position(|w| w == b"\r\n")?;
    let line = core::str::from_utf8(&buf[..line_end]).ok()?;
    let mut tokens = line.splitn(3, ' ');
    let method = tokens.next()?;
    let path = tokens.next()?;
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

// Scrape tests exercise real tokio::net::TcpListener / TcpStream
// loopback connections, which madsim-tokio doesn't model.
#[cfg(all(test, not(madsim)))]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    async fn spawn_server(metrics: Arc<MeshMetrics>) -> SocketAddr {
        let server =
            MeshMetricsServer::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0), metrics)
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
        let split = buf.find("\r\n\r\n").expect("response delimiter");
        let head = buf[..split].to_string();
        let body = buf[split + 4..].to_string();
        (head, body)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn get_metrics_returns_rendered_registry() {
        let metrics = Arc::new(MeshMetrics::new());
        metrics.inc_root_election_initiated();
        metrics.inc_root_election_initiated();
        metrics.inc_quic_handshake_succeeded();
        let addr = spawn_server(metrics.clone()).await;

        let (head, body) = raw_get(addr, "/metrics").await;
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "status: {head}");
        assert!(
            head.contains("Content-Type: text/plain; version=1.0.0"),
            "content-type: {head}"
        );
        assert_eq!(body, render(&metrics, "prudent_mesh"));
        assert!(body.contains("prudent_mesh_root_elections_initiated_total 2\n"));
        assert!(body.contains("prudent_mesh_quic_handshakes_succeeded_total 1\n"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn get_unknown_path_returns_404() {
        let addr = spawn_server(Arc::new(MeshMetrics::new())).await;
        let (head, _) = raw_get(addr, "/healthz").await;
        assert!(head.starts_with("HTTP/1.1 404 Not Found\r\n"), "got {head}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn non_get_method_returns_405() {
        let addr = spawn_server(Arc::new(MeshMetrics::new())).await;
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
        let metrics = Arc::new(MeshMetrics::new());
        let addr = spawn_server(metrics.clone()).await;
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        let payload = format!(
            "GET /metrics HTTP/1.1\r\nHost: localhost\r\nX-Big: {}",
            "A".repeat(16 * 1024),
        );
        stream.write_all(payload.as_bytes()).await.expect("write");
        stream.shutdown().await.ok();
        let mut buf = String::new();
        let _ = AsyncReadExt::read_to_string(&mut stream, &mut buf).await;
        assert!(
            !buf.contains("prudent_mesh_root_elections_initiated_total"),
            "metrics leaked on oversized request: {buf}"
        );
        for _ in 0..50 {
            if metrics.scrape_errors_total() > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            metrics.scrape_errors_total() >= 1,
            "scrape_errors_total should bump on oversized request"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn query_string_path_still_returns_metrics() {
        let metrics = Arc::new(MeshMetrics::new());
        metrics.inc_root_election_initiated();
        let addr = spawn_server(metrics.clone()).await;

        let (head, body) = raw_get(addr, "/metrics?collect%5B%5D=foo").await;
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "status: {head}");
        assert!(body.contains("prudent_mesh_root_elections_initiated_total 1\n"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn request_read_timeout_bumps_scrape_errors() {
        let metrics = Arc::new(MeshMetrics::new());
        let addr = spawn_server(metrics.clone()).await;
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n")
            .await
            .expect("write");
        let mut buf = String::new();
        let _ = AsyncReadExt::read_to_string(&mut stream, &mut buf).await;
        for _ in 0..70 {
            if metrics.scrape_errors_total() > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            metrics.scrape_errors_total() >= 1,
            "scrape_errors_total should bump on request read timeout"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn successful_scrape_does_not_bump_scrape_errors() {
        let metrics = Arc::new(MeshMetrics::new());
        let addr = spawn_server(metrics.clone()).await;
        let (head_ok, _) = raw_get(addr, "/metrics").await;
        assert!(head_ok.starts_with("HTTP/1.1 200 OK\r\n"));
        let (head_404, _) = raw_get(addr, "/healthz").await;
        assert!(head_404.starts_with("HTTP/1.1 404 Not Found\r\n"));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            metrics.scrape_errors_total(),
            0,
            "200 + 404 are normal HTTP outcomes, must not bump scrape_errors_total"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_scrapes_succeed() {
        let metrics = Arc::new(MeshMetrics::new());
        metrics.inc_quic_handshake_succeeded();
        let addr = spawn_server(metrics.clone()).await;
        let expected = render(&metrics, "prudent_mesh");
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
