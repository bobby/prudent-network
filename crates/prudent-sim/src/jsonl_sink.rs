//! JSONL event sink for browser-playable demo timelines.
//!
//! Emits one JSON object per line into a file. The
//! [`crate::aggregator::TickReport`] stream is left semantically
//! untouched: [`tap_ticks`](crate::jsonl_sink::tap_ticks) forwards every report through to the
//! aggregator after writing a JSONL record, so the existing
//! convergence-CSV / aggregator-summary path is unchanged. The viewer
//! at `viz/` plays the JSONL back as a force-directed graph.
//!
//! `DemoEvent::Custom` is the escape hatch test drivers use to inject
//! event types the framework does not know about — Demo 2 (Disaster
//! Mode) feeds officer-signature / round-open / batch-submit events
//! through this variant.
//!
//! Gated behind the `viz` feature so the default no-default-features
//! lane (L22) does not pick up serde / serde_json.

use std::path::Path;
use std::sync::{Arc, Mutex};

use serde::Serialize;
use serde_json::Value;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::aggregator::{TickReport, TickReportEvent};
use crate::runner::TreeSnapshotLike;
use prudent_core::PubkeyThumbprint;

/// One event in the demo timeline. The `"kind"` discriminator is the
/// outer enum tag; the viewer dispatches on it.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DemoEvent {
    /// Per-tick snapshot from one node, translated from `TickReport`.
    /// `inner.type` carries the inner [`TickReportEvent`] discriminator
    /// (periodic / node_joined / link_added{peer} etc.).
    TickReport {
        wall_ms: u64,
        self_thumb: String,
        elected_root: Option<String>,
        current_parent: String,
        registered_peer_count: usize,
        inner: TickEventKind,
    },
    /// A revocation mutation was injected at a node.
    RevocationInjected {
        wall_ms: u64,
        at_node: String,
        mutation_id: String,
    },
    /// First arrival of a revocation mutation at a node.
    RevocationReached {
        wall_ms: u64,
        at_node: String,
        mutation_id: String,
    },
    /// Escape hatch for demo-specific events. `kind_label` is a
    /// sub-discriminator the viewer can route on.
    Custom {
        wall_ms: u64,
        kind_label: String,
        body: Value,
    },
}

/// Mirror of [`TickReportEvent`] with thumbprints rendered as hex and
/// link kinds as Debug strings, so the JSON is self-contained.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TickEventKind {
    Periodic,
    NodeJoined,
    NodeLeft,
    LinkAdded { peer: String, link_kind: String },
    LinkRemoved { peer: String },
}

impl TickEventKind {
    fn from_event(ev: &TickReportEvent) -> Self {
        match ev {
            TickReportEvent::Periodic => Self::Periodic,
            TickReportEvent::NodeJoined => Self::NodeJoined,
            TickReportEvent::NodeLeft => Self::NodeLeft,
            TickReportEvent::LinkAdded { peer, kind } => Self::LinkAdded {
                peer: thumb_hex(*peer),
                link_kind: format!("{kind:?}"),
            },
            TickReportEvent::LinkRemoved { peer } => Self::LinkRemoved {
                peer: thumb_hex(*peer),
            },
        }
    }
}

/// Lowercase hex over the full 32 bytes — never truncated (L9 reflex,
/// though this is a display rendering, not a security gate).
pub fn thumb_hex(t: PubkeyThumbprint) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(64);
    for b in &t.0 {
        write!(s, "{b:02x}").expect("write to String never fails");
    }
    s
}

/// File-backed JSONL writer. Cheap to clone (Arc-shared); the internal
/// `std::sync::Mutex` serialises writes. The critical section is one
/// `serde_json::to_string` + two short `write_all`s — no `.await`
/// crossings, so a sync mutex is the right primitive.
#[derive(Clone)]
pub struct JsonlSink {
    inner: Arc<Mutex<JsonlInner>>,
}

struct JsonlInner {
    writer: std::io::BufWriter<std::fs::File>,
}

impl JsonlSink {
    /// Create (or truncate) the file at `path`. Parent directories are
    /// created on demand.
    pub fn create<P: AsRef<Path>>(path: P) -> std::io::Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = std::fs::File::create(path)?;
        Ok(Self {
            inner: Arc::new(Mutex::new(JsonlInner {
                writer: std::io::BufWriter::new(file),
            })),
        })
    }

    /// Emit one event as a single JSONL line. Returns the JSON encoding
    /// error coerced into `io::Error` so callers handle one error type.
    pub fn emit(&self, event: &DemoEvent) -> std::io::Result<()> {
        use std::io::Write as _;
        let line = serde_json::to_string(event).map_err(std::io::Error::other)?;
        let mut g = self
            .inner
            .lock()
            .map_err(|_| std::io::Error::other("jsonl_sink mutex poisoned"))?;
        g.writer.write_all(line.as_bytes())?;
        g.writer.write_all(b"\n")?;
        Ok(())
    }

    /// Flush the underlying writer. Call before the demo exits; an
    /// unflushed buffer on panic loses up to one BufWriter's worth of
    /// trailing records.
    pub fn flush(&self) -> std::io::Result<()> {
        use std::io::Write as _;
        let mut g = self
            .inner
            .lock()
            .map_err(|_| std::io::Error::other("jsonl_sink mutex poisoned"))?;
        g.writer.flush()
    }
}

/// Spawn a tap task in front of the aggregator. Each [`TickReport`]
/// gets serialised to `sink`, then forwarded to `tx_out`. The aggregator
/// continues to receive its full stream — there is no consumer of the
/// underlying receiver other than this tap.
///
/// If the aggregator drops `tx_out` first, the tap exits cleanly. If
/// the upstream sender closes (all actors gone), the tap exits and the
/// aggregator sees its own receiver close, exiting in turn.
pub fn tap_ticks<S>(
    mut rx_in: mpsc::Receiver<TickReport<S>>,
    tx_out: mpsc::Sender<TickReport<S>>,
    sink: JsonlSink,
) -> JoinHandle<()>
where
    S: TreeSnapshotLike + Clone + Send + Sync + 'static,
{
    tokio::spawn(async move {
        while let Some(report) = rx_in.recv().await {
            let event = DemoEvent::TickReport {
                wall_ms: report.wall_ms,
                self_thumb: thumb_hex(report.self_thumb),
                elected_root: report.snapshot.elected_root().map(thumb_hex),
                current_parent: thumb_hex(report.snapshot.current_parent()),
                registered_peer_count: report.snapshot.registered_peer_count(),
                inner: TickEventKind::from_event(&report.event),
            };
            if let Err(err) = sink.emit(&event) {
                // L11: visible, not silent. Continue forwarding either
                // way; the sink-failure is independent of aggregator
                // correctness.
                tracing::warn!(error = %err, "jsonl_sink: emit failed; continuing forward");
            }
            if tx_out.send(report).await.is_err() {
                tracing::debug!("jsonl_sink: aggregator receiver dropped; tap exiting");
                return;
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aggregator::TickReport;
    use crate::link::LinkKind;
    use crate::runner::StubTreeSnapshot;
    use std::sync::Arc;
    use tempfile::tempdir;

    fn snap(self_thumb: PubkeyThumbprint, root: PubkeyThumbprint) -> StubTreeSnapshot {
        StubTreeSnapshot {
            self_thumb,
            elected_root: root,
            current_parent: root,
            registered_peer_count: 2,
        }
    }

    #[test]
    fn thumb_hex_renders_full_32_bytes_lowercase() {
        let t = PubkeyThumbprint([0xAB; 32]);
        let h = thumb_hex(t);
        assert_eq!(h.len(), 64);
        assert_eq!(h, "ab".repeat(32));
    }

    #[test]
    fn jsonl_sink_writes_one_line_per_emit() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("out.jsonl");
        let sink = JsonlSink::create(&path).expect("create sink");
        sink.emit(&DemoEvent::RevocationInjected {
            wall_ms: 100,
            at_node: "ab".repeat(32),
            mutation_id: "01".repeat(32),
        })
        .expect("emit 1");
        sink.emit(&DemoEvent::RevocationReached {
            wall_ms: 150,
            at_node: "cd".repeat(32),
            mutation_id: "01".repeat(32),
        })
        .expect("emit 2");
        sink.flush().expect("flush");

        let body = std::fs::read_to_string(&path).expect("read");
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(
            lines.len(),
            2,
            "expected 2 JSONL lines, got {}",
            lines.len()
        );
        // Spot-check that each line is independently parseable JSON.
        let v0: Value = serde_json::from_str(lines[0]).expect("line 0 valid json");
        let v1: Value = serde_json::from_str(lines[1]).expect("line 1 valid json");
        assert_eq!(v0["kind"], "revocation_injected");
        assert_eq!(v1["kind"], "revocation_reached");
        assert_eq!(v0["wall_ms"], 100);
        assert_eq!(v1["mutation_id"], "01".repeat(32));
    }

    #[test]
    fn tick_event_kind_link_added_carries_peer_and_kind() {
        let peer = PubkeyThumbprint([0xBE; 32]);
        let ev = TickReportEvent::LinkAdded {
            peer,
            kind: LinkKind::Loopback,
        };
        let k = TickEventKind::from_event(&ev);
        let json = serde_json::to_value(&k).expect("serialize");
        assert_eq!(json["type"], "link_added");
        assert_eq!(json["peer"], "be".repeat(32));
        // Debug rendering of LinkKind::Loopback should contain
        // "Loopback" — we don't assert exact form so the variant
        // Debug impl can drift without breaking us.
        let lk = json["link_kind"].as_str().expect("link_kind string");
        assert!(lk.contains("Loopback"), "expected 'Loopback' in {lk}");
    }

    #[test]
    fn demo_event_custom_preserves_arbitrary_body() {
        let body = serde_json::json!({
            "officer_id": "fed-officer-7",
            "round": "partition-2026-05-26",
            "signature_count": 4,
        });
        let event = DemoEvent::Custom {
            wall_ms: 99,
            kind_label: "officer_signature_received".into(),
            body: body.clone(),
        };
        let v = serde_json::to_value(&event).expect("serialize");
        assert_eq!(v["kind"], "custom");
        assert_eq!(v["kind_label"], "officer_signature_received");
        assert_eq!(v["body"], body);
    }

    #[tokio::test]
    async fn tap_ticks_forwards_reports_and_writes_jsonl() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("ticks.jsonl");
        let sink = JsonlSink::create(&path).expect("create sink");

        let (tx_in, rx_in) = mpsc::channel::<TickReport<StubTreeSnapshot>>(8);
        let (tx_out, mut rx_out) = mpsc::channel::<TickReport<StubTreeSnapshot>>(8);

        let tap = tap_ticks(rx_in, tx_out, sink.clone());

        let me = PubkeyThumbprint([0x11; 32]);
        let root = PubkeyThumbprint([0x01; 32]);
        for ms in [100u64, 200, 300] {
            tx_in
                .send(TickReport {
                    self_thumb: me,
                    wall_ms: ms,
                    snapshot: snap(me, root),
                    event: TickReportEvent::Periodic,
                })
                .await
                .expect("send");
        }
        drop(tx_in);
        tap.await.expect("tap join");

        // All three reports made it through to the downstream channel.
        let mut received = Vec::new();
        while let Some(r) = rx_out.recv().await {
            received.push(r.wall_ms);
        }
        assert_eq!(received, vec![100, 200, 300]);

        sink.flush().expect("flush");
        let body = std::fs::read_to_string(&path).expect("read");
        assert_eq!(body.lines().count(), 3, "expected one line per tick");
        for line in body.lines() {
            let v: Value = serde_json::from_str(line).expect("valid json line");
            assert_eq!(v["kind"], "tick_report");
            assert_eq!(v["inner"]["type"], "periodic");
            assert_eq!(v["elected_root"], "01".repeat(32));
            assert_eq!(v["self_thumb"], "11".repeat(32));
            assert_eq!(v["registered_peer_count"], 2);
        }
    }

    #[tokio::test]
    async fn tap_ticks_exits_when_downstream_drops() {
        // If the aggregator drops its receiver, the tap should exit
        // cleanly rather than wedge.
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("ticks.jsonl");
        let sink = JsonlSink::create(&path).expect("create sink");

        let (tx_in, rx_in) = mpsc::channel::<TickReport<StubTreeSnapshot>>(2);
        let (tx_out, rx_out) = mpsc::channel::<TickReport<StubTreeSnapshot>>(2);

        let tap = tap_ticks(rx_in, tx_out, sink);

        // Drop the downstream receiver first; the next forward will fail
        // and the tap should exit.
        drop(rx_out);

        let me = PubkeyThumbprint([0x22; 32]);
        let root = PubkeyThumbprint([0x02; 32]);
        // Best-effort sends; first may succeed (channel cap=2), second
        // closes the path.
        let _ = tx_in
            .send(TickReport {
                self_thumb: me,
                wall_ms: 10,
                snapshot: snap(me, root),
                event: TickReportEvent::Periodic,
            })
            .await;
        let _ = tx_in
            .send(TickReport {
                self_thumb: me,
                wall_ms: 20,
                snapshot: snap(me, root),
                event: TickReportEvent::Periodic,
            })
            .await;

        // Whether the sends succeeded or not, dropping tx_in closes the
        // upstream too, and the tap must terminate. tokio::time::timeout
        // bounds the test in case of a regression.
        let _ = Arc::new(tx_in); // keep handle alive briefly
        tokio::time::timeout(std::time::Duration::from_secs(2), tap)
            .await
            .expect("tap should exit within timeout")
            .expect("tap task panic");
    }
}
