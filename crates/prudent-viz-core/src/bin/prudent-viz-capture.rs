//! `prudent-viz-capture` — headless trace recorder.
//!
//! Runs a visualizer scenario to completion and writes the resulting
//! `RunSummary` (topology + event timeline) as a single JSON file that a
//! renderer (the Bevy app) can load and replay. No GPU, no UI.
//!
//! Usage:
//!   prudent-viz-capture --scenario election --nodes 200 --seed 00 --out trace.json
//!
//! `--seed` is optional hex (default all-zero); `--nodes` defaults to 24;
//! `--scenario` defaults to `election`; `--out` is required.

use std::process::ExitCode;

fn parse_seed(s: &str) -> Result<[u8; 32], String> {
    let s = s.trim().trim_start_matches("0x");
    if s.is_empty() {
        return Ok([0u8; 32]);
    }
    if s.len() % 2 != 0 {
        return Err("seed must be even-length hex".into());
    }
    let bytes: Result<Vec<u8>, _> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16))
        .collect();
    let bytes = bytes.map_err(|e| format!("bad seed hex: {e}"))?;
    if bytes.len() > 32 {
        return Err(format!("seed is {} bytes; max 32", bytes.len()));
    }
    // Left-aligned into a 32-byte buffer (short seeds are zero-padded).
    let mut out = [0u8; 32];
    out[..bytes.len()].copy_from_slice(&bytes);
    Ok(out)
}

#[tokio::main]
async fn main() -> ExitCode {
    use prudent_viz_core::RunnerKind;
    let mut scenario = "election".to_string();
    let mut nodes: u32 = 24;
    let mut seed = [0u8; 32];
    let mut out: Option<String> = None;
    let mut runner = RunnerKind::Real;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--scenario" => scenario = args.next().unwrap_or_default(),
            "--runner" => {
                runner = match args.next().as_deref() {
                    Some("real") => RunnerKind::Real,
                    Some("stub") => RunnerKind::Stub,
                    other => return fail(&format!("--runner expects real|stub, got {other:?}")),
                }
            }
            "--nodes" => {
                nodes = match args.next().and_then(|v| v.parse().ok()) {
                    Some(n) => n,
                    None => return fail("--nodes expects an integer"),
                }
            }
            "--seed" => {
                seed = match args.next().as_deref().map(parse_seed) {
                    Some(Ok(s)) => s,
                    Some(Err(e)) => return fail(&e),
                    None => return fail("--seed expects a hex value"),
                }
            }
            "--out" => out = args.next(),
            "-h" | "--help" => {
                eprintln!(
                    "prudent-viz-capture --scenario <id> --runner <real|stub> --nodes <n> --seed <hex> --out <file.json>"
                );
                return ExitCode::SUCCESS;
            }
            other => return fail(&format!("unknown argument: {other}")),
        }
    }

    let Some(out) = out else {
        return fail("--out <file.json> is required");
    };

    eprintln!("[capture] scenario={scenario} runner={runner:?} nodes={nodes} → {out}");
    let summary = match prudent_viz_core::run(&scenario, nodes, seed, runner).await {
        Ok(s) => s,
        Err(e) => return fail(&format!("scenario run failed: {e}")),
    };
    eprintln!(
        "[capture] {} nodes, {} edges, {} events, span 0–{} ms",
        summary.node_count, summary.edge_count, summary.event_count, summary.max_ms
    );

    let json = match serde_json::to_vec(&summary) {
        Ok(j) => j,
        Err(e) => return fail(&format!("serialize: {e}")),
    };
    if let Err(e) = std::fs::write(&out, &json) {
        return fail(&format!("write {out}: {e}"));
    }
    eprintln!("[capture] wrote {} ({} bytes)", out, json.len());
    ExitCode::SUCCESS
}

fn fail(msg: &str) -> ExitCode {
    eprintln!("prudent-viz-capture: {msg}");
    ExitCode::FAILURE
}
