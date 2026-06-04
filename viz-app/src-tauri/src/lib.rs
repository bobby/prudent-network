//! `prudent-viz` — Tauri backend.
//!
//! Exposes two commands to the webview:
//!   - `list_scenarios()` → the scenario catalog for the picker.
//!   - `run_scenario(id, nodes, seed)` → runs the sim in-process and
//!     returns the event timeline the frontend plays back.

// The scenario engine now lives in the UI-agnostic `prudent-viz-core`
// crate (shared with the Bevy app + capture tool). This Tauri shell is
// just a thin command wrapper over it.
use prudent_viz_core as scenarios;

use scenarios::{RunSummary, ScenarioMeta};

#[tauri::command]
fn list_scenarios() -> Vec<ScenarioMeta> {
    scenarios::catalog()
}

/// Parse an optional `0x`-prefixed 32-byte hex seed; default all-zero.
fn parse_seed(seed: Option<String>) -> Result<[u8; 32], String> {
    let Some(s) = seed else {
        return Ok([0u8; 32]);
    };
    let s = s.trim();
    if s.is_empty() {
        return Ok([0u8; 32]);
    }
    let bytes = hex_decode(s.trim_start_matches("0x"))
        .ok_or_else(|| "seed must be valid hex".to_string())?;
    if bytes.len() != 32 {
        return Err(format!("seed must decode to 32 bytes, got {}", bytes.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

#[tauri::command]
async fn run_scenario(
    id: String,
    nodes: Option<u32>,
    seed: Option<String>,
) -> Result<RunSummary, String> {
    let seed = parse_seed(seed)?;
    let nodes = nodes.unwrap_or(24);
    // The Tauri app is the small-N fidelity view — always the real runner.
    scenarios::run(&id, nodes, seed, scenarios::RunnerKind::Real).await
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[allow(unused_mut)]
    let mut builder = tauri::Builder::default();
    #[cfg(debug_assertions)]
    {
        builder = builder.plugin(tauri_plugin_mcp_bridge::init());
    }
    builder
        .invoke_handler(tauri::generate_handler![list_scenarios, run_scenario])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
