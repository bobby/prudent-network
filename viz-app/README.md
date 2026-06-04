# prudent-viz — simulation visualizer (Tauri)

A native desktop app that runs Prudent mesh **simulation scenarios in-process**
and animates them. The Rust backend depends on `prudent-sim` / `prudent-mesh` /
`prudent-core` directly, taps the per-actor `TickReport` stream into the
canonical JSONL event format (`crates/prudent-sim/src/jsonl_sink.rs` — the same
schema the static `viz/` player consumes), and returns the timeline to a vanilla
webview that paces playback by each event's `wall_ms`.

## Why it's isolated from the workspace

`src-tauri/` is its **own** Cargo workspace root (note the empty `[workspace]`
table in `src-tauri/Cargo.toml`) and is listed under `exclude` in the repo-root
`Cargo.toml`. The GUI / webview dependency tree never enters the pure-Rust
crate family, the L22 `--no-default-features` lane, or the per-PR CI matrix.
The `prudent-*` path dependencies still resolve their own `{ workspace = true }`
inheritance against the repo root.

No npm/bundler: the frontend is plain HTML/JS under `dist/` using Tauri's
`withGlobalTauri` (`window.__TAURI__`). The graph is drawn as plain **SVG**
(circle layout) — cytoscape's canvas renderer does not paint inside this app's
WKWebView, whereas SVG is DOM-composited and renders reliably.

### Debug-only MCP bridge

`src-tauri` registers `tauri-plugin-mcp-bridge` under `#[cfg(debug_assertions)]`
so the Tauri MCP server can drive/inspect the running webview during
development (WebSocket on `127.0.0.1:9223`). Release builds omit it entirely.

## Run

```bash
cd viz-app/src-tauri
cargo tauri dev          # launch the app (debug)
cargo tauri build        # produce a distributable bundle
```

(`cargo-tauri` 2.x and a recent Node are already present on this machine.)

## Scenarios

| id | view | status |
|----|------|--------|
| `election`   | graph    | ✅ implemented — connected mesh elects one root; nodes recolor by elected root, converging to a single color |
| `revocation` | graph    | catalogued, not yet wired |
| `partition`  | graph    | catalogued, not yet wired |
| `disaster`   | timeline | catalogued, not yet wired |

Each scenario is one async driver in `src-tauri/src/scenarios/`. A driver spawns
`NodeActor<TreeRunner>` nodes (see `harness.rs`), drives the scenario, and shuts
the actors down; the engine in `mod.rs` handles the JSONL tap + readback.

## Verify

```bash
cd viz-app/src-tauri
cargo test --lib election_converges_to_single_root -- --nocapture
```

Runs the election scenario through the real pipeline and asserts single-root
convergence.
