# prudent-viz-bevy — Bevy simulation visualizer

A native Bevy (wgpu/Metal) renderer for Prudent mesh simulation scenarios, built to
scale to 10k+ nodes. It depends on the UI-agnostic engine crate `prudent-viz-core`
(shared with the capture tool, and — until retired — the Tauri `viz-app`).

## Status

**P1 (vertical slice) complete:** loads a captured `RunSummary` trace, lays nodes out by
routing-tree depth (concentric rings), draws edges as gizmo lines, and replays the event
timeline — colouring each node by its `elected_root` as the election converges.

Deferred: live in-app runs + egui controls (P2), GPU-instanced renderer for ~50k +
camera pan/zoom (P3). Pan/zoom via `bevy_pancam` is parked because its version numbers
don't track Bevy's (`bevy_pancam 0.18` pulls Bevy 0.16); pin the Bevy-0.18-compatible
release or hand-roll a pan/zoom system.

## Run

```bash
# 1. Capture a trace (real TreeRunner election) with the engine's capture tool:
cargo run -p prudent-viz-core --bin prudent-viz-capture -- \
  --scenario election --nodes 200 --seed 2a --out viz-bevy/traces/election-200.json

# 2. Replay it in the Bevy app:
cd viz-bevy && cargo run -- traces/election-200.json     # default path if omitted
```

## Verify (headless, via the Bevy Remote Protocol)

The app runs `RemotePlugin` + `RemoteHttpPlugin` (BRP on `127.0.0.1:15702`). Drive it with
the `bevy_brp_mcp` MCP server, or curl directly. Bevy 0.18 BRP method names are
`world.*` (e.g. `world.query`, `world.list_components`); discover them with `rpc.discover`.

```bash
# Count node sprites and their colours (after playback → 1 colour = converged):
curl -s -X POST http://127.0.0.1:15702 -d '{"jsonrpc":"2.0","id":1,"method":"world.query",
  "params":{"data":{"components":["bevy_sprite::sprite::Sprite"]},
  "filter":{"with":["bevy_sprite::sprite::Sprite"]}}}'
```

## Workspace isolation

`viz-bevy/` is its own Cargo workspace root (empty `[workspace]`) and is listed under the
repo-root `[workspace] exclude`, so wgpu/winit/GUI deps never enter the main pure-Rust
workspace, the L22 no-default-features lane, or the CI matrix.
