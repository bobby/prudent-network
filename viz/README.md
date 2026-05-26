# Prudent demo viewers

Static, framework-free playback of demo timelines emitted by
`prudent-sim::jsonl_sink` (see `crates/prudent-sim/src/jsonl_sink.rs`).

## Quick start

1. Regenerate the demo artifact:
   ```bash
   cargo test --release -p prudent-mesh --test revocation_propagation_viz \
     -- --ignored --nocapture
   ```
   Output lands at `target/viz-output/revocation-200.jsonl`.

2. Open `viz/index.html` directly in a browser (no server needed). For
   some browsers (notably Safari with strict local-file rules), you may
   need a static server:
   ```bash
   python3 -m http.server --directory viz 8080
   # then open http://localhost:8080/index.html
   ```

3. Click **Load JSONL** and pick `target/viz-output/revocation-200.jsonl`.
   The 200-node ring lays out on a circle. Click **▶** to play the
   timeline; nodes turn orange on injection, then red as the revocation
   reaches them.

## Event schema

One JSON object per line. The `kind` field discriminates:

| `kind` | Fields | Source |
|---|---|---|
| `tick_report` | `wall_ms`, `self_thumb`, `elected_root`, `current_parent`, `registered_peer_count`, `inner` | `tap_ticks` (forwarder before aggregator) |
| `revocation_injected` | `wall_ms`, `at_node`, `mutation_id` | Test driver, at injection time |
| `revocation_reached` | `wall_ms`, `at_node`, `mutation_id` | Test driver, on first-arrival poll |
| `custom` | `wall_ms`, `kind_label`, `body` | Escape hatch for demo-specific events (Demo 2 disaster events) |

`tick_report.inner` is `{ "type": "periodic" | "node_joined" | "node_left" | "link_added" { peer, link_kind } | "link_removed" { peer } }`.

Thumbprints are rendered as lowercase hex over the full 32 bytes
(`prudent_sim::jsonl_sink::thumb_hex`). The viewer truncates for
display but uses the full string for node IDs.

## Files

- `index.html` — entry page (Demo 1 revocation playback).
- `player.js` — JSONL parser + cytoscape.js driver.
- `style.css` — minimal styling.

Cytoscape.js is loaded from CDN (`unpkg.com`); no build step, no npm.

## Adding a new demo

Demo 2 (Disaster Mode) will land a `disaster.html` variant that
reuses `player.js` and adds a side-panel for the disaster state
machine. Drive new visualizations off the `custom` event variant
with a `kind_label` discriminator — the player already logs
unknown custom events to the bottom log.
