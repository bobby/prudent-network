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

## Demos

- **Demo 1 — revocation propagation:** `index.html` + `player.js`.
  Source artifact: `target/viz-output/revocation-200.jsonl`
  (regenerate with the cargo command at the top of this README).
- **Demo 2 — disaster mode:** `disaster.html` + `disaster.js`.
  Source artifact: `target/viz-output/disaster-mode.jsonl`.
  Regenerate with:
  ```bash
  cargo test --release -p prudent-admission --test disaster_mode_viz \
    -- --ignored --nocapture
  ```

## Files

- `index.html` / `player.js` — Demo 1 (revocation propagation). Uses
  cytoscape.js for the node-graph view.
- `disaster.html` / `disaster.js` — Demo 2 (disaster mode). State-
  machine view; no graph library required.
- `style.css` — shared styling.

Cytoscape.js (used by Demo 1 only) is vendored locally at
`viz/vendor/cytoscape.min.js` (v3.30.2, MIT) — no CDN, no build step,
no npm. To bump the version, replace the file and update the version
comment in `index.html`.

## Adding a new demo

Drive new visualizations off the `custom` event variant with a
`kind_label` discriminator. The disaster viewer routes on
`kind_label` (`partition.normal`, `round.open`, `officer.signature`,
…); new demos can do the same. Each demo gets its own HTML + JS
file; share `style.css`.
