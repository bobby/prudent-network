// Prudent — Revocation propagation timeline player.
//
// Consumes JSONL written by `prudent_sim::jsonl_sink::JsonlSink`
// (see `crates/prudent-sim/src/jsonl_sink.rs`). Each line is one
// JSON object with a `kind` discriminator:
//
//   - tick_report:        per-actor snapshot (node_joined / periodic / ...)
//   - revocation_injected: source of a revocation flood
//   - revocation_reached:  first arrival of a revocation at a node
//   - custom:              demo-specific events (Demo 2 disaster events)
//
// The viewer is intentionally minimal: it discovers nodes from the
// event stream, lays them out on a circle, and color-codes them by
// revocation-reached state. Edges are not drawn — for the 200-node
// ring the propagation wave reads more cleanly as color-cascade
// around the circle than as edge thickening.

"use strict";

const FILE_INPUT  = document.getElementById('file');
const STATS       = document.getElementById('stats');
const PLAY        = document.getElementById('play');
const RESET       = document.getElementById('reset');
const TIMELINE    = document.getElementById('timeline');
const CLOCK       = document.getElementById('clock');
const SPEED       = document.getElementById('speed');
const LOG         = document.getElementById('log');

let cy = null;
let events = [];        // sorted ascending by wall_ms
let nodeIds = [];       // sorted by self_thumb hex
let playing = false;
let cursor = 0;
let lastFrameRealMs = 0;
let virtualMs = 0;
let maxMs = 100;

// ----- Load + parse --------------------------------------------------------

FILE_INPUT.addEventListener('change', async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  try {
    const text = await file.text();
    loadJsonl(text);
  } catch (err) {
    STATS.textContent = `failed to read file: ${err}`;
  }
});

function loadJsonl(text) {
  const parsed = [];
  let lineNo = 0;
  for (const raw of text.split('\n')) {
    lineNo++;
    if (!raw.trim()) continue;
    try {
      parsed.push(JSON.parse(raw));
    } catch (err) {
      console.warn(`line ${lineNo}: invalid JSON, skipping`, err);
    }
  }
  parsed.sort((a, b) => (a.wall_ms ?? 0) - (b.wall_ms ?? 0));
  events = parsed;

  // Discover the node set from any event that names a thumbprint.
  const nodes = new Set();
  for (const ev of events) {
    if (ev.self_thumb) nodes.add(ev.self_thumb);
    if (ev.at_node)    nodes.add(ev.at_node);
  }
  nodeIds = [...nodes].sort();

  maxMs = events.length ? (events[events.length - 1].wall_ms ?? 0) : 100;
  TIMELINE.max = String(maxMs);

  const injected = events.filter(e => e.kind === 'revocation_injected').length;
  const reached  = events.filter(e => e.kind === 'revocation_reached').length;
  STATS.textContent =
    `${events.length} events • ${nodeIds.length} nodes • ` +
    `${injected} injected • ${reached} reached • range 0–${maxMs} ms`;

  PLAY.disabled = false;
  RESET.disabled = false;
  TIMELINE.disabled = false;

  initGraph();
  resetGraph();
}

// ----- Graph rendering -----------------------------------------------------

function shortThumb(t) {
  return typeof t === 'string' && t.length >= 8 ? t.slice(0, 8) : String(t ?? '');
}

function initGraph() {
  const elements = nodeIds.map(id => ({
    data: { id, short: shortThumb(id) },
  }));
  if (cy) cy.destroy();
  cy = cytoscape({
    container: document.getElementById('cy'),
    elements,
    style: [
      {
        selector: 'node',
        style: {
          'background-color': '#4caf50',
          'border-width': 1,
          'border-color': '#2e7d32',
          'label': 'data(short)',
          'font-size': 6,
          'color': '#666',
          'text-valign': 'center',
          'text-halign': 'center',
          'width': 12,
          'height': 12,
        },
      },
      {
        selector: 'node.injected',
        style: {
          'background-color': '#ff9800',
          'border-color': '#e65100',
          'border-width': 2,
          'width': 18,
          'height': 18,
        },
      },
      {
        selector: 'node.reached',
        style: {
          'background-color': '#f44336',
          'border-color': '#b71c1c',
        },
      },
    ],
    layout: { name: 'circle', animate: false, padding: 40 },
    userZoomingEnabled: true,
    userPanningEnabled: true,
  });
}

function resetGraph() {
  if (!cy) return;
  cy.nodes().removeClass('reached injected');
  cursor = 0;
  virtualMs = 0;
  TIMELINE.value = '0';
  CLOCK.textContent = '0 ms';
  LOG.textContent = '';
}

function applyEvent(ev) {
  switch (ev.kind) {
    case 'revocation_injected': {
      const n = cy.getElementById(ev.at_node);
      if (n.length) n.addClass('injected');
      log(`[${ev.wall_ms} ms] injected at ${shortThumb(ev.at_node)}`);
      break;
    }
    case 'revocation_reached': {
      const n = cy.getElementById(ev.at_node);
      if (n.length) n.addClass('reached');
      // L11 visibility: log so the operator can see propagation order.
      log(`[${ev.wall_ms} ms] reached  ${shortThumb(ev.at_node)}`);
      break;
    }
    case 'tick_report': {
      // Periodic snapshots — used implicitly for node discovery
      // already; no per-event visual update in the v1 viewer.
      break;
    }
    case 'custom': {
      // Demo 2 will route on `kind_label` here. For Demo 1, log it.
      log(`[${ev.wall_ms} ms] custom: ${ev.kind_label ?? '(no label)'}`);
      break;
    }
    default:
      log(`[${ev.wall_ms ?? '?'} ms] unknown kind: ${ev.kind}`);
  }
}

function log(line) {
  LOG.textContent += line + '\n';
  LOG.scrollTop = LOG.scrollHeight;
}

// ----- Playback ------------------------------------------------------------

PLAY.addEventListener('click', () => {
  if (!events.length) return;
  if (playing) {
    playing = false;
    PLAY.textContent = '▶';
  } else {
    if (cursor >= events.length) {
      resetGraph();
    }
    playing = true;
    PLAY.textContent = '⏸';
    lastFrameRealMs = performance.now();
    requestAnimationFrame(step);
  }
});

RESET.addEventListener('click', () => {
  playing = false;
  PLAY.textContent = '▶';
  resetGraph();
});

TIMELINE.addEventListener('input', () => {
  if (!events.length) return;
  playing = false;
  PLAY.textContent = '▶';
  const target = Number(TIMELINE.value);
  resetGraph();
  virtualMs = target;
  while (cursor < events.length && (events[cursor].wall_ms ?? 0) <= target) {
    applyEvent(events[cursor]);
    cursor++;
  }
  CLOCK.textContent = `${target} ms`;
});

function step(now) {
  if (!playing) return;
  const realDelta = now - lastFrameRealMs;
  const speed = Number(SPEED.value);
  virtualMs += realDelta * speed;
  while (cursor < events.length && (events[cursor].wall_ms ?? 0) <= virtualMs) {
    applyEvent(events[cursor]);
    cursor++;
  }
  TIMELINE.value = String(Math.min(virtualMs, maxMs));
  CLOCK.textContent = `${Math.floor(virtualMs)} ms`;
  lastFrameRealMs = now;
  if (cursor < events.length && virtualMs <= maxMs) {
    requestAnimationFrame(step);
  } else {
    playing = false;
    PLAY.textContent = '▶';
  }
}
