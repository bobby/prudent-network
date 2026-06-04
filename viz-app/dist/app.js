// Prudent — simulation visualizer frontend.
//
// Vanilla JS (Tauri `withGlobalTauri`): no bundler, no npm. Talks to the
// Rust backend via window.__TAURI__.core.invoke. The backend runs a mesh
// simulation in-process and returns the canonical JSONL event timeline
// (same schema as crates/prudent-sim/src/jsonl_sink.rs); this player
// paces playback by each event's wall_ms.
//
// The graph is rendered as plain SVG (circle layout). cytoscape's canvas
// renderer does not paint inside this app's WKWebView; SVG is DOM-
// composited and renders reliably.

"use strict";

const invoke = window.__TAURI__.core.invoke;
const SVGNS = "http://www.w3.org/2000/svg";

// ---- DOM ----
const $ = (id) => document.getElementById(id);
const SCENARIO_LIST = $("scenario-list");
const NODES = $("nodes");
const SEED = $("seed");
const RUN = $("run");
const STATUS = $("status");
const LEGEND = $("legend");
const LOG = $("log");
const NOTES = $("notes");
const CONV = $("conv");
const CY_EL = $("cy");
const TIMELINE_VIEW = $("timeline-view");
const PHASES = $("phases");
const PLAY = $("play");
const RESET = $("reset");
const TIMELINE = $("timeline");
const CLOCK = $("clock");
const SPEED = $("speed");

// ---- State ----
let catalog = [];
let selectedId = null;
let summary = null;
let events = [];
let maxMs = 100;
let nodeEls = {}; // id -> <circle>
let nodeRoot = {}; // id -> elected_root hex (or null)
let cursor = 0;
let virtualMs = 0;
let playing = false;
let lastFrameRealMs = 0;
let phaseEls = {};

// ---- Boot ----
(async function boot() {
  try {
    catalog = await invoke("list_scenarios");
    renderScenarioList();
    STATUS.textContent = "Select a scenario.";
  } catch (err) {
    STATUS.textContent = `failed to load scenarios: ${err}`;
    STATUS.className = "status err";
  }
})();

function renderScenarioList() {
  SCENARIO_LIST.innerHTML = "";
  for (const s of catalog) {
    const el = document.createElement("div");
    el.className = "scenario" + (s.implemented ? "" : " disabled");
    el.innerHTML =
      `<div class="t">${s.title}${s.implemented ? "" : ' <span class="soon">soon</span>'}</div>` +
      `<div class="d">${s.description}</div>`;
    if (s.implemented) el.addEventListener("click", () => selectScenario(s.id, el));
    SCENARIO_LIST.appendChild(el);
  }
}

function selectScenario(id, el) {
  selectedId = id;
  document.querySelectorAll(".scenario").forEach((n) => n.classList.remove("active"));
  el.classList.add("active");
  RUN.disabled = false;
  const meta = catalog.find((s) => s.id === id);
  NOTES.textContent = meta ? meta.description : "";
  renderLegend(meta ? meta.view : "graph");
}

function renderLegend(view) {
  if (view === "timeline") {
    LEGEND.innerHTML = `<div class="row">State-machine timeline — phases activate as the run progresses.</div>`;
    return;
  }
  LEGEND.innerHTML =
    `<div class="row"><span class="dot" style="background:#475569"></span>no root yet</div>` +
    `<div class="row"><span class="dot" style="background:hsl(140 65% 50%)"></span>elected root (color = which root)</div>` +
    `<div class="row"><span class="dot" style="background:#f97316"></span>revocation source</div>` +
    `<div class="row"><span class="dot" style="background:#ef4444"></span>revocation reached</div>`;
}

// ---- Run ----
RUN.addEventListener("click", async () => {
  if (!selectedId) return;
  setBusy(true);
  STATUS.textContent = "running simulation…";
  STATUS.className = "status busy";
  try {
    const nodes = Number(NODES.value) || 24;
    const seed = SEED.value.trim() || null;
    summary = await invoke("run_scenario", { id: selectedId, nodes, seed });
    loadSummary(summary);
    STATUS.textContent =
      `${summary.event_count} events • ${summary.node_count} nodes • ` +
      `${summary.edge_count} links • 0–${summary.max_ms} ms`;
    STATUS.className = "status";
  } catch (err) {
    STATUS.textContent = `run failed: ${err}`;
    STATUS.className = "status err";
  } finally {
    setBusy(false);
  }
});

function setBusy(b) {
  RUN.disabled = b || !selectedId;
  RUN.textContent = b ? "running…" : "▶ Run scenario";
}

// ---- Load a result ----
function loadSummary(s) {
  events = (s.events || []).slice().sort((a, b) => (a.wall_ms ?? 0) - (b.wall_ms ?? 0));
  maxMs = s.max_ms || (events.length ? events[events.length - 1].wall_ms : 100);
  NOTES.textContent = s.notes || "";
  LOG.textContent = "";
  CONV.textContent = "";
  CONV.className = "conv";

  if (s.view === "timeline") showTimelineView(s);
  else showGraphView(s);

  TIMELINE.max = String(maxMs);
  TIMELINE.value = "0";
  TIMELINE.disabled = false;
  PLAY.disabled = false;
  RESET.disabled = false;
  resetPlayback();
  startPlay();
}

// ---- Graph view (SVG circle layout) ----
function discoverNodes(s) {
  const set = new Set();
  for (const e of s.edges || []) { set.add(e[0]); set.add(e[1]); }
  for (const ev of events) {
    if (ev.self_thumb) set.add(ev.self_thumb);
    if (ev.at_node) set.add(ev.at_node);
  }
  return [...set].sort();
}

function showGraphView(s) {
  CY_EL.classList.remove("hidden");
  TIMELINE_VIEW.classList.add("hidden");
  nodeEls = {};

  const ids = discoverNodes(s);
  const n = ids.length || 1;
  const W = CY_EL.clientWidth || 800;
  const H = CY_EL.clientHeight || 600;
  const cx = W / 2, cy = H / 2;
  const R = Math.min(W, H) * 0.44;
  // Size nodes to the spacing between adjacent points on the ring, so the
  // circle stays legible from a handful of nodes up to ~300.
  const spacing = (2 * Math.PI * R) / n;
  const r = Math.max(2.5, Math.min(18, spacing * 0.42));
  const strokeW = r < 5 ? 0.5 : 1;
  const edgeOpacity = n > 150 ? 0.28 : n > 60 ? 0.45 : 0.6;

  const pos = {};
  ids.forEach((id, i) => {
    const a = (i / n) * Math.PI * 2 - Math.PI / 2;
    pos[id] = { x: cx + R * Math.cos(a), y: cy + R * Math.sin(a) };
  });

  const svg = document.createElementNS(SVGNS, "svg");
  svg.setAttribute("width", "100%");
  svg.setAttribute("height", "100%");
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  svg.style.position = "absolute";
  svg.style.inset = "0";

  const gEdges = document.createElementNS(SVGNS, "g");
  gEdges.setAttribute("opacity", edgeOpacity);
  for (const [a, b] of s.edges || []) {
    if (!pos[a] || !pos[b]) continue;
    const ln = document.createElementNS(SVGNS, "line");
    ln.setAttribute("x1", pos[a].x); ln.setAttribute("y1", pos[a].y);
    ln.setAttribute("x2", pos[b].x); ln.setAttribute("y2", pos[b].y);
    ln.setAttribute("stroke", "#26334d");
    ln.setAttribute("stroke-width", "1");
    gEdges.appendChild(ln);
  }
  svg.appendChild(gEdges);

  const gNodes = document.createElementNS(SVGNS, "g");
  for (const id of ids) {
    const c = document.createElementNS(SVGNS, "circle");
    c.setAttribute("cx", pos[id].x);
    c.setAttribute("cy", pos[id].y);
    c.setAttribute("r", r);
    c.setAttribute("fill", "#475569");
    c.setAttribute("stroke", "#0b1220");
    c.setAttribute("stroke-width", String(strokeW));
    c.dataset.baseR = r;
    c.dataset.baseStroke = strokeW;
    const title = document.createElementNS(SVGNS, "title");
    title.textContent = id;
    c.appendChild(title);
    gNodes.appendChild(c);
    nodeEls[id] = c;
  }
  svg.appendChild(gNodes);

  CY_EL.innerHTML = "";
  CY_EL.appendChild(svg);
}

function rootColor(root) {
  if (!root) return "#475569";
  let h = 0;
  for (let i = 0; i < 6 && i < root.length; i++) h = (h * 31 + root.charCodeAt(i)) % 360;
  return `hsl(${h} 65% 52%)`;
}

function setNodeFill(id, fill) {
  const el = nodeEls[id];
  if (el) el.setAttribute("fill", fill);
}

function updateConv() {
  const roots = new Set();
  let withRoot = 0;
  const total = Object.keys(nodeRoot).length;
  for (const id in nodeRoot) if (nodeRoot[id]) { roots.add(nodeRoot[id]); withRoot++; }
  if (total === 0) { CONV.textContent = ""; return; }
  if (roots.size === 1 && withRoot === total) {
    CONV.textContent = `✓ converged — 1 root, all ${total} nodes`;
    CONV.className = "conv ok";
  } else {
    CONV.textContent = `${roots.size} distinct root${roots.size === 1 ? "" : "s"} • ${withRoot}/${total} nodes elected`;
    CONV.className = "conv split";
  }
}

// ---- Timeline (state-machine) view ----
function showTimelineView(s) {
  CY_EL.classList.add("hidden");
  TIMELINE_VIEW.classList.remove("hidden");
  PHASES.innerHTML = "";
  phaseEls = {};
  const seen = [];
  for (const ev of events) {
    if (ev.kind === "custom" && ev.kind_label && !seen.includes(ev.kind_label)) seen.push(ev.kind_label);
  }
  for (const label of seen) {
    const el = document.createElement("div");
    el.className = "phase";
    el.innerHTML = `<div class="pt">${label}</div><div class="pd"></div>`;
    PHASES.appendChild(el);
    phaseEls[label] = el;
  }
}

// ---- Apply one event ----
function applyEvent(ev) {
  switch (ev.kind) {
    case "tick_report": {
      const root = ev.elected_root || null;
      nodeRoot[ev.self_thumb] = root;
      setNodeFill(ev.self_thumb, rootColor(root));
      updateConv();
      break;
    }
    case "revocation_injected": {
      const el = nodeEls[ev.at_node];
      if (el) { el.setAttribute("fill", "#f97316"); el.setAttribute("r", Number(el.dataset.baseR) + 4); el.setAttribute("stroke", "#9a3412"); el.setAttribute("stroke-width", "2"); }
      log(`[${ev.wall_ms} ms] injected @ ${short(ev.at_node)}`);
      break;
    }
    case "revocation_reached": {
      const el = nodeEls[ev.at_node];
      if (el && el.getAttribute("fill") !== "#f97316") el.setAttribute("fill", "#ef4444");
      log(`[${ev.wall_ms} ms] reached  ${short(ev.at_node)}`);
      break;
    }
    case "custom": {
      const el = phaseEls[ev.kind_label];
      if (el) {
        el.classList.add("active");
        const pd = el.querySelector(".pd");
        if (pd && ev.body) pd.textContent = summarizeBody(ev.body);
      }
      log(`[${ev.wall_ms} ms] ${ev.kind_label || "custom"}`);
      break;
    }
    default:
      break;
  }
}

function summarizeBody(body) {
  try {
    if (typeof body === "string") return body;
    return Object.entries(body).map(([k, v]) => `${k}=${typeof v === "object" ? JSON.stringify(v) : v}`).join("  ");
  } catch { return ""; }
}

function short(t) { return typeof t === "string" ? t.slice(0, 6) : String(t ?? ""); }
function log(line) { LOG.textContent += line + "\n"; LOG.scrollTop = LOG.scrollHeight; }

// ---- Playback engine ----
function resetPlayback() {
  playing = false;
  PLAY.textContent = "▶";
  cursor = 0;
  virtualMs = 0;
  TIMELINE.value = "0";
  CLOCK.textContent = "0 ms";
  LOG.textContent = "";
  nodeRoot = {};
  for (const id in nodeEls) {
    const el = nodeEls[id];
    el.setAttribute("fill", "#475569");
    el.setAttribute("stroke", "#0b1220");
    el.setAttribute("stroke-width", el.dataset.baseStroke || "1");
    el.setAttribute("r", el.dataset.baseR);
  }
  for (const k in phaseEls) phaseEls[k].classList.remove("active");
  CONV.textContent = "";
  CONV.className = "conv";
}

function seekTo(target) {
  resetPlayback();
  virtualMs = target;
  while (cursor < events.length && (events[cursor].wall_ms ?? 0) <= target) {
    applyEvent(events[cursor]);
    cursor++;
  }
  TIMELINE.value = String(Math.min(target, maxMs));
  CLOCK.textContent = `${target} ms`;
}

function startPlay() {
  if (!events.length) return;
  if (cursor >= events.length) resetPlayback();
  playing = true;
  PLAY.textContent = "⏸";
  lastFrameRealMs = performance.now();
  requestAnimationFrame(step);
}

function step(now) {
  if (!playing) return;
  const speed = Number(SPEED.value);
  virtualMs += (now - lastFrameRealMs) * speed;
  lastFrameRealMs = now;
  while (cursor < events.length && (events[cursor].wall_ms ?? 0) <= virtualMs) {
    applyEvent(events[cursor]);
    cursor++;
  }
  TIMELINE.value = String(Math.min(virtualMs, maxMs));
  CLOCK.textContent = `${Math.floor(Math.min(virtualMs, maxMs))} ms`;
  if (cursor < events.length && virtualMs <= maxMs) {
    requestAnimationFrame(step);
  } else {
    playing = false;
    PLAY.textContent = "▶";
  }
}

PLAY.addEventListener("click", () => {
  if (playing) { playing = false; PLAY.textContent = "▶"; }
  else startPlay();
});
RESET.addEventListener("click", resetPlayback);
TIMELINE.addEventListener("input", () => {
  playing = false;
  PLAY.textContent = "▶";
  seekTo(Number(TIMELINE.value));
});
