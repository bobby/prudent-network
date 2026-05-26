// Prudent — Disaster Mode timeline player.
//
// Same JSONL format as the revocation player but renders a control-
// plane state machine rather than a node graph. Routes on the
// `custom.kind_label` discriminator emitted by
// `crates/prudent-admission/tests/disaster_mode_viz.rs`.

"use strict";

const FILE_INPUT  = document.getElementById('file');
const STATS       = document.getElementById('stats');
const PLAY        = document.getElementById('play');
const RESET       = document.getElementById('reset');
const TIMELINE    = document.getElementById('timeline');
const CLOCK       = document.getElementById('clock');
const SPEED       = document.getElementById('speed');
const LOG         = document.getElementById('event-stream');

const BANNER      = document.getElementById('state-banner');
const CARD_PART   = document.getElementById('card-partition');
const CARD_ROUND  = document.getElementById('card-round');
const CARD_QUORUM = document.getElementById('card-quorum');
const CARD_CREDS  = document.getElementById('card-creds');
const CARD_DM     = document.getElementById('card-disaster-mode');
const CARD_AUDIT  = document.getElementById('card-audit');
const SITE_DID    = document.getElementById('site-did');

let events = [];
let playing = false;
let cursor = 0;
let lastFrameRealMs = 0;
let virtualMs = 0;
let maxMs = 100;

// Tracked state — reset on each playback start.
let state = freshState();

function freshState() {
  return {
    partitioned: false,
    roundOpen: false,
    roundId: '—',
    quorumGot: 0,
    quorumReq: 2,
    credsIssued: 0,
    disasterMode: false,
    auditLive: true,
    site: '—',
  };
}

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
  maxMs = events.length ? (events[events.length - 1].wall_ms ?? 0) : 100;
  TIMELINE.max = String(maxMs);

  const customs = events.filter(e => e.kind === 'custom').length;
  STATS.textContent =
    `${events.length} events (${customs} state transitions) • range 0–${maxMs} ms`;

  PLAY.disabled = false;
  RESET.disabled = false;
  TIMELINE.disabled = false;
  resetTimeline();
}

// ---- State machine -------------------------------------------------------

function applyEvent(ev) {
  if (ev.kind !== 'custom') return;
  const lbl = ev.kind_label || '';
  const body = ev.body || {};

  switch (lbl) {
    case 'partition.normal':
      state.site = body.site || state.site;
      state.quorumReq = parseInt(String(body.quorum || '0-of-0').split('-of-')[0], 10) || 2;
      break;
    case 'partition.mirror_unreachable':
      state.partitioned = true;
      state.auditLive = false;
      break;
    case 'partition.threshold_elapsed':
      // The 72h marker — narrative only; the driver opens the round
      // explicitly in the next event.
      break;
    case 'round.open':
      state.roundOpen = true;
      state.roundId = (body.round_id || '').slice(0, 16);
      break;
    case 'officer.signature':
      state.quorumGot = body.signature_count ?? state.quorumGot + 1;
      break;
    case 'credential.issued':
      state.credsIssued += 1;
      break;
    case 'verifier.accepted':
      state.disasterMode = true;
      break;
    case 'round.close':
      state.roundOpen = false;
      break;
    case 'partition.lifted':
      state.partitioned = false;
      break;
    case 'batch.built':
    case 'batch.submitted':
      state.auditLive = true;
      break;
    case 'operations.restored':
      // STH cache flag stays set; this event is the "audit-trail
      // restored" marker.
      break;
  }
  logEvent(ev);
  refreshUi();
}

function refreshUi() {
  CARD_PART.querySelector('.value').textContent =
    state.partitioned ? 'YES (mirror unreachable)' : 'none';
  CARD_ROUND.querySelector('.value').textContent =
    state.roundOpen ? `OPEN (${state.roundId})` : (state.roundId !== '—' ? `closed (${state.roundId})` : 'not open');
  CARD_QUORUM.querySelector('.value').textContent =
    `${state.quorumGot} / ${state.quorumReq}`;
  CARD_CREDS.querySelector('.value').textContent = String(state.credsIssued);
  CARD_DM.querySelector('.value').textContent = state.disasterMode ? 'TRUE' : 'false';
  CARD_DM.classList.toggle('flag-on',  state.disasterMode);
  CARD_DM.classList.toggle('flag-off', !state.disasterMode);
  CARD_AUDIT.querySelector('.value').textContent = state.auditLive ? 'live' : 'STALE (partition)';
  CARD_AUDIT.classList.toggle('flag-on',  !state.auditLive);
  CARD_AUDIT.classList.toggle('flag-off', state.auditLive);
  SITE_DID.textContent = state.site;

  const banner =
    state.disasterMode ? ['DISASTER MODE ACTIVE',          'disaster']
    : state.roundOpen  ? ['DISASTER ROUND OPEN',           'round-open']
    : state.partitioned ? ['REKOR MIRROR PARTITIONED',     'partition']
    : (state.credsIssued > 0 && state.auditLive) ? ['AUDIT TRAIL RESTORED', 'recovering']
    : ['NORMAL OPERATIONS', ''];
  BANNER.textContent = banner[0];
  BANNER.className = banner[1];
}

function logEvent(ev) {
  const ts = `[${String(ev.wall_ms ?? 0).padStart(6, ' ')} ms]`;
  const bodyText = ev.body ? JSON.stringify(ev.body) : '';
  const line = document.createElement('div');
  line.className = 'event-line';
  // Build with textContent so neither kind_label nor body can inject
  // HTML into the log. Defense-in-depth: the JSONL source is a Rust
  // test driver today, but a future ingestion path could pass through
  // less-trusted data.
  const tsSpan = document.createElement('span');
  tsSpan.className = 'ts';
  tsSpan.textContent = ts;
  const kindSpan = document.createElement('span');
  kindSpan.className = 'kind';
  kindSpan.textContent = ev.kind_label || ev.kind || '';
  const bodySpan = document.createElement('span');
  bodySpan.className = 'body';
  bodySpan.textContent = bodyText;
  line.append(tsSpan, ' ', kindSpan, ' ', bodySpan);
  LOG.appendChild(line);
  LOG.scrollTop = LOG.scrollHeight;
}

// ---- Playback controls ---------------------------------------------------

function resetTimeline() {
  playing = false;
  PLAY.textContent = '▶';
  cursor = 0;
  virtualMs = 0;
  state = freshState();
  LOG.replaceChildren();
  TIMELINE.value = '0';
  CLOCK.textContent = '0 ms';
  refreshUi();
}

PLAY.addEventListener('click', () => {
  if (!events.length) return;
  if (playing) {
    playing = false;
    PLAY.textContent = '▶';
  } else {
    if (cursor >= events.length) resetTimeline();
    playing = true;
    PLAY.textContent = '⏸';
    lastFrameRealMs = performance.now();
    requestAnimationFrame(step);
  }
});

RESET.addEventListener('click', resetTimeline);

TIMELINE.addEventListener('input', () => {
  if (!events.length) return;
  const target = Number(TIMELINE.value);
  resetTimeline();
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

refreshUi();
