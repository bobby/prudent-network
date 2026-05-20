# ADR-0036 — Operator metrics + `/metrics` HTTP scrape (Phase 1D.5)

**Status:** Accepted
**Date:** 2026-05-20
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0001 (dependency baseline — the "minimal deps" discipline this ADR upholds), ADR-0035 (snapshot_signer — adjacent operations module + the `snapshot_signings_total` counter source); ROADMAP §5.1 "operator dashboard (basic)"; lessons **L7**, **L11**

## Context

`ROADMAP §5.1` Phase 1D includes "Operator dashboard (basic: VC issuance/revocation rate, partition events, Disaster Mode state)." The planning round (see `/Users/bobby/.claude/plans/okay-shall-we-plan-binary-engelbart.md` §"Decisions locked") settled the dashboard shape as **"Metrics + HTTP `/metrics` scrape — no UI, no embedded Grafana; operators bring their own scraping stack. The Prudent side exposes Prometheus text-format counters/gauges/histograms."**

Phase 1D.4 (ADR-0035) established the `operations` module + landed the `SnapshotSigner` next to where metrics live. This sub-batch adds the metrics half.

## Decision

### 1. Typed methods, not a generic key-value bag

`MetricsRegistry` exposes one method per metric (`inc_vc_issuance`, `inc_vc_revocation`, `inc_partition_event`, `inc_discovery_fetch`, `inc_snapshot_signing`, `set_disaster_mode`) plus matching read accessors. A future metric requires a code change rather than a magic string.

Reasons over a `Counter::new("name")` runtime-keyed API:

- **L11 visibility** — silent metric drift ("this metric is never recorded under any caller", "this caller records under the wrong name") becomes a compile error rather than a runtime puzzle.
- **Compile-time enumeration** — the text-format emitter (`format::render`) knows every metric name + HELP string up front. Operators see the same set of metrics on every scrape regardless of which call paths have fired.
- **Naming-convention enforcement** — the `prudent_*_total` (counter) / `prudent_*` (gauge) prefix is baked into the const names, not propagated via discipline.

Trade-off: every new metric is a small PR. Acceptable at the ROADMAP §5.1 "basic" scope.

### 2. Six metrics for v1

Per ROADMAP §5.1 wording + the natural operator-visibility additions:

| Metric | Type | Source |
|---|---|---|
| `prudent_vc_issuance_total` | counter | OID4VCI issuer after successful build |
| `prudent_vc_revocation_total` | counter | status-list mutation flow |
| `prudent_partition_events_total` | counter | Rekor mirror unreachable, did:web 5xx, status-list provider failures |
| `prudent_discovery_fetches_total` | counter | `discovery::BundleFetcher` HTTPS impl (and optionally tests) |
| `prudent_snapshot_signings_total` | counter | `SnapshotSigner::do_sign` after successful signing |
| `prudent_disaster_mode_state` | gauge | disaster declaration / resume / clear transitions |

The four counters past the ROADMAP triplet (issuance / revocation / partition) and the gauge (disaster) are: discovery_fetches + snapshot_signings. Both directly surface Phase 1D activity that operators alert on — a Site whose discovery fetch rate spikes is either onboarding aggressively or being scraped by a hostile peer; a Site whose snapshot_signings count plateaus has stopped publishing freshness.

### 3. Atomic counters, atomic gauge

- Counters: `AtomicU64` with `Ordering::Relaxed` increments. Metrics don't need cross-thread happens-before; scrapes always reflect a recent enough snapshot. Relaxed wins ~30% over `SeqCst` on hot paths.
- Gauge: `AtomicU8` carrying the `DisasterModeState` enum discriminant.

Shared via `Arc<MetricsRegistry>`. Wait-free reads + writes; no contention even at high issuance rates.

### 4. Hand-rolled Prometheus text format

Six counters + one gauge, fixed name + fixed HELP per metric → 50 LoC of emission. The `prometheus` crate adds ~30 transitive deps including procedural-macro generation; the `metrics` facade + `metrics-exporter-prometheus` adds two crates worth of indirection. ADR-0001's dependency-baseline discipline prefers the hand-roll for this surface size.

Format: `# HELP <name> <text>\n# TYPE <name> {counter|gauge}\n<name> <value>\n` repeated per metric. Tested for shape (HELP + TYPE + value-line presence) + determinism (two renders are byte-identical) + per-variant gauge correctness.

### 5. HTTP server built on `tokio::net::TcpListener`

Same minimal-deps reasoning. The `hyper` 1.x server API + `hyper-util` `auto::Builder` is ~30 LoC of glue and adds an explicit dep (hyper is already in the closure transitively via reqwest, but consuming the server side is a separate workspace pin). `axum` / `warp` add full frameworks for a single-endpoint server.

`MetricsServer`:

- `bind(addr, Arc<MetricsRegistry>)` — async, returns `io::Result<Self>`
- `local_addr()` — read the bound address (test convenience for `127.0.0.1:0`)
- `serve_forever()` — `async fn -> !`, accept loop with per-connection `tokio::spawn`

Per-connection: read until `\r\n\r\n`, parse just the request line (METHOD + PATH; HTTP version ignored), reject any verb other than `GET` with `405`, reject any path other than `/metrics` with `404`, otherwise render + emit `200 OK` with `Content-Type: text/plain; version=0.0.4; charset=utf-8`. Always `Connection: close` so the server doesn't keep state.

L7:

- `MAX_REQUEST_BYTES = 8 KiB` — drop the connection if the inbound headers grow past this without a `\r\n\r\n` terminator.
- `REQUEST_TIMEOUT_MS = 5_000` — `tokio::time::timeout` around the read; stalled clients dropped.

### 6. Madsim-gated scrape tests

The `scrape` module's integration tests use real `tokio::net::TcpListener` loopback. `madsim-tokio` doesn't simulate real TCP (the network model is in-memory message passing, not socket emulation), so those four tests are gated with `#[cfg(all(test, not(madsim)))]`.

This is NOT an L18 violation: the scrape server is intrinsically a real-network artifact (it serves an operator-controlled Prometheus scraper); a madsim-side test would simulate a scraper that doesn't model the actual production failure modes (cert errors, connection reset, scrape interval drift). The `registry` + `format` modules — which carry every piece of logic the scrape server doesn't trivially delegate to OS sockets — are covered under both lanes.

### 7. No auth, no TLS — bind to localhost or private network

Standard Prometheus operator pattern: bind locally (`127.0.0.1:9090` per the convention) and scrape via the operator's reverse-proxy + cert / mTLS stack. Embedding TLS or auth in the scrape server adds significant scope (cert lifecycle, secret loading, key zeroize) for a function that operators uniformly delegate to their proxy tier.

## Consequences

**Positive:**

- The `prudent-site-daemon` example binary can in a follow-up bind `MetricsServer` alongside its existing per-agent pollers (the federation testbed's `chaos.sh` could even scrape mid-run to verify rate-of-change metrics).
- Zero new workspace dependencies. The metrics + scrape surface is ~400 LoC of clearly-shaped Rust with no transitive risk surface.
- 14 inline tests cover: registry zero-state, counter increments, gauge round-trip, concurrent-increment correctness (16 tasks × 100 inc each = 1_600 expected), text-format zero-state, text-format determinism, every metric has HELP+TYPE+value, gauge value matches every disaster-mode variant, scrape returns rendered body, unknown path → 404, non-GET → 405, oversized request drops without echoing metrics, concurrent scrapes succeed.
- The "atomic relaxed" choice is justified inline + tested via `concurrent_increments_sum_correctly` — the discipline is locked.

**Negative:**

- Six metrics is "basic" per the ROADMAP. Operators wanting per-issuer / per-endpoint breakdowns (e.g., `vc_issuance_total{issuer="did:web:a.example"}`) will need labels. Adding labels is a future ADR — the typed-method API doesn't compose naturally with dynamic labels, so the upgrade path involves either (a) per-label-set typed methods (`inc_vc_issuance_for_issuer(&did)`) or (b) a runtime keyed registry layered atop the typed one.
- Hand-rolled HTTP means future extensions (`/healthz`, `/readyz`, JSON `Accept` header negotiation) require the same hand-rolling. Acceptable while the surface stays a single endpoint.
- Madsim doesn't exercise the scrape server. The risk surface (real OS socket behaviour, peer reset, slow-loris) isn't covered by simulation — `concurrent_scrapes_succeed` is the closest we get.

**Residual risk** — none load-bearing. Metrics are best-effort observability; under-reporting or scrape failure doesn't break correctness anywhere.

## Alternatives considered

- **`prometheus` crate.** Ships counters / gauges / histograms / summaries / labels with full Prometheus text-format compatibility. Rejected: ~30 transitive deps for a surface that's six counters + one gauge today. ADR-0001's dependency baseline prefers careful adds.
- **`metrics` + `metrics-exporter-prometheus`.** A facade-and-backend split that's more flexible but doubles the dep cost. Rejected: same reasoning. We don't need backend swapping at this scope.
- **`axum` for the HTTP server.** Best ergonomics for multi-endpoint services, but ships a full async framework. Rejected: single endpoint + single response shape doesn't justify the framework pull.
- **Use `hyper` 1.x directly.** Already in the transitive closure via reqwest. ~30 LoC of glue. Considered. Rejected because the surface complexity gain over a hand-rolled `tokio::net::TcpListener` loop is small while the explicit-dep cost adds a workspace pin to review.
- **Generic runtime-keyed registry.** `registry.counter("vc_issuance").inc()`. Rejected per the L11 reasoning in Decision §1.
- **Histograms for latency.** ROADMAP §5.1 doesn't mention latency metrics; the federation-testbed `measure.sh` already produces a p95 file out-of-band. Adding histograms requires bucketing strategy decisions that aren't load-bearing for Phase 1D.

## Implementation notes

- `crates/prudent-admission/src/operations/metrics/{mod,registry,format,scrape}.rs` (~620 LoC including 14 inline tests across the three submodules).
- Re-exports surfaced at `prudent_admission::operations::metrics::{MetricsRegistry, DisasterModeState, MetricsServer, render, MAX_REQUEST_BYTES, REQUEST_TIMEOUT_MS}`.
- Module-level re-exports also at `prudent_admission::operations::{MetricsRegistry, DisasterModeState, MetricsServer}` so the top-level API exposes the three production types without forcing the `metrics::` prefix at every call site.
- No new workspace dependencies; reuses `tokio` (already pinned) for the HTTP server.
- All three CI lanes green; the four scrape tests `cfg(not(madsim))`-gated per §6.

## Open issues

1. **Per-issuer / per-endpoint labels.** Future ADR when operator dashboards need breakdowns. Upgrade path: extend typed methods to accept a `&DidUri` (or similar) and emit `metric{issuer="..."}` lines.
2. **Daemon integration.** The `prudent-site-daemon` example binary doesn't yet wire `MetricsServer` into its tokio runtime. Land alongside the snapshot-signer scheduler integration (ADR-0035 Open Issue #3).
3. **Wire-up to call sites.** The metric counters exist; the actual `registry.inc_*` calls inside `OID4VCIIssuer::handle_credential_request`, the status-list mutation flow, the `BundleFetcher::fetch` HTTPS impl when it lands, the `SnapshotSigner::do_sign` path, etc., aren't placed yet. Follow-up sub-batch (likely 1D.6 close-out work or a dedicated mini-ADR) walks every call site + injects `Arc<MetricsRegistry>` where appropriate.
4. **`/healthz` + `/readyz` endpoints.** Common operator pattern. Easy add (one more path arm in `handle_connection`), deferred for scope discipline.

## References

- `ROADMAP §5.1` — operator-dashboard scope statement
- ADR-0001 — dependency baseline + the minimal-deps discipline this ADR follows
- ADR-0035 — adjacent `operations::snapshot_signer` module + `snapshot_signings_total` counter source
- Prometheus text format v0.0.4 — <https://github.com/prometheus/docs/blob/main/content/docs/instrumenting/exposition_formats.md>

## Review follow-up (post-`50f055c`)

The Phase 1D.5 review surfaced six sharpening issues against the initial commit. None invalidated the decisions above; each closed a concrete L7 / L11 gap in the implementation:

1. **Write-side timeout (L7).** `write_response` now wraps `write_all` + `shutdown` in `tokio::time::timeout(RESPONSE_TIMEOUT_MS, …)`. A slow-reader client at <1 byte/sec can no longer pin a per-connection task indefinitely. New const `RESPONSE_TIMEOUT_MS = 5_000` re-exported at the module + crate-operations level.
2. **Self-instrumented scrape-error counter (L11).** New counter `prudent_metrics_scrape_errors_total` bumps on every infrastructure-level failure: request read timeout, oversized request, response write timeout / I/O error, `accept()` error. 4xx outcomes (404 / 405 / 400 on malformed request) are NOT counted — those are normal HTTP semantics. `serve_forever` calls `inc_scrape_error` based on the new `handle_connection` `Result` contract (Err = infrastructure failure, Ok = well-formed response of any status).
3. **`accept()` backoff.** Replaced `tokio::task::yield_now()` with `tokio::time::sleep(Duration::from_millis(ACCEPT_BACKOFF_MS))` (`ACCEPT_BACKOFF_MS = 100`). Under genuine FD exhaustion the next `accept()` fails immediately; a real sleep prevents a tight error loop while staying responsive enough that operators alert before throughput drops.
4. **HELP-string escape function.** Prometheus text format requires `\` → `\\` and `\n` → `\n` (literal) escapes in HELP. New `escape_help(s: &str) -> Cow<'_, str>` returns `Cow::Borrowed` for the steady-state (every current HELP literal is escape-safe — verified by the `current_help_strings_are_all_escape_safe` test) and allocates only when a future HELP string contains chars that would otherwise produce invalid output.
5. **Query-string strip.** `handle_connection` strips at the first `?` before path comparison so standard Prometheus selectors (`/metrics?collect[]=foo`) still match. The path comparison stays exact-match on the stripped prefix; the request line is still bounded by `MAX_REQUEST_BYTES`.
6. **Constants re-exported at `operations::*`.** `MAX_REQUEST_BYTES`, `REQUEST_TIMEOUT_MS`, `RESPONSE_TIMEOUT_MS`, `ACCEPT_BACKOFF_MS` are now all re-exported from `prudent_admission::operations` (matching the existing `MetricsRegistry` / `MetricsServer` re-exports) so daemon binaries and tests can reach them without the `metrics::` prefix.

Plus the small `debug_assert!(v <= 2)` on `DisasterModeState::from_u8` so a future variant added without bumping the discriminant range surfaces under `cargo test` rather than silently mapping to `Normal`.

Three new scrape tests lock the behaviour: `query_string_path_still_returns_metrics`, `request_read_timeout_bumps_scrape_errors`, `successful_scrape_does_not_bump_scrape_errors`. `oversized_request_drops_connection_without_response` additionally asserts the counter bumps on the byte-cap path. Two new format tests cover the escape function (`escape_help_passes_through_safe_strings_without_alloc`, `escape_help_escapes_backslash_and_newline`) plus the smoke test on current HELP literals.

The original ADR §"Open issues" list is unchanged; the four items there (per-label breakdowns, daemon wire-up, call-site instrumentation, `/healthz`) are still load-bearing follow-ups.
