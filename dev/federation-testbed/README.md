# Phase 1C.5 — 5-Site Federation Testbed

The Phase 1C exit gate per `ROADMAP §5.1` / `ADR-0029`.

## What this exercises

Five Site containers each running the `prudent-site-daemon` example
binary, wired to all four Phase 1C consumer agents (Nebula CA,
Yggdrasil allowlist, MeshCore PSK, Tor v3) against the four upstream
binaries (real `nebula-cert` + `yggdrasil` + `tor`; MeshCore via a
shell-script ingestion stub per ADR-0029 §"Upstream coverage"). The
testbed shares a `chaos.json` file across all five containers; the
chaos script flips revocation bits, each daemon re-reads the file on
its tick, ticks its poller, and projects the new state through every
agent. The measure script pairs each revocation with its first
per-Site observation and computes p95 propagation latency.

The Phase 1C exit gate: **p95 revocation propagation < 60s across all
5 Sites under a 1-revocation-per-minute chaos rate for 7 continuous
days.**

## Status

**Pre-attestation scaffold.** This directory holds the runnable plan +
all the orchestration scripts. The actual 7-day run is per-release
manual; an operator drives `run-7-day.sh` on real infrastructure and
records the pass via the attestation discipline below (mirrors the
Phase 1B.5 walt.id interop pattern at `dev/walt-id-interop/`).

A 1-hour smoke variant (`run-smoke.sh`) is callable on any maintainer
machine with Docker + the workspace built.

## Architecture

```
                 ┌────────────────────────────┐
                 │ admin host (any machine)    │
                 │  bootstrap.sh               │
                 │  chaos.sh (rate driver)     │
                 │  measure.sh (--watch)       │
                 └─────────┬──────────────────┘
                           │ writes
                ┌──────────▼───────────┐
                │  shared volume        │
                │  chaos.json           │
                │  chaos.log            │
                │  site-logs/*.log      │
                │  measurements.jsonl   │
                │  p95.json             │
                └──┬──┬──┬──┬──┬───────┘
                   │  │  │  │  │
              ┌────▼──▼──▼──▼──▼────┐
              │ 5 × Site containers │
              │ prudent-site-daemon │
              │   ↓                 │
              │ NebulaAgent         │
              │ YggdrasilAgent      │
              │ MeshCoreAgent       │
              │ TorAgent            │
              │   ↓                 │
              │ apply-*.sh tails    │
              │ (logs ingestion)    │
              └─────────────────────┘
```

## Files

- `Dockerfile.site` — builds one Site image carrying `prudent-site-daemon`
  + the four upstream binaries (Nebula + Yggdrasil + Tor; MeshCore as a
  shell stub).
- `docker-compose.yml` — 5 Site services on one bridge network; shared
  `chaos` + `logs` named volumes.
- `scripts/`:
  - `bootstrap.sh` — generates per-Site `configs/siteN/config.json`
    files + seeds an empty `chaos.json`. Idempotent.
  - `chaos.sh` — appends revocation events to `chaos.json` + logs each
    event with epoch-ms to `chaos.log`. Supports one-shot or
    rate-driven mode.
  - `measure.sh` — pairs `chaos.log` events with first per-Site
    observation from each Site daemon's stdout log; emits
    `measurements.jsonl` (per-event) + `p95.json` (rolling p95). Pass /
    fail gate at `gate_pass: true` when p95 < 60_000 ms.
  - `run-smoke.sh` — 1-hour smoke (CI-callable; cross-platform Docker).
  - `run-7-day.sh` — full gate (per-release manual; 7 days calendar time).
  - `site-entrypoint.sh` — Docker `ENTRYPOINT`; spawns the daemon +
    the four per-agent apply trampolines.
  - `apply-{nebula,yggdrasil,meshcore,tor}.sh` — agent emission
    trampolines. 1C.5 ships them as logging stubs (record per-file
    ingestion events to `/var/log/prudent/<agent>.log`). Real
    upstream-binary invocation is a Phase 1D follow-up tracked in
    ADR-0029.

## Running the smoke

```bash
cd $(git rev-parse --show-toplevel)
dev/federation-testbed/scripts/run-smoke.sh
```

Default settings: 1 hour duration, 1 revocation/min, p95 target 60_000 ms.
Override via env: `SMOKE_DURATION_SECS=300 CHAOS_RATE=2 ./run-smoke.sh`.

A passing smoke prints `=== SMOKE PASSED — p95 NNNms < target 60000ms ===`.

## Running the 7-day gate

```bash
dev/federation-testbed/scripts/run-7-day.sh
```

After a clean run, record the attestation:

```bash
git rev-parse HEAD                              > dev/federation-testbed/last-pass.txt
docker image inspect prudent/site:1c --format='{{.Id}}' >> dev/federation-testbed/last-pass.txt
cp .shared/p95.json                              dev/federation-testbed/last-pass-p95.json
cp .shared/measurements.jsonl                    dev/federation-testbed/last-pass-measurements.jsonl
git add dev/federation-testbed/last-pass*
git commit -m "attest: Phase 1C.5 7-day gate pass (p95 ${P95}ms)"
```

If the 7-day run fails (p95 > 60s OR a daemon crash OR a chaos event
not propagating to any Site within the window), capture the failure
into a `failures/SEED-<hex>/` tarball with `chaos.log` +
`site-logs/` + `measurements.jsonl` and file an issue.

## Known scope omissions (Phase 1D follow-ups)

The 1C.5 testbed is a measurement instrument, not a production
deployment template. Specifically deferred:

- **Real upstream-binary invocation.** The `apply-*.sh` trampolines
  currently log per-file ingestion; they don't call `nebula-cert sign`
  / `yggdrasil-cli` / `tor` `RELOAD`. Validating end-to-end through
  the real tools is Phase 1D operational work.
- **Real cross-Site federation chains.** Each Site daemon registers
  the full 100-member roster directly. A real federation would
  propagate VC issuance via X-Site TC chains; 1C.5 shortcuts that to
  isolate the revocation-propagation measurement.
- **`tc qdisc` WAN-latency emulation.** The `docker-compose.yml`
  declares a bridge network without per-container latency injection.
  Adding `tc qdisc add dev eth0 root netem delay 50ms 10ms` at
  container start would tighten the realism; deferred to Phase 1D.
- **Real upstream `--ignored` integration tests.** The per-agent
  `*_e2e.rs` `#[ignore]`-gated upstream tests (Nebula / Yggdrasil /
  Tor) live in the workspace test suite; running them as part of
  `run-smoke.sh` would extend the smoke duration meaningfully.
  Available via `cargo test --features <feature> --test <name> -- --ignored`.
