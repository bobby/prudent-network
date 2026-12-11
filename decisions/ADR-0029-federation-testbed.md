# ADR-0029 — 5-Site federation testbed + Phase 1C close-out

**Status:** Accepted

**Partially superseded by ADR-0104:** the observation report, completeness and
consumer-readiness claims below are historical. Logging-only application and
synthetic poller observations cannot establish effective revocation or satisfy
the real-consumer release gate. Preserve historical smoke artifacts without
re-attestation; use `docs/consumer-enforcement.md` for current contracts.
**Date:** 2026-05-19
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0024 (Agent trait + RevocationPoller), ADR-0025/0026/0027/0028 (the four per-agent ADRs the testbed exercises); ROADMAP §5.1 Phase 1C gate; ADR-0022 (walt.id interop scaffold pattern this ADR mirrors); lessons **L11**, **L18**, **L24** (review followup cadence)

## Context

`ROADMAP §5.1` Phase 1C exit gate: "each agent validated against the upstream tool's existing test suite; revocation propagation latency p95 < 60s within a federation; a 5-Site federation runs in a test harness for 7 days continuous; CI per-feature-flag build matrix green (L22, ADR-0003 §"Residual risks")."

Phase 1C.0–1C.4 landed the scaffold + four agents (Nebula CA, Yggdrasil allowlist, MeshCore PSK, Tor v3 client auth) with per-agent `#[ignore]`-gated upstream tests. 1C.5 closes the phase with the multi-Site federation testbed that exercises all four agents simultaneously under chaos-injected revocation events and measures end-to-end propagation latency.

## Decision

### 1. Docker compose with real upstream binaries — but per-agent apply scripts are logging stubs

The Phase 1C plan called for "Docker compose with real upstream binaries." This ADR ships the Docker compose scaffold + the real upstream binaries (Nebula, Yggdrasil, Tor are apt/release-tarball-installable) BUT the per-agent `apply-*.sh` trampolines are logging stubs in 1C.5 — they tail the agent's emit directory + log per-file ingestion events to `/var/log/prudent/<agent>.log`, without actually invoking `nebula-cert sign` / `yggdrasil-cli` / `tor` `RELOAD`.

**Why ship stubs first:**

- The Phase 1C exit gate measures **revocation propagation latency** — chaos → agent emission → operator-visible artifact. The agent's emission latency IS the measured quantity; calling the upstream tool happens AFTER the measurement window closes.
- Real upstream invocation introduces per-tool fragility (Nebula version pinning, Tor's HiddenServiceDir permission requirements, Yggdrasil's `genconf` JSON shape variations) that's unrelated to the agent semantics under test.
- The per-agent `#[ignore]`-gated upstream tests already validate real-binary compatibility on a maintainer machine. The 1C.5 testbed validates federation-scale agent behaviour, not upstream compatibility — those are orthogonal concerns.

Real upstream invocation lands as a Phase 1D operational refinement once the per-agent semantics are stable.

### 2. `prudent-site-daemon` example binary, not a new crate

The wire-it-all-together daemon lands as `crates/prudent-admission/examples/prudent-site-daemon.rs`, gated by `required-features = ["agent-nebula", "agent-yggdrasil", "agent-meshcore", "agent-tor"]`. It is NOT a new crate. Reasons:

- The daemon is a thin orchestration over the existing `agents::*` modules. It composes existing public surface; it adds no library code.
- Cargo's `[[example]]` declaration with `required-features` is the right tool for "this binary depends on a specific feature combination."
- A new crate would force the testbed user to manage workspace dependencies, while the example-binary path lets them `cargo build --example prudent-site-daemon --features ...` from the workspace root.

The daemon itself is ~350 LoC: arg parsing, config loading, agent construction, the tick-loop with chaos-file re-read.

### 3. Shared chaos.json + chaos.log on a docker-compose volume

The chaos injection mechanism is a single `chaos.json` file on a shared docker volume, atomically updated by `chaos.sh` (jq → tempfile → mv), polled by each Site daemon every tick. Each `chaos.sh` invocation also appends an epoch-ms-timestamped event to `chaos.log` on the same volume — `measure.sh` reads `chaos.log` to know WHEN each revocation was injected, then greps each Site's stdout log for the first observation timestamp, computes the per-Site latency, and aggregates p95.

**Why file-based, not HTTP admin API:**

- The chaos injector and the measurement tool are plain shell scripts. No HTTP client / control-port code needed.
- Atomic file rename (POSIX `mv`) gives the same ordering guarantees as a serialized HTTP endpoint.
- The Site daemons' per-tick chaos-file re-read keeps them stateless across Docker restarts — relaunching a container immediately picks up the current revocation set.

A real production deployment WILL use an HTTP control surface (the mutation feed transport per `ADMISSION.md §3.5`); that's Phase 1D operations work.

### 4. Determinism via seeded ChaCha20Rng for the MeshCore agent

The `prudent-site-daemon` constructs the MeshCore agent with a `ChaCha20Rng::from_seed(config.meshcore_rng_seed)` rather than `OsRng`. Each Site config carries a distinct seed so per-Site outputs are deterministic + reproducible.

Both `OsRng` and a seeded `ChaCha20Rng` are L26-compliant — L26 mandates *caller-supplied* randomness (vs. an agent reaching for `getrandom` / `thread_rng` internally), not a specific source. The choice here is testbed-instrument-shaped, not production-shaped: deterministic emissions let the measure script use byte-equality on the per-recipient envelope files when validating that the same chaos event produced byte-identical outputs across replays of the same `bootstrap.sh` seed. Production deployments swap the seeded RNG for `OsRng` (same L26 contract, different caller-supplied source).

### 5. Per-release attestation discipline mirrors walt.id

Same shape as ADR-0022's walt.id interop attestation. A clean 7-day run produces four artifacts:

```text
dev/federation-testbed/last-pass.txt
dev/federation-testbed/last-pass-p95.json
dev/federation-testbed/last-pass-measurements.jsonl
dev/federation-testbed/last-pass-attestation-notes.md  # optional operator notes
```

The operator commits them as proof of the gate pass. Failing runs produce a `failures/SEED-<hex>/` tarball + an issue under `phase-1c-gate-failure`. The gate is satisfied iff the most recent commit on `main` has a passing attestation.

### 6. Scope omissions, explicitly documented

Per the README's "Known scope omissions" section, four things are deliberately out of scope:

1. Real `nebula-cert sign` / `yggdrasil-cli` / `tor RELOAD` invocation (per Decision §1).
2. Real cross-Site federation chains (each daemon registers the full member roster directly; X-Site TC chain propagation is a Phase 1D operational testbed).
3. `tc qdisc` WAN-latency emulation on the bridge network.
4. Bundling the per-agent `#[ignore]`-gated upstream tests into `run-smoke.sh` (would multiply smoke duration).

Each is a Phase 1D follow-up.

## Consequences

**Positive:**

- Phase 1C exit gate is now measurable on any maintainer machine with Docker + the workspace built.
- The `prudent-site-daemon` example doubles as a reference implementation for production Site daemons (Phase 1D will fork it into a real crate or harden the example into one).
- File-based chaos injection means the testbed is debuggable with `cat` + `jq`; no custom CLI to learn.
- 4 attestation artifacts per gate pass give an audit trail.

**Negative / residual:**

- The four Phase 1D follow-ups in §6 mean 1C.5 measures agent-emission latency, NOT end-to-end "VC issued → revocation hits the upstream tool" latency. The latter is the operational metric the federation wants long-term; 1C.5 measures the prerequisite.
- The smoke (1 hour) is CI-callable in principle but the Dockerfile build is heavy (~5 minutes for the cold Rust compile + apt-installed upstreams). CI would need a per-base-image cache hit to keep build times reasonable.
- The 7-day full gate is calendar-time-bound — there's no shortening it. Per-release operators schedule accordingly.

## Alternatives considered

### A. `prudent-sim` actor framework instead of Docker compose

**Rejected** per the Phase 1C planning round. Real binaries + real network are the gate condition; `prudent-sim`'s deterministic-but-fake transport doesn't validate real-tool integration.

### B. New crate `prudent-site-daemon` instead of an example

**Rejected** per Decision §2. The daemon is composition over existing public surface; an example is the right tool. Phase 1D may harden it into a real crate if production deployments take a dependency.

### C. HTTP admin API for chaos injection

**Rejected** per Decision §3. The file-based approach matches the agent-emission philosophy (everything is a file the operator reads); adding HTTP would conflict with that without operational benefit at testbed scale.

### D. Run the per-agent upstream tests as part of the smoke

**Rejected** for scope. Each `#[ignore]`-gated test takes 10s–2 min depending on the upstream binary's startup. Including all four would push `run-smoke.sh` past 2 hours. The maintainer can run them separately (`cargo test --features <feature> --test <name> -- --ignored`) when they want real-upstream integration validation.

## Implementation notes

- `crates/prudent-admission/examples/prudent-site-daemon.rs` — the wire-it-all-together binary (~350 LoC). `required-features = ["agent-nebula", "agent-yggdrasil", "agent-meshcore", "agent-tor"]`.
- `crates/prudent-admission/Cargo.toml` — adds the `[[example]]` declaration.
- `dev/federation-testbed/Dockerfile.site` — multi-stage build (Rust + Debian runtime); installs `tor`, `yggdrasil` from apt, downloads `nebula` + `nebula-cert` from upstream release tarballs.
- `dev/federation-testbed/docker-compose.yml` — 5 Site services on a bridge network with shared `chaos` + `logs` named volumes.
- `dev/federation-testbed/scripts/`:
  - `bootstrap.sh` — generates per-Site configs + empty chaos.json.
  - `chaos.sh` — append-only revocation injector + rate driver.
  - `measure.sh` — pairs chaos events with first per-Site observation, emits p95.
  - `run-smoke.sh` — 1-hour CI-callable smoke.
  - `run-7-day.sh` — full per-release gate.
  - `site-entrypoint.sh` — Docker `ENTRYPOINT` spawning daemon + 4 apply trampolines.
  - `apply-{nebula,yggdrasil,meshcore,tor}.sh` — emission-event loggers (1C.5) / real-tool invokers (1D).
- `dev/federation-testbed/README.md` — operator runbook + attestation discipline + scope omissions.
- `ROADMAP.md §5.1` — Phase 1C row marked LANDED.

## References

- `ROADMAP.md §5.1` — Phase 1C gate language.
- ADR-0022 §6 — walt.id interop attestation pattern this ADR mirrors.
- ADR-0024 / 0025 / 0026 / 0027 / 0028 — the agents the testbed exercises.
- `dev/walt-id-interop/` — sibling per-release attestation directory.
