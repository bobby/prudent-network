# Synthetic federation observation testbed

ADR-0104 supersedes the earlier gate/readiness claims in ADR-0029. This
instrument drives five mock Site rosters, observes poller revocation deltas and
projects artifacts through the four adapter agents. The apply scripts **only log
filenames**. Installing upstream binaries in an image does not run them or prove
that they deny a revoked member's traffic.

The full consumer obligations are in
[`docs/consumer-enforcement.md`](../../docs/consumer-enforcement.md). Actual
upstream application, receiver acknowledgements, retained-credential denial,
existing-session behavior, outage recovery and the physical pilot remain open.

## Run an observation smoke

Prerequisites: Docker Compose, Python 3.10+, Bash and jq. From the repository root:

```sh
dev/federation-testbed/scripts/run-smoke.sh
```

The default run produces synthetic revokes at one per minute for one hour, stops
the chaos producer, allows the final 60-second observation window to drain and
collects a final report. The script exits successfully only for a complete
passing **observation** report. Success says `OBSERVATION SMOKE PASSED` and
`enforcement not measured`. Change duration/rate/threshold explicitly:

```sh
SMOKE_DURATION_SECS=300 CHAOS_RATE=2 dev/federation-testbed/scripts/run-smoke.sh
```

`run-7-day.sh` extends the same instrument to seven days. It is an observation
soak, not the real-consumer release gate. Neither command has been run as part
of ADR-0104; the CLI's regression fixtures use synthetic local logs.

## Inputs and correlation

`bootstrap.sh` creates `configs/site0` through `configs/site4`, a mock
100-member roster and `.shared/chaos.json`. Each Compose Site appends JSON tick
records to `.shared/site-logs/did_web_siteN.testbed.log`. The host-side
`chaos.sh` updates the shared revoked set and appends decisions to
`.shared/chaos.log`. No real federation chains, authoritative status feed or
application traffic are exercised.

`measure.sh` invokes the stdlib-only `scripts/measure.py`. One-shot exits:

- **0:** complete passing poller observations;
- **1:** incomplete coverage, rejected input, no events or failed latency target;
- **2:** configuration/output failure.

Always require both a successful exit and `observation_gate_pass: true` from
that invocation. An unwritable report destination cannot invalidate an old file;
its failed invocation is never a success. The summary is atomically replaced;
a collection-incomplete marker invalidates an earlier success before reading.
There is one report writer in the smoke. Do not run an additional writer against
the same report paths.

`measure.sh --watch` retries every 60 seconds, including after a failed sample.
For a different topology set `EXPECTED_SITES` to comma-separated Site DIDs:

```sh
EXPECTED_SITES=did:web:site0.testbed,did:web:site1.testbed \
  dev/federation-testbed/scripts/measure.sh
```

The default expected roster is **all five Compose Sites**. It is never inferred
from logs present. `CHAOS_LOG`, `SITE_LOGS_DIR`, `OUT_RECORDS`, `OUT_P95` and
`P95_TARGET_MS` can override paths/threshold. The old `SITE_LOG_GLOB` inference
and generic `gate_pass` field are removed.

Only the JSON `revoked_this_tick` field counts as observation. Match its first
timestamp at or after an effective revoke and strictly before the next restore.
Repeated revoke requests while already revoked count as no-ops. A later
restore/revoke needs a new observation; a prior match cannot satisfy it. A
restore that a Site never sees can therefore produce a missing observation,
which must not be hidden. Missing logs/outcomes, malformed/truncated JSON,
wrong-Site lines, clock regression and ambiguous same-time restore boundaries
fail the report. Inputs have explicit line/byte/count and retained-memory caps;
seven days at the default rate/cadence fit those caps.

The synthetic clocks are comparable host/container epoch clocks. The instrument
detects observed regressions but does not authenticate clocks, prove remote
ordering for equal-millisecond events or establish real federation latency.

## Outputs and evidence limits

`.shared/measurements.jsonl` includes every effective revoke/expected-Site pair,
with `outcome: observed` or `missing`; missing timestamps/latencies are null.
`.shared/p95.json` follows
[`observation.schema.json`](observation.schema.json). Its versioned summary has:

- `measurement: poller_observation`, `enforcement: not_measured`;
- expected Sites/events/pairs, observed/missing counts and missing Site names;
- input errors and a separate count of reported agent failures;
- nearest-rank p95 only when coverage is complete and inputs are valid;
- `observation_gate_pass`, requiring nonzero events, complete coverage, no input
  errors and p95 strictly below `target_ms` (default 60,000).

Agent failures remain visible even when poller observation succeeds. They do not
turn this report into projection or enforcement evidence. No output claims that
a consumer applied a configuration. The JSON Schema also describes the explicit
failed/incomplete report used when collection cannot produce a full summary.

Run the actual shell/CLI regression fixtures without Docker:

```sh
python3 -m unittest discover -s dev/federation-testbed/tests -v
```

CI runs these fixtures, including missing Sites/observations, stale prior
success, correlation, malformed data and p95 boundaries. It does not start
upstream consumers or replace their required traffic fixtures.

The Rust Tokio CI lane additionally builds the real example and runs
`check-example-observation.py --daemon target/release/examples/prudent-site-daemon`.
This launches the actual verifier-free mock-view daemon, waits for successful
projection, revokes a synthetic member, and feeds its original JSON output into
the measurement CLI. It covers the real emitter/reader contract and the emitted
Nebula removal intent; it still does not exercise an upstream consumer.

## Historical reports

`last-pass.txt`, `last-pass-p95.json` and `last-pass-measurements.jsonl` retain
their original contents. They were produced by the old parser and the
logging-only apply path. The old parser omitted missing Sites/observations and
used an unrestricted text match. Those artifacts establish neither complete
observation, actual consumer enforcement nor a seven-day release gate. They
have not been regenerated, relabeled as new runs or re-attested.

For a new observation run, archive the exact source commit, image ID, configured
expected roster, raw chaos/Site logs and both current outputs under a distinct
run directory. Label it **synthetic poller observation**. Failures must retain
missing outcomes and errors. For actual pilot/security readiness use the
consumer enforcement fixture and evidence requirements linked above.
