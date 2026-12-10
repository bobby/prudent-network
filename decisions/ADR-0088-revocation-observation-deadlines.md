# ADR-0088 — Measure revocation observation before the deadline

**Status:** Accepted
**Date:** 2026-12-10
**Related:** #75, #23, #24, ADR-0060; L11, L12, L18, L19, L22, L26

## Evidence and scope

On the milestone branch before this change, the isolated 200-node debug test
failed with 11/200 recipients observed after 2.279 seconds against its two-second
budget. Changing only the fixture's AEM cadence from 50 ms to the production
steady-state 30 seconds produced a *passing* test that reported just 100/200
recipients after 3.326 seconds. The final assertions sampled the caches again
after the deadline and accepted late arrivals. Neither result is a reliable
measurement of the asserted two-second gate.

The fixture also slept 50 ms instead of proving that all PeerUp events had been
processed. The production runner asynchronously signs its bootstrap root
announcement, even when its election timer is 30 seconds. Debug cryptography,
startup work, and the accidental 600-times-normal AEM cadence compete for runner
locks. Waiting on those locks could make a scan exceed the deadline; checking
the clock only after the full scan did not bound observation.

This is a routing-observation fixture. Its fictional-origin injection deliberately
bypasses the admission/QUIC boundary. Seeing a mutation ID is not proof that a
credential was revoked, its signer was authorized, a session was closed, or a
consumer enforced the change. Real enforcement measurements remain separate
milestone gates. No lost-delivery production defect has been demonstrated by
this investigation.

## Decision

- Use the production steady-state AEM cadence, keeping the intended quiet
  routing fixture. Do not disable the production bootstrap code or replace
  the runner with a mock.
- Before measuring, wait for each ring node's production snapshot to report
  both direct peers. Setup has its own timeout; a setup failure fails the test.
  This is a topology-readiness barrier, not a claim that routing has converged.
- Start the propagation deadline before mailbox injection. Bound injection
  and the complete cache-observation loop with Tokio timeouts. Use Tokio's
  clock so madsim virtualizes the same code.
- Keep a monotonic per-recipient observation bitmap. Check the clock after
  lock-taking queries before recording receipt. Missing recipients stay missing
  after the deadline; never make a late rescan the passing assertion.
- Preserve the original propagation budgets: 200 nodes/2 seconds, 1k/30 seconds,
  5k/150 seconds, 10k/360 seconds. Setup time is explicitly excluded. The large
  ignored fixtures remain benchmarks to rerun on suitable hardware, not proof
  of an enforcement or production-latency gate.
- Keep fixture memory linear in node count. Query only unobserved recipients;
  no parallel per-node index or per-recipient task fleet is introduced.

The late-receipt regression uses the real mailbox and cache. It first times out
with a missing recipient, then delivers that mutation and proves actual receipt,
then checks that the original expired deadline still cannot succeed. Run it and
the ring test under deterministic simulation as well as Tokio.

## Determinism coverage correction

Inspection of `madsim 0.2.34`'s `Builder::run` found that enabling
`MADSIM_TEST_CHECK_DETERMINISM` returns directly into `check_determinism` and
ignores `count`. The previous combined flags checked one seed twice, regardless
of `MADSIM_TEST_NUM=10`. `dev/run-madsim-tests.sh` now invokes cargo once for
each explicit seed, checking determinism on each. CI runs the wrapper, preserves
its full output, and emits the existing capture marker on failure. A failed seed
stops the run; these are distinct schedules, not retries of a failure.

## Verification commands

```sh
cargo test -p prudent-mesh --all-features --test revocation_propagation -- --nocapture
cargo nextest run --workspace --release --all-features --profile ci
dev/run-madsim-tests.sh --release -p prudent-mesh --features group --test revocation_propagation -- --nocapture
cargo test --release -p prudent-mesh --test revocation_propagation revocation_propagates_to_all_1000_nodes -- --exact --ignored --nocapture
```

Before this fix, optimized success and debug failure could conceal both startup
interference and a false-positive timing assertion. Report the build profile,
runtime, topology, observed/expected count, budget, poll interval, and AEM tick
count with any new measurement. Do not merge incomplete samples into latency
percentiles or raise deadlines merely to make a failing measurement disappear.

## Results on the implementation host

The corrected debug fixture observed all 200 recipients before the unchanged
2-second deadline (381 ms in the full targeted suite); optimized observation
was 29 ms. The optimized 1k benchmark observed 1000/1000 in 255 ms against
30 seconds, with a 250 ms poll interval. These are observation samples on this
host, not exact delivery timestamps or portable production latency promises.
All ten explicit workspace seeds passed with determinism checking. The
late-receipt regression passed in both runtimes. Larger 5k/10k gates were not
rerun by this change.
