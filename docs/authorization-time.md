# Authorization time (ADR-0103)

Supply a live clock for an operation that can wait for source I/O, storage,
worker dispatch or a peer. A timestamp sampled before those waits cannot prove
that the evidence is still valid when the operation finishes.

```rust,ignore
use std::sync::Arc;
use prudent_core::clock::{DecisionTime, SystemClock};

let time = DecisionTime::new(Arc::new(SystemClock));
let input = VerifierInput { evidence, required_capability, time };
let claim = verifier.verify_async(input).await?;
claim.check_time()?; // after further waits, before using the result
```

This does not authenticate the system clock or establish its uncertainty.
Authenticated time, suspend/reboot continuity, authorized recovery and full
outage policy remain milestone gates (#63/#80). No raw timestamp-only
authorization overload or implicit frozen clock is provided.

`DecisionTime` shares an observed clock floor across operation clones. A later
sample cannot regress. Verification records the earliest consumed credential,
status and checkpoint deadline. Expiry is exclusive. `check_time()` checks that
captured deadline and clock floor; it does not refresh remote revocations or
recompute capability policy. `restrict_valid_until()` can only tighten a claim.
Refreshing a source cannot extend an already-verified claim or a previously
issued challenge's original authority.

The Linux native daemon shares one authority clock across admission, installed
session deadlines, signed bootstrap, and status and checkpoint refreshes.

- With `admission-trust` and `[authenticated_time]` configured, startup and
  restart require a successful Roughtime measurement against the configured
  sources. A background task refreshes the interval. While holdover remains
  valid, the new interval must overlap it. Neither published UTC bound may
  move backwards, even after expiry. A failed refresh leaves the previous
  deadline intact. Once holdover expires, decisions requiring current time
  fail until a valid measurement arrives. The daemon does not fall back to
  host time. Restart to apply changes to the time configuration.
- With the section omitted, `RegressionCheckedClock` checks host wall time.
  An operation starting below the highest observed sample fails. A later
  operation can start once the clock reaches that floor again. This mode
  provides no authenticated uncertainty bound.

Both clocks retain their observations in memory. Existing deadlines still
apply, and retired connections must negotiate again. Seeded native startup
also checks the durable status and checkpoint observation floors without
recording member activity. Restoring the entire machine can restore those
stores too. A floor check alone cannot establish current time or detect
that rollback. See [daemon startup](../crates/prudent-mesh/src/daemon/mod.rs),
[time polling](../crates/prudent-admission/src/authenticated_time.rs) and
[the outage policy](../decisions/ADR-0141-bounded-outage-policy.md).

The same context is required by membership/RAC verification, RAC request/proof,
direct poll ticks, signed bootstrap verification/fetch and mesh VC negotiation.
Poller run loops and the stock mesh daemon obtain it from their configured live
clock. Async verification, polling and signed bootstrap fetch dispatch blocking
source/storage work off the async executor. Explicit synchronous APIs remain for
blocking callers. Deterministic fixtures use a shared `FixedClock` counter and
its explicit `decision()` helper; madsim runs the same policy directly.

ADR-0106 adds a final retained-status check to membership authentication and
each cached RAC verification. Every consumed authority reference is rechecked
in a coherent local snapshot; known revocation or missing/corrupt state rejects
the decision. The retained expiry only tightens original authority. Use
`verify_rac_async` for local durability I/O on async callers; it rechecks time
after the blocking worker joins. `check_time()` itself remains temporal and
does not reread status or turn a past result into continuing authorization.

RAC backends check time inside atomic redemption, after preceding I/O and before
consuming the exact challenge snapshot. Rejection at that boundary preserves the
challenge. An expired response is suppressed even if a valid redemption already
committed; the single-use token is never resurrected. Request insertion can also
commit before its response expires, leaving an unused retained entry for normal
expiry cleanup. An expiry rejection does not imply that storage was unchanged.

Poll publication checks end-time freshness, removes members expiring during the
fetch, and commits active-set/time/generation accounting together. Failed checks
preserve the last-good publication (#57). The latest publication remains
available even if no watch receiver existed at commit time. These publication
checks do not prove downstream enforcement or existing-session withdrawal (#72).

The stock peer gate checks again after the peer-result exchange and at its local
registration commit, after mailbox capacity and registry locks are acquired.
Retained member views use the full consumed authority ceiling. A queued event's
later processing, session renewal and effective withdrawal remain #72 contracts;
there is no claim of per-packet authorization or complete 30-day outage admission.
