# Cached-role actor marker regression

Fixture: SEED-1111111111111111111111111111111111111111111111111111111111111111.bincode
(105 bytes, the existing RegressionVector bincode schema). It records the
public synthetic identity seed, local actor and observed elected-root projection
from the failed run. The canonical sim test deserializes and reserializes it;
the role-transition actor test consumes its identity/root inputs. No production
key, wire schema or regression encoding changed.

The scheduler seed is **1**, separate from the 32-byte identity/topology seed
named in the fixture. With the initial test's marker sequence 101, 102, ...,
seed 1 runs a late self-bootstrap refresh between markers. Root sequence
102 is then current, and the second marker at 102 is correctly rejected as
stale: accepted=1, before=1, stale_sequence=1, epoch_replay=0. This was a test
barrier defect, not a reason to weaken root replay rejection.

Markers now advance by 1000 so the one-shot bootstrap cannot consume the next
marker. The test checks the actual cached role transitions and metadata as well
as actor processing; the root projection alone is not the withdrawal assertion.
The six native tests separately verify VC admission and actual IPv6 delivery/
denial. Both native and portable marker builders use the same sequence margin.

Reproduce the fixed scenario:

    RUSTFLAGS="--cfg madsim" MADSIM_TEST_SEED=1 MADSIM_TEST_NUM=1 MADSIM_TEST_CHECK_DETERMINISM=1 cargo test --release -p prudent-mesh --features admission-trust,admission-bootstrap --lib routing::runner::role_withdrawal_tests

Run the canonical format check:

    RUSTFLAGS="--cfg madsim" cargo test --release -p prudent-sim --test sim_regression_capture cached_role_barrier_fixture

The full gate runs ten explicit scheduler seeds, including seed 1. Restoring
the original marker spacing reproduces the stale-sequence/liveness assertion.
