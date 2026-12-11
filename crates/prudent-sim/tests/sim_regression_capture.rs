//! Phase 0.C Step 4 — regression-vector capture smoke test.
//!
//! Tooling-only proof that the bincode round-trip used by the
//! workspace-level seed-regression hook (see
//! `spec/vectors/sim-regressions/README.md`) actually works. The
//! deliverable for Phase 0.C is the plumbing, not a fully-tested-on-
//! real-failures system — this test demonstrates that **given** a
//! `(top_seed, fleet_state)` pair, we can serialize and deserialize
//! it byte-identically.
//!
//! Approach:
//! 1. Construct a fleet state that will **not** converge — three
//!    nodes, no links wired between them, so the fleet remains
//!    three-island and `await_convergence` times out.
//! 2. After the bounded convergence attempt fails, take a snapshot of
//!    the fleet state's externally-observable shape (each node's
//!    `elected_root` from its [`prudent_sim::runner::TreeSnapshotLike`]
//!    projection).
//! 3. Wrap that into a [`RegressionVector`] keyed on the original
//!    `top_seed`, bincode-serialize it, deserialize, assert equality.
//!
//! The [`RegressionVector`] schema **is the contract** the CI hook
//! emits — keeping it in this test means the contract is exercised on
//! every PR even before a real failing seed lands. The CI hook in
//! `dev/capture-madsim-regression.sh` writes a payload of the same
//! shape (or, for `Phase 0.C plumbing`, an opaque blob; the schema
//! shape can be normalised once a real failing seed is captured).
//!
//! `#[cfg(madsim)]`-gated because virtual-time scheduling makes the
//! 'won't converge' bounded-timeout deterministic. Under default
//! tokio the same path also passes, but the gating matches the lane
//! the CI hook fires on.
//!
//! The original capture smoke test is `#[ignore]` by default, not a
//! routine CI gate. The pinned cached-role fixture format check below is
//! non-ignored and runs in the madsim workspace lane. Run the smoke test with:
//!
//! ```bash
//! RUSTFLAGS="--cfg madsim" cargo test -p prudent-sim \
//!   --test sim_regression_capture -- --ignored
//! ```

#![cfg(madsim)]

use std::time::Duration;

use prudent_sim::aggregator::AggregatorConfig;
use prudent_sim::fleet::{Fleet, FleetConfig};
use prudent_sim::link::LinkKind;
use prudent_sim::runner::{StubTreeRunner, StubTreeRunnerConfig, TreeSnapshotLike};
use prudent_sim::PubkeyThumbprint;

/// Phase-0.C regression-vector schema.
///
/// **Stability.** This shape is what the workspace-level CI hook
/// produces under `spec/vectors/sim-regressions/SEED-{hex}.bincode`.
/// Future widenings (Phase 1+ runner state, counters, mesh topology)
/// extend the schema *additively* — adding fields with `#[serde(default)]`
/// is fine; reordering or removing fields invalidates every committed
/// regression vector.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct RegressionVector {
    /// The `top_seed` that produced the failure. Captured verbatim so
    /// a re-run pinned at this seed reproduces the same identity
    /// derivation tree.
    top_seed: [u8; 32],
    /// Each node's externally-observable elected root, captured at
    /// the moment of failure. The inner pair is the raw 32 bytes of
    /// the node's own thumbprint followed by `Option<[u8; 32]>` for
    /// the elected root (`None` means the node never elected
    /// anything). Stored as raw bytes so the schema does not depend
    /// on `PubkeyThumbprint` impling `Serialize` — the framework
    /// types stay non-serializable.
    elected_roots: Vec<([u8; 32], Option<[u8; 32]>)>,
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
#[ignore]
async fn regression_vector_roundtrips_bincode() {
    let top_seed = [0xDEu8; 32];
    let cfg = FleetConfig::<StubTreeRunner> {
        top_seed,
        runner_cfg: StubTreeRunnerConfig {
            advert_interval: Duration::from_millis(100),
        },
        aggregator: AggregatorConfig {
            checkpoint_interval: Duration::from_millis(500),
            stability_window: 2,
            csv_out: None,
            ..AggregatorConfig::default()
        },
        mailbox_capacity: 64,
        default_link_kind: LinkKind::Ethernet,
        report_interval: Duration::from_millis(200),
    };

    let mut fleet = Fleet::<StubTreeRunner>::spawn(cfg);
    // 3 nodes, no links wired — three islands by construction.
    let n: u32 = 3;
    let mut ids: Vec<PubkeyThumbprint> = Vec::with_capacity(n as usize);
    for idx in 0..n {
        ids.push(fleet.spawn_node(idx));
    }

    // Bounded convergence attempt — expected to time out because no
    // links are wired.
    let convergence = fleet
        .await_convergence(
            Duration::from_secs(2),
            Duration::from_millis(500),
            Duration::from_millis(100),
        )
        .await;
    assert!(
        convergence.is_err(),
        "disconnected fleet must NOT converge (this proves the capture path is exercised)"
    );

    // Capture the externally-observable failure state into the
    // regression-vector schema. Raw bytes only — the framework's
    // `PubkeyThumbprint` is not `Serialize`, and we want to keep it
    // that way (the wire-format-equivalent path lives in
    // `crates/identity/` when it lands).
    let elected_roots: Vec<([u8; 32], Option<[u8; 32]>)> = ids
        .iter()
        .map(|thumb| {
            let root_bytes = fleet
                .snapshot(*thumb)
                .and_then(|snap| snap.elected_root())
                .map(|t| t.0);
            (thumb.0, root_bytes)
        })
        .collect();
    let vector = RegressionVector {
        top_seed,
        elected_roots,
    };

    // Round-trip through bincode. This is the same serialization the
    // CI hook would write to `spec/vectors/sim-regressions/SEED-*.bincode`.
    let encoded = bincode::serialize(&vector).expect("bincode encode");
    assert!(
        !encoded.is_empty(),
        "encoded regression vector must be non-empty"
    );
    let decoded: RegressionVector = bincode::deserialize(&encoded).expect("bincode decode");
    assert_eq!(
        decoded, vector,
        "regression vector must round-trip byte-identically"
    );

    // Belt-and-suspenders: the seed survives the round-trip verbatim.
    assert_eq!(decoded.top_seed, top_seed);

    let _ = fleet.shutdown().await;
}

/// Pinned actor fixture from the seed-1 cached-role regression. Preserve the
/// existing canonical format and require byte-equality, not a lookalike blob.
#[test]
fn cached_role_barrier_fixture_uses_the_canonical_regression_schema() {
    let bytes=include_bytes!("../../../spec/vectors/sim-regressions/SEED-1111111111111111111111111111111111111111111111111111111111111111.bincode");
    let vector: RegressionVector =
        bincode::deserialize(bytes).expect("canonical regression fixture");
    assert_eq!(vector.top_seed, [0x11; 32]);
    assert_eq!(vector.elected_roots.len(), 1);
    assert_eq!(vector.elected_roots[0].1, Some(vector.elected_roots[0].0));
    assert_eq!(bincode::serialize(&vector).unwrap().as_slice(), bytes);
}
