//! Tier 3 keystone — one revocation, every data plane (ADR-0074).
//!
//! Proves the cross-protocol binding: a single `AgentState` delta that
//! moves one member into `revoked_thumbprints` fans out to **all four**
//! heterogeneous consumer projections AND into the Prudent Mesh
//! revocation-propagation path — from the *same* delta, no per-tool
//! re-derivation.
//!
//!   tick 1 (admission): two members (alpha, bravo) both holding
//!     `mesh.peer + lora.member + service.client`. Every consumer admits
//!     both.
//!   tick 2 (revocation): bravo's thumbprint moves into
//!     `revoked_thumbprints`. Each consumer's projection of that single
//!     change is asserted, and the same thumbprint is shown to flow into
//!     the mesh `RevocationMutation` flood path.
//!
//! Deterministic (L18/L26): caller-supplied `now_ms`, seeded MeshCore
//! RNG, in-memory assertions on each agent's returned `Output`.

use std::collections::HashSet;

use prudent_interop::{agent_state, member_view, mesh_revocation_binds, SubstrateHarness};

const T1_MS: u64 = 1_700_500_000_000;
const T2_MS: u64 = 1_700_500_010_000;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_revocation_fans_out_to_every_data_plane() {
    let union = ["mesh.peer", "lora.member", "service.client"];
    let alpha = member_view(0xA1, &union);
    let bravo = member_view(0xB2, &union);
    let bravo_thumb = bravo.subject_pubkey_thumbprint;

    let harness = SubstrateHarness::new();

    // ---- tick 1: both members admitted -------------------------------
    let tick1 = agent_state(vec![alpha.clone(), bravo.clone()], T1_MS, HashSet::new(), 1);
    let r1 = harness.project(&tick1);
    assert_eq!(r1.nebula_manifests, 2, "nebula admits alpha + bravo");
    assert_eq!(r1.nebula_removals, 0, "no removals on admission tick");
    assert_eq!(r1.yggdrasil_allowed, 2, "yggdrasil allowlist holds both");
    assert!(
        r1.meshcore_rotated,
        "meshcore rotates PSK on initial membership"
    );
    assert_eq!(
        r1.meshcore_recipients, 2,
        "one PSK envelope per lora.member"
    );
    assert_eq!(r1.tor_emitted, 2, "one .auth per service.client");

    // ---- tick 2: revoke bravo — the single delta ---------------------
    let tick2 = agent_state(vec![alpha.clone()], T2_MS, HashSet::from([bravo_thumb]), 2);
    let r2 = harness.project(&tick2);

    // The SAME revocation delta fans out to every consumer:
    assert_eq!(
        r2.nebula_removals, 1,
        "nebula emits a removal marker for bravo"
    );
    assert_eq!(
        r2.yggdrasil_allowed, 1,
        "yggdrasil allowlist shrinks to alpha only"
    );
    assert!(
        r2.meshcore_rotated,
        "meshcore re-rotates the group PSK on membership churn (bravo revoked)"
    );
    assert_eq!(
        r2.tor_removed, 1,
        "tor removes bravo's authorized_clients entry"
    );

    // ---- and into the Prudent Mesh revocation flood path -------------
    assert!(
        mesh_revocation_binds(bravo_thumb),
        "revoked thumbprint must round-trip a mesh RevocationMutation and dedup in the cache"
    );
}
