//! Tier 3 (follow-up) — gateway node: one credential honored across data-plane boundaries.
//!
//! The L15 cross-binding thesis at the consumer layer: a single member
//! holding capabilities for multiple data planes is admitted to all of
//! them under the **same** identity, and a verifier holding that identity
//! can cross-bind the member across planes because the join key —
//! `hex_lower(pubkey_thumbprint)` — is identical everywhere.
//!
//! A "gateway" member holds `mesh.peer + lora.member + service.client`,
//! so it is simultaneously a Prudent Mesh peer, a MeshCore PSK recipient,
//! and a Tor v3 client. This test asserts:
//!
//!   1. The gateway's thumbprint-hex is the join key present in BOTH the
//!      MeshCore recipient set and the Tor client set (Nebula/Yggdrasil
//!      use sub-key projections of the same identity).
//!   2. Revoking the gateway in the admission substrate ejects it from
//!      every plane consistently — its thumbprint-hex moves into Tor's
//!      removed set and MeshCore re-rotates the group PSK on its
//!      departure.
//!
//! Contrast with `revocation_fanout` (which asserts fan-out *counts*):
//! this asserts the *identity* is the consistent cross-plane key (L15).

use std::collections::HashSet;

use prudent_interop::{agent_state, member_view, thumb_hex, SubstrateHarness};

const T1_MS: u64 = 1_700_600_000_000;
const T2_MS: u64 = 1_700_600_010_000;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gateway_credential_is_one_identity_across_planes_and_revokes_everywhere() {
    // A gateway member spanning all three data planes, plus a mesh-only
    // member for contrast (it must NOT appear in the MeshCore/Tor planes).
    let gateway = member_view(0x6A, &["mesh.peer", "lora.member", "service.client"]);
    let mesh_only = member_view(0x11, &["mesh.peer"]);
    let gw_hex = thumb_hex(gateway.subject_pubkey_thumbprint);
    let mesh_only_hex = thumb_hex(mesh_only.subject_pubkey_thumbprint);
    let gw_thumb = gateway.subject_pubkey_thumbprint;

    let harness = SubstrateHarness::new();

    // ---- tick 1: gateway admitted to every plane it has scope for ----
    let tick1 = agent_state(
        vec![gateway.clone(), mesh_only.clone()],
        T1_MS,
        HashSet::new(),
        1,
    );
    let r1 = harness.project(&tick1);

    // L15 cross-binding: the SAME thumbprint-hex is the join key in both
    // the MeshCore and the Tor projection.
    assert!(
        r1.meshcore_recipient_ids.contains(&gw_hex),
        "gateway thumbprint-hex missing from MeshCore recipients: {:?}",
        r1.meshcore_recipient_ids
    );
    assert!(
        r1.tor_emitted_ids.contains(&gw_hex),
        "gateway thumbprint-hex missing from Tor clients: {:?}",
        r1.tor_emitted_ids
    );
    // The mesh-only member has neither lora.member nor service.client, so
    // it is absent from those planes — the boundary is scope-respecting,
    // not all-or-nothing.
    assert!(
        !r1.meshcore_recipient_ids.contains(&mesh_only_hex),
        "mesh-only member leaked into the MeshCore plane"
    );
    assert!(
        !r1.tor_emitted_ids.contains(&mesh_only_hex),
        "mesh-only member leaked into the Tor plane"
    );

    // ---- tick 2: revoke the gateway — ejected from every plane --------
    let tick2 = agent_state(vec![mesh_only.clone()], T2_MS, HashSet::from([gw_thumb]), 2);
    let r2 = harness.project(&tick2);

    assert!(
        r2.tor_removed_ids.contains(&gw_hex),
        "gateway not removed from the Tor plane on revocation: {:?}",
        r2.tor_removed_ids
    );
    assert!(
        r2.meshcore_rotated,
        "MeshCore did not re-rotate the group PSK on the gateway's departure"
    );
    // And it is gone from the live Tor client set.
    assert!(
        !r2.tor_emitted_ids.contains(&gw_hex),
        "revoked gateway still present in the Tor client set"
    );
}
