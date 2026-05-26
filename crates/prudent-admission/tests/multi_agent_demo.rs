//! Demo 4 — one credential, four data planes.
//!
//! Drives all four `prudent-admission` consumer agents (Nebula,
//! Yggdrasil, MeshCore, Tor) off the **same** `AgentState`, showing
//! how a single VC issuance is projected into four production config
//! artifacts. Two ticks:
//!
//!   tick 1 (admission):  two members (alpha, bravo) both holding
//!     `mesh.peer + lora.member + service.client`. Every agent emits
//!     its per-member artifact.
//!
//!   tick 2 (revocation): bravo's thumbprint moves from `members`
//!     into `revoked_thumbprints`. Each agent's projection of the
//!     change is asserted (Nebula removal marker, Yggdrasil allowlist
//!     shrinks, MeshCore re-rotates the group PSK, Tor removes the
//!     `.auth` line).
//!
//! Output: `target/viz-output/four-planes/{tick1,tick2}/{nebula,yggdrasil,meshcore,tor}/`.
//!
//! Subprocess Yggdrasil interop (feeding the emitted `allowed-peers.json`
//! into a real `yggdrasild` v0.5) lives in `yggdrasil_e2e.rs` under an
//! existing `#[ignore]` gate. This demo intentionally stays pure-Rust
//! so it runs without any external binary.
//!
//! Gated `#[ignore]` because it writes a directory of artifacts to disk.
//! Functional correctness of each agent is already guarded by its own
//! `*_e2e.rs` test.
//!
//! Regenerate:
//!
//!     cargo test --release -p prudent-admission --test multi_agent_demo \
//!       --features agent-nebula,agent-yggdrasil,agent-meshcore,agent-tor \
//!       -- --ignored --nocapture

#![cfg(all(
    feature = "agent-nebula",
    feature = "agent-yggdrasil",
    feature = "agent-meshcore",
    feature = "agent-tor"
))]

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;

use prudent_admission::agents::meshcore::{MeshCoreAgent, MeshCoreAgentConfig};
use prudent_admission::agents::nebula::{NebulaAgent, NebulaAgentConfig};
use prudent_admission::agents::tor::{TorAgent, TorAgentConfig};
use prudent_admission::agents::yggdrasil::{YggdrasilAgent, YggdrasilAgentConfig};
use prudent_admission::agents::{Agent, AgentState, MemberView};
use prudent_core::capability::ScopeSet;
use prudent_core::credentials::{DidUri, StatusListRef};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;

const T1_MS: u64 = 1_700_500_000_000;
const T2_MS: u64 = 1_700_500_010_000;

fn member_view(thumb: u8, caps: &[&str]) -> MemberView {
    MemberView {
        vc_id: [thumb; 16],
        issuer: DidUri::new("did:web:prudent-demo.example").unwrap(),
        subject_pubkey_thumbprint: PubkeyThumbprint([thumb; 32]),
        subject_keys: KeySetBytes {
            ed25519: [thumb; 32],
            mldsa: vec![thumb; 1312],
            x25519: [thumb ^ 0xFF; 32],
            mlkem: vec![thumb; 1184],
        },
        capabilities: ScopeSet::from_strings(caps.iter().map(|s| (*s).to_string())).unwrap(),
        valid_until: 1_900_000_000_000,
        status_list_ref: StatusListRef::new(
            "https://prudent-demo.example/status/0.cbor",
            thumb as u32,
        )
        .unwrap(),
    }
}

fn make_dir(root: &std::path::Path, name: &str) -> PathBuf {
    let p = root.join(name);
    std::fs::create_dir_all(&p).expect("create output dir");
    p
}

#[test]
#[ignore = "demo regenerator; writes target/viz-output/four-planes/. Run with --ignored --nocapture."]
fn one_credential_four_data_planes() {
    let out_root = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .parent()
        .expect("CARGO_TARGET_TMPDIR has a parent")
        .join("viz-output")
        .join("four-planes");
    let _ = std::fs::remove_dir_all(&out_root);
    std::fs::create_dir_all(&out_root).expect("create output root");
    eprintln!(
        "[demo] writing one-credential-four-planes to {}",
        out_root.display()
    );

    // Two members, both holding the union scope set so every agent
    // emits an artifact for them on tick 1.
    let all_caps = ["mesh.peer", "lora.member", "service.client"];
    let alpha = member_view(0xA1, &all_caps);
    let bravo = member_view(0xB2, &all_caps);
    let bravo_thumb = bravo.subject_pubkey_thumbprint;

    let state_tick1 = AgentState {
        members: Arc::new(vec![alpha.clone(), bravo.clone()]),
        now_ms: T1_MS,
        revoked_thumbprints: Arc::new(HashSet::new()),
        generation: 1,
    };
    let state_tick2 = AgentState {
        members: Arc::new(vec![alpha.clone()]),
        now_ms: T2_MS,
        revoked_thumbprints: Arc::new(HashSet::from([bravo_thumb])),
        generation: 2,
    };

    // Site signing material for the MeshCore agent (PSK envelopes are
    // Site-root Ed25519-signed). The other three agents don't need
    // signing material at the project step.
    let (_site_ks, site_sks) = derive_keyset_from_seed([0x77; 32]);

    // Live working directories the agent instances point at. Tick 2
    // mutates these in place (each agent is stateful — MeshCore tracks
    // the previous member set; Nebula/Tor diff against on-disk files).
    // Snapshots for browser viewing land at `tick1/` and `tick2/`
    // sibling paths via `copy_dir_recursive` after each tick.
    let live = make_dir(&out_root, "live");
    let live_nebula = make_dir(&live, "nebula");
    let live_yggdrasil = make_dir(&live, "yggdrasil");
    let live_meshcore = make_dir(&live, "meshcore");
    let live_tor = make_dir(&live, "tor");

    // ===== Tick 1 — admission ==========================================
    let nebula = NebulaAgent::new(NebulaAgentConfig::new(&live_nebula));
    let nebula_t1 = nebula.apply_state(&state_tick1).expect("nebula tick1");

    let yggdrasil = YggdrasilAgent::new(YggdrasilAgentConfig::new(&live_yggdrasil));
    let yggdrasil_t1 = yggdrasil
        .apply_state(&state_tick1)
        .expect("yggdrasil tick1");

    let meshcore_cfg = MeshCoreAgentConfig::new(
        &live_meshcore,
        [0xAB; 16], // demo network GID
        DidUri::new("did:web:prudent-demo.example").unwrap(),
    );
    let mc_rng = Box::new(ChaCha20Rng::from_seed([0xAA; 32]));
    let meshcore = MeshCoreAgent::new(meshcore_cfg, site_sks.ed25519.clone(), mc_rng);
    let meshcore_t1 = meshcore.apply_state(&state_tick1).expect("meshcore tick1");

    let tor = TorAgent::new(TorAgentConfig::new(&live_tor));
    let tor_t1 = tor.apply_state(&state_tick1).expect("tor tick1");

    // Snapshot live → tick1/ BEFORE tick 2 mutates the live dirs.
    let t1 = make_dir(&out_root, "tick1");
    for (name, src) in [
        ("nebula", &live_nebula),
        ("yggdrasil", &live_yggdrasil),
        ("meshcore", &live_meshcore),
        ("tor", &live_tor),
    ] {
        copy_dir_recursive(src, &t1.join(name));
    }

    eprintln!(
        "[demo] tick1 admission: nebula manifests={} removals={} | yggdrasil keys={} | meshcore rotated={} envelopes={} | tor emitted={} removed={}",
        nebula_t1.manifests.len(),
        nebula_t1.removals.len(),
        yggdrasil_t1.allowed_public_keys.len(),
        meshcore_t1.did_rotate,
        meshcore_t1.emitted_recipients.len(),
        tor_t1.emitted_clients.len(),
        tor_t1.removed_clients.len(),
    );

    // Per-agent expectations on tick 1:
    //
    // * Nebula emits one YAML manifest per member admitted to a Nebula
    //   group. `mesh.peer` projects to the "peers" group, so both
    //   alpha + bravo get manifests. No removal markers (revoked set
    //   is empty).
    // * Yggdrasil emits a single `allowed-peers.json` snapshot
    //   containing both members' Ed25519 pubkeys.
    // * MeshCore performs the initial PSK rotation (the active member
    //   set churned from empty → {alpha, bravo}) and emits an envelope
    //   per `lora.member`.
    // * Tor emits one `.auth` line per `service.client` member into
    //   `authorized_clients/` (both).
    assert!(
        nebula_t1.manifests.len() >= 2,
        "nebula must admit alpha + bravo, got {}",
        nebula_t1.manifests.len()
    );
    assert!(
        nebula_t1.removals.is_empty(),
        "no removals expected on tick 1, got {}",
        nebula_t1.removals.len()
    );
    assert!(
        yggdrasil_t1.allowed_public_keys.len() >= 2,
        "yggdrasil allowlist should carry alpha + bravo, got {}",
        yggdrasil_t1.allowed_public_keys.len()
    );
    assert!(
        meshcore_t1.did_rotate,
        "meshcore must rotate the PSK on tick 1 (membership change empty → {{alpha, bravo}})"
    );
    assert!(
        meshcore_t1.emitted_recipients.len() >= 2,
        "meshcore should emit one envelope per lora.member, got {}",
        meshcore_t1.emitted_recipients.len()
    );
    assert!(
        tor_t1.emitted_clients.len() >= 2,
        "tor should emit a .auth line per service.client member, got {}",
        tor_t1.emitted_clients.len()
    );

    // ===== Tick 2 — revocation =========================================
    // Bravo is moved into `revoked_thumbprints`. Re-using the SAME
    // agent instances for Nebula/Yggdrasil/Tor (apply_state on an
    // existing dir mutates in place). MeshCore needs the prior tick's
    // member set to detect the rotation trigger, so we keep the same
    // instance + supply a fresh seeded RNG so the new PSK is
    // deterministic across re-runs.
    let nebula_t2 = nebula.apply_state(&state_tick2).expect("nebula tick2");
    let yggdrasil_t2 = yggdrasil
        .apply_state(&state_tick2)
        .expect("yggdrasil tick2");
    let meshcore_t2 = meshcore.apply_state(&state_tick2).expect("meshcore tick2");
    let tor_t2 = tor.apply_state(&state_tick2).expect("tor tick2");

    // Snapshot live → tick2/ for browser viewing.
    let t2 = make_dir(&out_root, "tick2");
    for (name, src) in [
        ("nebula", &live_nebula),
        ("yggdrasil", &live_yggdrasil),
        ("meshcore", &live_meshcore),
        ("tor", &live_tor),
    ] {
        copy_dir_recursive(src, &t2.join(name));
    }

    eprintln!(
        "[demo] tick2 revocation (bravo): nebula manifests={} removals={} | yggdrasil keys={} | meshcore rotated={} envelopes={} | tor emitted={} removed={}",
        nebula_t2.manifests.len(),
        nebula_t2.removals.len(),
        yggdrasil_t2.allowed_public_keys.len(),
        meshcore_t2.did_rotate,
        meshcore_t2.emitted_recipients.len(),
        tor_t2.emitted_clients.len(),
        tor_t2.removed_clients.len(),
    );

    // Per-agent expectations on tick 2:
    //
    // * Nebula emits a `*.revoked.yaml` removal marker for bravo.
    // * Yggdrasil's allowlist shrinks by one entry.
    // * MeshCore triggers a PSK rotation (the lora.member set churned)
    //   and re-emits envelopes to the surviving member only.
    // * Tor removes bravo's auth line.
    assert_eq!(
        nebula_t2.removals.len(),
        1,
        "nebula must emit a revocation marker for bravo, got {}",
        nebula_t2.removals.len()
    );
    assert!(
        yggdrasil_t2.allowed_public_keys.len() < yggdrasil_t1.allowed_public_keys.len(),
        "yggdrasil allowlist must shrink after revocation (tick1={} tick2={})",
        yggdrasil_t1.allowed_public_keys.len(),
        yggdrasil_t2.allowed_public_keys.len()
    );
    assert!(
        meshcore_t2.did_rotate,
        "meshcore must rotate the group PSK when the lora.member set churns"
    );
    assert!(
        !tor_t2.removed_clients.is_empty(),
        "tor must remove bravo's auth line, got {} removals",
        tor_t2.removed_clients.len()
    );

    // Final summary line so the demo script can grep one canonical
    // marker for "everything green".
    eprintln!("[demo] DONE four-planes; output at {}", out_root.display());
}

fn copy_dir_recursive(src: &std::path::Path, dst: &std::path::Path) {
    std::fs::create_dir_all(dst).ok();
    if let Ok(rd) = std::fs::read_dir(src) {
        for entry in rd.flatten() {
            let p = entry.path();
            let q = dst.join(entry.file_name());
            if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                copy_dir_recursive(&p, &q);
            } else {
                let _ = std::fs::copy(&p, &q);
            }
        }
    }
}
