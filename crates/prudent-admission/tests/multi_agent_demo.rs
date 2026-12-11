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
            0,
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
    let bravo_thumb_hex: String = bravo_thumb.0.iter().map(|b| format!("{:02x}", b)).collect();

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
        copy_dir_recursive(src, &t1.join(name)).expect("snapshot tick1");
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
    assert_eq!(
        nebula_t1.manifests.len(),
        2,
        "nebula must emit exactly alpha + bravo manifests, got {}",
        nebula_t1.manifests.len()
    );
    assert!(
        nebula_t1.removals.is_empty(),
        "no removals expected on tick 1, got {}",
        nebula_t1.removals.len()
    );
    assert_eq!(
        yggdrasil_t1.allowed_public_keys.len(),
        2,
        "yggdrasil allowlist should carry exactly alpha + bravo, got {}",
        yggdrasil_t1.allowed_public_keys.len()
    );
    assert!(
        meshcore_t1.did_rotate,
        "meshcore must rotate the PSK on tick 1 (membership change empty → {{alpha, bravo}})"
    );
    assert_eq!(
        meshcore_t1.emitted_recipients.len(),
        2,
        "meshcore should emit exactly one envelope per lora.member, got {}",
        meshcore_t1.emitted_recipients.len()
    );
    assert!(
        meshcore_t1.removed_recipients.is_empty(),
        "no envelope removals expected on tick 1, got {}",
        meshcore_t1.removed_recipients.len()
    );
    assert_eq!(
        tor_t1.emitted_clients.len(),
        2,
        "tor should emit exactly one .auth line per service.client member, got {}",
        tor_t1.emitted_clients.len()
    );
    assert!(
        tor_t1.removed_clients.is_empty(),
        "no auth removals expected on tick 1, got {}",
        tor_t1.removed_clients.len()
    );

    // ===== Tick 2 — revocation =========================================
    // Bravo is moved into `revoked_thumbprints`. We re-use the SAME
    // four agent instances: each one carries its own per-tick state
    // (Nebula/Tor diff against on-disk artifacts; MeshCore tracks the
    // previous member set behind a Mutex; Yggdrasil is stateless on
    // membership). The MeshCore agent's seeded RNG was supplied at
    // construction and carries forward across ticks, which keeps the
    // tick-2 PSK deterministic across re-runs.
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
        copy_dir_recursive(src, &t2.join(name)).expect("snapshot tick2");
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
    // * Nebula emits exactly one `*.revoked.yaml` removal marker, and
    //   it must name bravo's thumbprint specifically.
    // * Yggdrasil's allowlist shrinks to exactly alpha.
    // * MeshCore triggers a PSK rotation (the lora.member set churned)
    //   and re-emits envelopes to the surviving member only; bravo's
    //   on-disk envelope file is unlinked.
    // * Tor removes exactly bravo's auth line, identified by hex
    //   thumbprint.
    assert_eq!(
        nebula_t2.removals.len(),
        1,
        "nebula must emit exactly one revocation marker, got {}",
        nebula_t2.removals.len()
    );
    assert_eq!(
        nebula_t2.removals[0].name, bravo_thumb_hex,
        "nebula removal marker must name bravo's thumbprint, got {:?}",
        nebula_t2.removals[0].name
    );
    assert_eq!(
        yggdrasil_t2.allowed_public_keys.len(),
        1,
        "yggdrasil allowlist must shrink to exactly alpha (tick1={} tick2={})",
        yggdrasil_t1.allowed_public_keys.len(),
        yggdrasil_t2.allowed_public_keys.len()
    );
    assert!(
        meshcore_t2.did_rotate,
        "meshcore must rotate the group PSK when the lora.member set churns"
    );
    assert_eq!(
        meshcore_t2.emitted_recipients.len(),
        1,
        "meshcore must emit a fresh envelope for the surviving member only, got {}",
        meshcore_t2.emitted_recipients.len()
    );
    assert!(
        meshcore_t2.removed_recipients.contains(&bravo_thumb_hex),
        "meshcore must unlink bravo's stale envelope, removed_recipients = {:?}",
        meshcore_t2.removed_recipients
    );
    let bravo_envelope_path = live_meshcore
        .join("psk")
        .join(format!("{}.envelope.cbor", bravo_thumb_hex));
    assert!(
        !bravo_envelope_path.exists(),
        "meshcore must unlink bravo's envelope file from disk: {}",
        bravo_envelope_path.display()
    );
    assert_eq!(
        tor_t2.removed_clients,
        vec![bravo_thumb_hex.clone()],
        "tor must remove exactly bravo's auth line, got {:?}",
        tor_t2.removed_clients
    );

    // Final summary line so the demo script can grep one canonical
    // marker for "everything green".
    eprintln!("[demo] DONE four-planes; output at {}", out_root.display());
}

fn copy_dir_recursive(src: &std::path::Path, dst: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let p = entry.path();
        let q = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir_recursive(&p, &q)?;
        } else {
            std::fs::copy(&p, &q)?;
        }
    }
    Ok(())
}
