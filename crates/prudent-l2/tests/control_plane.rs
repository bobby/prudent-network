//! End-to-end control-plane interop (ADR-0084 §3) — two/three nodes wire
//! the real control frames through `prudent_l2::control` and then prove the
//! resulting keys **actually decrypt data traffic** through the production
//! `prudent_l2::pipeline` seal/open path (L12: round-trip through the real
//! API, no hand-built intermediate key state).
//!
//! Covered:
//! - **Group**: distributor `apply` → epoch envelope → recipient installs it
//!   via a verified control frame → a group DATA frame from the distributor
//!   decrypts on the recipient (cross-node, the ATAK-CoT driver).
//! - **Pairwise**: initiator `initiate_pairwise` → init control frame →
//!   responder answers with a resp control frame → initiator completes →
//!   a unicast DATA frame decrypts on the responder.
//! - **Authorization**: an epoch envelope from a distributor-configured but
//!   *unauthorized* node is rejected (single-distributor rule).
//!
//! Synchronous by nature (the control plane and pipeline are pure); a plain
//! `#[test]` compiles + runs under both the tokio and madsim lanes.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use zeroize::Zeroizing;

use prudent_admission::agents::common::{AgentState, MemberView};
use prudent_admission::agents::l2_shim::keys::group_traffic_key;
use prudent_admission::agents::l2_shim::{L2ShimAgent, L2ShimAgentConfig};
use prudent_core::capability::ScopeSet;
use prudent_core::credentials::{DidUri, StatusListRef};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint};
use prudent_core::l2::{
    MacAddr, CTRL_TAG_BOOT_NONCE, CTRL_TAG_GROUP_EPOCH, CTRL_TAG_PAIRWISE_INIT,
};
use prudent_l2::control::{
    apply_control_frame, local_mac_from_thumbprint, ControlLearn, ControlOutcome, MemberDirectory,
};
use prudent_l2::counters::L2Counters;
use prudent_l2::frame::codec::FLAG_GROUP_KEYED;
use prudent_l2::frame::control::decode_control_frame;
use prudent_l2::pipeline::{self, BROADCAST_MAC};

/// A test node: agent + identity + derived MAC + the per-node ingress
/// learn/lookup maps the daemon would own.
struct Node {
    agent: L2ShimAgent,
    kb: KeySetBytes,
    thumb: PubkeyThumbprint,
    mac: MacAddr,
    boots: BTreeMap<MacAddr, [u8; 8]>,
    mac_to_thumb: BTreeMap<MacAddr, PubkeyThumbprint>,
    last_boot: BTreeMap<PubkeyThumbprint, u64>,
    replay: BTreeMap<(MacAddr, u16, bool), prudent_l2::replay::ReplayWindow>,
}

fn node(seed: u8, group: [u8; 16], distributor: bool) -> Node {
    let (ks, sks) = derive_keyset_from_seed([seed; 32]);
    let kb: KeySetBytes = (&ks).into();
    let thumb = ks.thumbprint();
    let mac = local_mac_from_thumbprint(&thumb);
    let cfg = L2ShimAgentConfig::new(group, mac, distributor);
    let agent = L2ShimAgent::new(
        cfg,
        &kb,
        sks,
        Box::new(rand_chacha::ChaCha20Rng::from_seed([seed ^ 0x33; 32])),
    )
    .expect("agent");
    Node {
        agent,
        kb,
        thumb,
        mac,
        boots: BTreeMap::new(),
        mac_to_thumb: BTreeMap::new(),
        last_boot: BTreeMap::new(),
        replay: BTreeMap::new(),
    }
}

use rand_chacha::rand_core::SeedableRng;

fn member_view(kb: &KeySetBytes, thumb: PubkeyThumbprint, id: u8) -> MemberView {
    MemberView {
        vc_id: [id; 16],
        issuer: DidUri::new("did:web:site.example").unwrap(),
        subject_pubkey_thumbprint: thumb,
        subject_keys: kb.clone(),
        capabilities: ScopeSet::from_strings(vec!["mesh.l2e2e".to_string()]).unwrap(),
        valid_until: 1_900_000_000_000,
        status_list_ref: StatusListRef::new("https://s.example/0.cbor", 0, u32::from(id)).unwrap(),
    }
}

fn directory(nodes: &[&Node]) -> MemberDirectory {
    let mut d = MemberDirectory::new();
    for n in nodes {
        d.insert(n.kb.clone()).expect("insert");
    }
    d
}

/// Deliver `boot_env` (an announcement from `from`) into `to`'s learn maps
/// via the verified control path.
fn learn_boot(
    to: &mut Node,
    dir: &MemberDirectory,
    from_thumb: &PubkeyThumbprint,
    boot_env: &[u8],
    counters: &L2Counters,
    now: u64,
) {
    let learn = ControlLearn {
        boots: &mut to.boots,
        mac_to_thumb: &mut to.mac_to_thumb,
        last_boot_issued: &mut to.last_boot,
    };
    let outcome = apply_control_frame(
        &to.agent,
        dir,
        learn,
        from_thumb,
        counters,
        to.mac,
        CTRL_TAG_BOOT_NONCE,
        boot_env,
        now,
        1,
    );
    assert_eq!(outcome, ControlOutcome::Consumed, "boot nonce must learn");
}

/// Full group-traffic path: the distributor's epoch envelope installs on a
/// recipient via a verified control frame, and a group DATA frame from the
/// distributor then decrypts on the recipient through the real pipeline.
#[test]
fn group_epoch_distributed_then_traffic_decrypts_cross_node() {
    let group = [0x5A; 16];
    let mut d = node(0xD0, group, true); // distributor
    let mut b = node(0xB0, group, false); // recipient
    let dir = directory(&[&d, &b]);
    let counters = L2Counters::new();

    // Both announce their boot nonce on the first tick; B learns D's (needed
    // to derive D's per-sender group key), D learns B's for symmetry.
    let d_tick = d
        .agent
        .apply(&state(vec![member_view(&b.kb, b.thumb, 1)], 1_000, 1))
        .unwrap();
    let d_boot_env = d_tick.boot_nonce_announcement.expect("D announces");
    let b_tick = b.agent.apply(&state(vec![], 1_000, 1)).unwrap();
    let b_boot_env = b_tick.boot_nonce_announcement.expect("B announces");
    learn_boot(&mut b, &dir, &d.thumb, &d_boot_env, &counters, 1_000);
    learn_boot(&mut d, &dir, &b.thumb, &b_boot_env, &counters, 1_000);

    // The distributor tick emitted one epoch envelope addressed to B.
    let (recipient, env_bytes) = d_tick
        .envelopes
        .iter()
        .find(|(r, _)| *r == b.thumb)
        .cloned()
        .expect("an envelope addressed to B");
    assert_eq!(recipient, b.thumb);

    // B installs it via the verified control path (authorized distributor = D).
    let mut frame = Vec::new();
    prudent_l2::frame::control::encode_control_frame(
        b.mac,
        d.mac,
        CTRL_TAG_GROUP_EPOCH,
        &env_bytes,
        &mut frame,
    )
    .unwrap();
    let f = decode_control_frame(&frame).unwrap();
    let learn = ControlLearn {
        boots: &mut b.boots,
        mac_to_thumb: &mut b.mac_to_thumb,
        last_boot_issued: &mut b.last_boot,
    };
    let outcome = apply_control_frame(
        &b.agent, &dir, learn, &d.thumb, &counters, b.mac, f.tag, f.envelope, 2_000, 1,
    );
    assert_eq!(outcome, ControlOutcome::Consumed);
    assert_eq!(counters.epoch_installed.load(Ordering::Relaxed), 1);

    // Re-applying the same envelope (the distributor's periodic re-broadcast)
    // is a benign duplicate: NotForMe, and it does NOT tick epoch_installed or
    // epoch_stale_dropped.
    let dup = apply_control_frame(
        &b.agent,
        &dir,
        ControlLearn {
            boots: &mut b.boots,
            mac_to_thumb: &mut b.mac_to_thumb,
            last_boot_issued: &mut b.last_boot,
        },
        &d.thumb,
        &counters,
        b.mac,
        f.tag,
        f.envelope,
        2_100,
        1,
    );
    assert_eq!(dup, ControlOutcome::NotForMe);
    assert_eq!(counters.epoch_installed.load(Ordering::Relaxed), 1);
    assert_eq!(counters.epoch_stale_dropped.load(Ordering::Relaxed), 0);

    // D seals a group DATA frame under its current epoch DEK + its boot.
    let (epoch, dek, d_boot) = d.agent.with_datapath(|e, _s, boot| {
        (
            e.current_epoch(),
            Zeroizing::new(e.current_dek_copy()),
            *boot,
        )
    });
    let key = group_traffic_key(&dek, d.mac, &d_boot).unwrap();
    let wire = pipeline::egress_seal(
        &key,
        BROADCAST_MAC,
        d.mac,
        epoch,
        1,
        FLAG_GROUP_KEYED,
        0x0800,
        b"CoT to 239.2.3.1",
        &counters,
    )
    .unwrap();

    // B opens it through the production ingress path — proof the installed
    // DEK matches the distributor's.
    let delivered = b.agent.with_datapath(|epoch_mgr, sa, _b| {
        pipeline::ingress(
            epoch_mgr,
            sa,
            &b.boots,
            &b.mac_to_thumb,
            &mut b.replay,
            &counters,
            b.mac,
            &wire,
            3_000,
        )
    });
    let delivered = delivered.expect("B decrypts the distributor's group frame");
    assert_eq!(delivered.payload, b"CoT to 239.2.3.1");
    assert_eq!(delivered.src, d.mac);
    assert_eq!(counters.frames_opened.load(Ordering::Relaxed), 1);
    assert_eq!(counters.frame_auth_failed.load(Ordering::Relaxed), 0);
}

/// Full pairwise path: init → resp control frames establish an SA on both
/// sides, and a unicast DATA frame from the initiator then decrypts on the
/// responder through the real pipeline.
#[test]
fn pairwise_established_then_unicast_decrypts() {
    let group = [0x77; 16];
    let a = node(0xA0, group, false);
    let mut b = node(0xB1, group, false);
    let dir = directory(&[&a, &b]);
    let counters = L2Counters::new();

    // A initiates to B → signed init control frame.
    let init_env = a.agent.initiate_pairwise(b.thumb, 1_000, 1).unwrap();
    let mut init_frame = Vec::new();
    prudent_l2::frame::control::encode_control_frame(
        b.mac,
        a.mac,
        CTRL_TAG_PAIRWISE_INIT,
        &init_env,
        &mut init_frame,
    )
    .unwrap();

    // B handles it → SA established on B, a resp control frame comes back.
    let bf = decode_control_frame(&init_frame).unwrap();
    let learn = ControlLearn {
        boots: &mut b.boots,
        mac_to_thumb: &mut b.mac_to_thumb,
        last_boot_issued: &mut b.last_boot,
    };
    let out = apply_control_frame(
        &b.agent,
        &dir,
        learn,
        &a.thumb,
        &counters,
        b.mac,
        bf.tag,
        bf.envelope,
        1_100,
        1,
    );
    let resp_frame = match out {
        ControlOutcome::Reply(f) => f,
        other => panic!("expected a resp reply, got {other:?}"),
    };
    assert_eq!(counters.pairwise_resp_emitted.load(Ordering::Relaxed), 1);

    // A handles the resp → SA established on A (initiator completes).
    let af = decode_control_frame(&resp_frame).unwrap();
    let mut a_boots = BTreeMap::new();
    let mut a_m2t = BTreeMap::new();
    let mut a_last = BTreeMap::new();
    let learn = ControlLearn {
        boots: &mut a_boots,
        mac_to_thumb: &mut a_m2t,
        last_boot_issued: &mut a_last,
    };
    let out = apply_control_frame(
        &a.agent,
        &dir,
        learn,
        &a.thumb,
        &counters,
        a.mac,
        af.tag,
        af.envelope,
        1_200,
        1,
    );
    assert_eq!(out, ControlOutcome::Consumed);
    assert_eq!(
        counters.pairwise_established.load(Ordering::Relaxed),
        2,
        "both sides established"
    );

    // A seals a unicast DATA frame to B under its tx session key.
    let tx = a
        .agent
        .with_datapath(|_e, sa, _b| sa.session_keys(&b.thumb).map(|k| k.tx.clone()))
        .expect("A holds an SA to B");
    let wire = pipeline::egress_seal(
        &tx,
        b.mac,
        a.mac,
        0,
        1,
        0,
        0x0800,
        b"blue force position",
        &counters,
    )
    .unwrap();

    // B needs A's MAC → thumbprint to resolve the pairwise rx key. On a live
    // node this comes from A's boot-nonce announcement; seed it directly here.
    b.mac_to_thumb.insert(a.mac, a.thumb);
    let delivered = b.agent.with_datapath(|epoch_mgr, sa, _b| {
        pipeline::ingress(
            epoch_mgr,
            sa,
            &b.boots,
            &b.mac_to_thumb,
            &mut b.replay,
            &counters,
            b.mac,
            &wire,
            1_300,
        )
    });
    let delivered = delivered.expect("B decrypts A's unicast frame");
    assert_eq!(delivered.payload, b"blue force position");
}

/// Anti-replay at the dispatch boundary (ADR-0084 §3, L28): a first init
/// from A establishes on B; a **replayed** init from A carrying a
/// strictly-older `issued_at` is dropped and bumps the dedicated
/// `pairwise_init_replay_dropped` counter — never `pairwise_crypto_failed`
/// (a KEM fault) nor `ctrl_auth_failed` (a spoof). This is the bounded
/// rekey-DoS gate closing at the boundary the daemon actually drives.
#[test]
fn pairwise_init_replay_bumps_dedicated_counter() {
    let group = [0x77; 16];
    let a = node(0xA0, group, false);
    let mut b = node(0xB1, group, false);
    let dir = directory(&[&a, &b]);
    let counters = L2Counters::new();

    // Helper: build A's init control frame stamped at `issued_at`, hand it to
    // B, and return B's outcome.
    let deliver_init = |b: &mut Node, issued_at: u64| -> ControlOutcome {
        let init_env = a.agent.initiate_pairwise(b.thumb, issued_at, 1).unwrap();
        let mut frame = Vec::new();
        prudent_l2::frame::control::encode_control_frame(
            b.mac,
            a.mac,
            CTRL_TAG_PAIRWISE_INIT,
            &init_env,
            &mut frame,
        )
        .unwrap();
        let bf = decode_control_frame(&frame).unwrap();
        let learn = ControlLearn {
            boots: &mut b.boots,
            mac_to_thumb: &mut b.mac_to_thumb,
            last_boot_issued: &mut b.last_boot,
        };
        apply_control_frame(
            &b.agent,
            &dir,
            learn,
            &a.thumb,
            &counters,
            b.mac,
            bf.tag,
            bf.envelope,
            issued_at + 100,
            1,
        )
    };

    // First init @2_000: accepted, a resp comes back.
    match deliver_init(&mut b, 2_000) {
        ControlOutcome::Reply(_) => {}
        other => panic!("expected a resp reply, got {other:?}"),
    }
    assert_eq!(
        counters
            .pairwise_init_replay_dropped
            .load(Ordering::Relaxed),
        0
    );

    // Replayed init @1_500 (strictly older): dropped, dedicated counter++.
    assert_eq!(deliver_init(&mut b, 1_500), ControlOutcome::Dropped);
    assert_eq!(
        counters
            .pairwise_init_replay_dropped
            .load(Ordering::Relaxed),
        1,
        "the replay bumps the dedicated counter"
    );
    assert_eq!(
        counters.pairwise_crypto_failed.load(Ordering::Relaxed),
        0,
        "a replay is not a crypto fault"
    );
    assert_eq!(
        counters.ctrl_auth_failed.load(Ordering::Relaxed),
        0,
        "a replay is not a spoof"
    );
}

/// An epoch envelope from a distributor-configured but **unauthorized** node
/// is rejected under the single-distributor rule, even though its keys are
/// in the directory and its signature is valid.
#[test]
fn epoch_from_unauthorized_distributor_rejected() {
    let group = [0x9C; 16];
    let authorized = node(0xD1, group, true); // the group's real distributor
    let rogue = node(0xE2, group, true); // configured distributor, NOT authorized
    let mut b = node(0xB2, group, false);
    let dir = directory(&[&authorized, &rogue, &b]);
    let counters = L2Counters::new();

    // The rogue mints a (validly-signed) epoch envelope addressed to B.
    let tick = rogue
        .agent
        .apply(&state(vec![member_view(&b.kb, b.thumb, 1)], 1_000, 1))
        .unwrap();
    let (_r, env_bytes) = tick
        .envelopes
        .iter()
        .find(|(r, _)| *r == b.thumb)
        .cloned()
        .expect("rogue envelope to B");

    let mut frame = Vec::new();
    prudent_l2::frame::control::encode_control_frame(
        b.mac,
        rogue.mac,
        CTRL_TAG_GROUP_EPOCH,
        &env_bytes,
        &mut frame,
    )
    .unwrap();
    let f = decode_control_frame(&frame).unwrap();
    let learn = ControlLearn {
        boots: &mut b.boots,
        mac_to_thumb: &mut b.mac_to_thumb,
        last_boot_issued: &mut b.last_boot,
    };
    // Authorized distributor is `authorized`, not `rogue`.
    let outcome = apply_control_frame(
        &b.agent,
        &dir,
        learn,
        &authorized.thumb,
        &counters,
        b.mac,
        f.tag,
        f.envelope,
        2_000,
        1,
    );
    assert_eq!(outcome, ControlOutcome::Dropped);
    assert_eq!(
        counters
            .ctrl_unauthorized_distributor
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(counters.epoch_installed.load(Ordering::Relaxed), 0);
}

/// Regression (review finding): a single source that sends BOTH a group
/// frame and a pairwise frame — each sealed at epoch 0 with its own counter
/// stream starting at 0 — must not have the second frame dropped as a
/// spurious replay. The replay window folds in the frame class, so the two
/// epoch-0 counter spaces occupy separate windows. Before the fix, both
/// resolved to `(src, 0)` and the second frame at counter 0 was discarded
/// as a replay even though it authenticated under a different key.
#[test]
fn group_and_pairwise_epoch0_do_not_collide_in_replay_window() {
    let group = [0x3C; 16];
    let mut d = node(0xD3, group, true); // distributor + pairwise initiator
    let mut b = node(0xB3, group, false); // recipient + pairwise responder
    let dir = directory(&[&d, &b]);
    let counters = L2Counters::new();

    // Boot nonces: B learns D's (group per-sender key + pairwise MAC→thumb).
    let d_tick = d
        .agent
        .apply(&state(vec![member_view(&b.kb, b.thumb, 1)], 1_000, 1))
        .unwrap();
    let d_boot_env = d_tick.boot_nonce_announcement.clone().expect("D announces");
    learn_boot(&mut b, &dir, &d.thumb, &d_boot_env, &counters, 1_000);

    // Group: install D's epoch-0 envelope on B.
    let (_r, env_bytes) = d_tick
        .envelopes
        .iter()
        .find(|(r, _)| *r == b.thumb)
        .cloned()
        .expect("envelope to B");
    let mut frame = Vec::new();
    prudent_l2::frame::control::encode_control_frame(
        b.mac,
        d.mac,
        CTRL_TAG_GROUP_EPOCH,
        &env_bytes,
        &mut frame,
    )
    .unwrap();
    let f = decode_control_frame(&frame).unwrap();
    {
        let learn = ControlLearn {
            boots: &mut b.boots,
            mac_to_thumb: &mut b.mac_to_thumb,
            last_boot_issued: &mut b.last_boot,
        };
        assert_eq!(
            apply_control_frame(
                &b.agent, &dir, learn, &d.thumb, &counters, b.mac, f.tag, f.envelope, 2_000, 1,
            ),
            ControlOutcome::Consumed
        );
    }

    // Pairwise: establish a D→B SA (D initiates, B responds, D completes).
    let init_env = d.agent.initiate_pairwise(b.thumb, 1_100, 1).unwrap();
    let mut init_frame = Vec::new();
    prudent_l2::frame::control::encode_control_frame(
        b.mac,
        d.mac,
        CTRL_TAG_PAIRWISE_INIT,
        &init_env,
        &mut init_frame,
    )
    .unwrap();
    let bf = decode_control_frame(&init_frame).unwrap();
    let resp_frame = {
        let learn = ControlLearn {
            boots: &mut b.boots,
            mac_to_thumb: &mut b.mac_to_thumb,
            last_boot_issued: &mut b.last_boot,
        };
        match apply_control_frame(
            &b.agent,
            &dir,
            learn,
            &d.thumb,
            &counters,
            b.mac,
            bf.tag,
            bf.envelope,
            1_100,
            1,
        ) {
            ControlOutcome::Reply(fr) => fr,
            other => panic!("expected a resp reply, got {other:?}"),
        }
    };
    let af = decode_control_frame(&resp_frame).unwrap();
    {
        let learn = ControlLearn {
            boots: &mut d.boots,
            mac_to_thumb: &mut d.mac_to_thumb,
            last_boot_issued: &mut d.last_boot,
        };
        assert_eq!(
            apply_control_frame(
                &d.agent,
                &dir,
                learn,
                &d.thumb,
                &counters,
                d.mac,
                af.tag,
                af.envelope,
                1_200,
                1,
            ),
            ControlOutcome::Consumed
        );
    }

    // D seals a GROUP frame and a PAIRWISE frame, BOTH at epoch 0 counter 0.
    let (gepoch, gdek, d_boot) = d.agent.with_datapath(|e, _s, boot| {
        (
            e.current_epoch(),
            Zeroizing::new(e.current_dek_copy()),
            *boot,
        )
    });
    assert_eq!(gepoch, 0, "group traffic rides epoch 0");
    let gkey = group_traffic_key(&gdek, d.mac, &d_boot).unwrap();
    let group_wire = pipeline::egress_seal(
        &gkey,
        BROADCAST_MAC,
        d.mac,
        0,
        0,
        FLAG_GROUP_KEYED,
        0x0800,
        b"group@0",
        &counters,
    )
    .unwrap();
    let tx = d
        .agent
        .with_datapath(|_e, sa, _b| sa.session_keys(&b.thumb).map(|k| k.tx.clone()))
        .expect("D holds an SA to B");
    let uni_wire =
        pipeline::egress_seal(&tx, b.mac, d.mac, 0, 0, 0, 0x0800, b"unicast@0", &counters).unwrap();

    // B opens both through the production ingress with ONE replay map. Both
    // are (src=d.mac, epoch=0, counter=0); only the class bit separates them.
    let g = b.agent.with_datapath(|e, sa, _b| {
        pipeline::ingress(
            e,
            sa,
            &b.boots,
            &b.mac_to_thumb,
            &mut b.replay,
            &counters,
            b.mac,
            &group_wire,
            3_000,
        )
    });
    assert_eq!(g.expect("group frame opens").payload, b"group@0");
    let u = b.agent.with_datapath(|e, sa, _b| {
        pipeline::ingress(
            e,
            sa,
            &b.boots,
            &b.mac_to_thumb,
            &mut b.replay,
            &counters,
            b.mac,
            &uni_wire,
            3_001,
        )
    });
    assert_eq!(
        u.expect("unicast frame opens despite the same (src, epoch, counter)")
            .payload,
        b"unicast@0"
    );
    assert_eq!(
        counters.replay_dropped.load(Ordering::Relaxed),
        0,
        "no spurious replay across frame classes"
    );
}

fn state(members: Vec<MemberView>, now_ms: u64, generation: u64) -> AgentState {
    use std::collections::HashSet;
    AgentState::new_synthetic(members, now_ms, HashSet::new(), generation).expect("state")
}
