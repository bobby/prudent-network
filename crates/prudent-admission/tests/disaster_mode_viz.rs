//! Demo 2 — Disaster Mode end-to-end visualization driver.
//!
//! Walks the full ADR-0022 disaster issuance + verification + retroactive
//! submission flow, emitting `DemoEvent::Custom` records into a JSONL
//! artifact for browser playback (`viz/disaster.html`).
//!
//! The 72-hour Rekor-unreachable auto-trigger is a stub (Phase 1C/2
//! orchestration follow-up — see CLAUDE.md "What's left before Phase
//! 4"). For the demo we open the round explicitly; the narrative
//! clock below makes the time-compressed sequence read cleanly:
//!
//!   0 ms: normal operations, partition not detected
//!   1000 ms: rekor mirror becomes unreachable
//!   5000 ms: 72-hour threshold elapsed (narrative-compressed)
//!   5500 ms: site root opens disaster round
//!   6000-6500 ms: officer signatures arrive (2-of-3 quorum)
//!   7000 ms: site issues degraded credential
//!   8000 ms: verifier accepts; STH cache flips disaster_mode = true
//!   10000 ms: round closed
//!   12000 ms: rekor mirror reachable; batch built + submitted
//!   13000 ms: audit trail restored
//!
//! The driver is intentionally a `#[test]`, not `#[tokio::test]` — the
//! disaster issuer/verifier APIs are sync, the JsonlSink emit is sync,
//! and this demo doesn't need an async runtime.
//!
//! Gated `#[ignore]` because it writes a sizeable artifact to disk.
//! Functional correctness of the underlying flow is already guarded by
//! `disaster_e2e.rs::happy_path_round_issuance_batch_and_verify`.
//!
//! Regenerate:
//!
//!     cargo test --release -p prudent-admission --test disaster_mode_viz \
//!       -- --ignored --nocapture

use futures_util::FutureExt as _;
use prudent_admission::transparency::MemoryContentLog;
use prudent_admission::transparency::{ContentLogSubmitter, PendingLogged44};
use prudent_core::transparency::{AnchorEntropy, CommitmentOpening};
use std::sync::Arc;

use prudent_admission::disaster::{build_batch, DisasterIssuer, DisasterLog, InMemoryDisasterLog};
use prudent_admission::transparency::{LogId, MemorySTHCache, STHCache};
use prudent_admission::verifier::status::InMemoryStatusProvider;
use prudent_admission::verifier::{TrustedRoot, Verifier};
use prudent_core::capability::ScopeSet;
use prudent_core::codec::cose_sign1::Ed25519Envelope;
use prudent_core::credentials::DidUri;
use prudent_core::crypto::primitives::sign_ed25519;
use prudent_core::disaster::{
    officer_signing_input, DisasterAuthorization, DisasterOfficerSet, EntryType, IssuanceTarget,
    Officer, OfficerSig,
};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes};
use prudent_sim::jsonl_sink::{DemoEvent, JsonlSink};
use serde_json::json;

const NOW_MS: u64 = 1_700_500_000_000;

fn hex32(b: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        write!(s, "{x:02x}").expect("write to String");
    }
    s
}

fn emit_custom(sink: &JsonlSink, wall_ms: u64, kind_label: &str, body: serde_json::Value) {
    sink.emit(&DemoEvent::Custom {
        wall_ms,
        kind_label: kind_label.into(),
        body,
    })
    .expect("emit custom event");
}

#[test]
#[ignore = "demo regenerator; writes target/viz-output/disaster-mode.jsonl. Run with --ignored --nocapture."]
fn disaster_mode_end_to_end_viz() {
    let out_dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .parent()
        .expect("CARGO_TARGET_TMPDIR has a parent")
        .join("viz-output");
    let out_path = out_dir.join("disaster-mode.jsonl");
    let sink = JsonlSink::create(&out_path).expect("create JSONL sink");
    eprintln!(
        "[viz] writing disaster-mode timeline to {}",
        out_path.display()
    );

    // ----- Site + officer setup ----------------------------------------
    // 3 officers, 2-of-3 quorum.
    let (site_ks, site_sks) = derive_keyset_from_seed([0x77; 32]);
    let site_secrets = Arc::new(site_sks);
    let site_did = DidUri::new("did:web:prudent-demo.example").unwrap();

    let (a_ks, a_sks) = derive_keyset_from_seed([0x01; 32]);
    let (b_ks, b_sks) = derive_keyset_from_seed([0x02; 32]);
    // Carol's secret keys aren't used (2-of-3 quorum, alice + bob sign);
    // dropping the binding lets the L10 zeroize fire at end-of-statement
    // rather than end-of-scope.
    let (c_ks, _) = derive_keyset_from_seed([0x03; 32]);
    let officer_set = DisasterOfficerSet {
        site_did: site_did.clone(),
        officers: vec![
            Officer {
                officer_id: "alice".to_string(),
                ed25519_pub: a_ks.ed25519.to_bytes(),
                valid_from: 1_700_000_000_000,
                valid_until: 1_900_000_000_000,
            },
            Officer {
                officer_id: "bob".to_string(),
                ed25519_pub: b_ks.ed25519.to_bytes(),
                valid_from: 1_700_000_000_000,
                valid_until: 1_900_000_000_000,
            },
            Officer {
                officer_id: "carol".to_string(),
                ed25519_pub: c_ks.ed25519.to_bytes(),
                valid_from: 1_700_000_000_000,
                valid_until: 1_900_000_000_000,
            },
        ],
        quorum_m: 3,
        quorum_n: 2,
        issued_at: 1_700_000_000_000,
    };
    let officer_signing = [a_sks.ed25519.clone(), b_sks.ed25519.clone()];

    // ----- Phase 0 — normal operations ---------------------------------
    emit_custom(
        &sink,
        0,
        "partition.normal",
        json!({
            "site": site_did.as_str(),
            "officers": officer_set.officers.len(),
            "quorum": format!("{}-of-{}", officer_set.quorum_n, officer_set.quorum_m),
            "disaster_mode": false,
        }),
    );

    // ----- Phase 1 — mirror unreachable --------------------------------
    emit_custom(
        &sink,
        1000,
        "partition.mirror_unreachable",
        json!({
            "reason": "rekor mirror connectivity lost",
            "threshold_hours": 72,
        }),
    );

    // ----- Phase 2 — threshold elapsed; operator declares disaster -----
    // Per ADR-0022 / ADMISSION §8.5, the 72-hour auto-trigger is a Phase
    // 1C orchestration follow-up. The demo invokes it manually.
    emit_custom(
        &sink,
        5000,
        "partition.threshold_elapsed",
        json!({
            "elapsed_hours_narrative": 72,
            "auto_trigger_implemented": false,
            "note": "operator-invoked open_round (Phase 1C follow-up wires the auto-trigger)",
        }),
    );

    // ----- Phase 3 — open the disaster round ---------------------------
    let log = Arc::new(InMemoryDisasterLog::new());
    let issuer = DisasterIssuer::new(
        site_did.clone(),
        site_secrets.clone(),
        officer_set.clone(),
        log.clone(),
    );

    let round_id: [u8; 8] = [0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE];
    issuer
        .open_round(round_id, NOW_MS - 1000, vec![0xCC; 64])
        .expect("open_round");
    emit_custom(
        &sink,
        5500,
        "round.open",
        json!({
            "round_id": hex32(&round_id),
            "site": site_did.as_str(),
            "log_entries": log.len(),
        }),
    );

    // ----- Phase 4 — collect officer signatures ------------------------
    // The new member identity that's about to be admitted.
    let (subj_ks, _subj_sks) = derive_keyset_from_seed([0xFE; 32]);
    let subj_bytes: KeySetBytes = (&subj_ks).into();
    let valid_until_ms = NOW_MS + 30 * 24 * 60 * 60 * 1000; // 30 days per ADMISSION §8.5
    let target = IssuanceTarget {
        subject_pubkey_thumbprint: *subj_ks.thumbprint().as_bytes(),
        subject_keys: subj_bytes,
        capabilities: ScopeSet::from_strings(vec!["mesh.peer".to_string()]).unwrap(),
        valid_from: NOW_MS,
        valid_until: valid_until_ms,
    };
    let placeholder = DisasterAuthorization {
        issuance_id: [0x55; 16],
        target: target.clone(),
        site_did: site_did.clone(),
        round_id,
        officer_signatures: vec![],
        site_root_sig: None,
    };
    let signing_input = officer_signing_input(&placeholder);

    let alice_sig = OfficerSig {
        officer_id: "alice".to_string(),
        ed25519_sig: sign_ed25519(&officer_signing[0], &signing_input),
    };
    emit_custom(
        &sink,
        6000,
        "officer.signature",
        json!({
            "officer_id": "alice",
            "signature_count": 1,
            "quorum_required": officer_set.quorum_n,
        }),
    );
    let bob_sig = OfficerSig {
        officer_id: "bob".to_string(),
        ed25519_sig: sign_ed25519(&officer_signing[1], &signing_input),
    };
    emit_custom(
        &sink,
        6500,
        "officer.signature",
        json!({
            "officer_id": "bob",
            "signature_count": 2,
            "quorum_required": officer_set.quorum_n,
            "quorum_satisfied": true,
        }),
    );

    // ----- Phase 5 — issue the degraded credential ---------------------
    let sigs = vec![alice_sig, bob_sig];
    let (auth, _seq) = issuer
        .record_issuance(
            [0x55; 16],
            target.clone(),
            sigs,
            NOW_MS,
            vec![0xCC; 64],
            NOW_MS,
        )
        .expect("record_issuance must succeed");
    emit_custom(
        &sink,
        7000,
        "credential.issued",
        json!({
            "issuance_id": hex32(&auth.issuance_id),
            "subject_thumb": hex32(&target.subject_pubkey_thumbprint),
            "valid_until_ms": valid_until_ms,
            "valid_for_days": (valid_until_ms - NOW_MS) / (24 * 60 * 60 * 1000),
            "scope": ["mesh.peer"],
        }),
    );

    // ----- Phase 6 — verifier accepts; disaster_mode flips -------------
    let trusted_root = TrustedRoot {
        site: site_did.clone(),
        root_pubkeys: (&site_ks).into(),
    };
    let cache = Arc::new(MemorySTHCache::new());
    let verifier = Verifier::new(
        vec![trusted_root],
        Arc::new(InMemoryStatusProvider::new()),
        cache.clone(),
        LogId::new([0xAA; 32]),
    );
    assert!(
        !cache.cache_stats().disaster_mode,
        "cache starts in normal mode"
    );

    let officer_set_payload = officer_set.encode_payload();

    let officer_set_env = Ed25519Envelope {
        payload: officer_set_payload.clone(),
        signature: prudent_core::codec::cose_sign1::Ed25519Envelope::sign(
            officer_set_payload.to_vec(),
            prudent_core::codec::CosePurpose::DisasterOfficerSet,
            &site_secrets.ed25519,
        )
        .expect("COSE payload must fit the profile")
        .signature,
    };
    let round_open_env = log
        .snapshot()
        .into_iter()
        .find(|(e, _)| matches!(e.entry_type, EntryType::RoundOpen))
        .map(|(_, env)| env)
        .expect("log must contain a round_open entry");

    let claim = verifier
        .verify_disaster_issued(&auth, &officer_set_env, &round_open_env, NOW_MS)
        .expect("verifier accepts disaster-issued credential");
    assert_eq!(
        claim.subject_pubkey_thumbprint,
        auth.target.subject_pubkey_thumbprint
    );
    assert!(
        cache.cache_stats().disaster_mode,
        "verifier acceptance must flip cache into disaster mode"
    );
    emit_custom(
        &sink,
        8000,
        "verifier.accepted",
        json!({
            "subject_thumb": hex32(&claim.subject_pubkey_thumbprint),
            "issuer": claim.issuer.as_str(),
            "disaster_mode": true,
        }),
    );

    // Drop the now-unused officer secret-key handles so the L10
    // ZeroizeOnDrop fires here rather than at end-of-scope. (Not
    // load-bearing for correctness; documents intent. `c_ks` is the
    // public keyset only, kept so the officer set above stays
    // consistent with the seeds.)
    let _ = (a_sks, b_sks);
    let _ = c_ks;

    // ----- Phase 7 — close the round -----------------------------------
    issuer
        .close_round(NOW_MS + 1000, vec![0xCC; 64])
        .expect("close_round");
    emit_custom(
        &sink,
        10000,
        "round.close",
        json!({
            "round_id": hex32(&round_id),
            "log_entries": log.len(),
        }),
    );

    // ----- Phase 8 — mirror restored; batch built + submitted ----------
    emit_custom(
        &sink,
        12000,
        "partition.lifted",
        json!({"reason": "rekor mirror reachable again"}),
    );
    let (batch, batch_env) =
        build_batch(&*log, site_did.clone(), &site_secrets).expect("build_batch");
    emit_custom(
        &sink,
        12200,
        "batch.built",
        json!({
            "round_id": hex32(&batch.round_id),
            "entries": batch.log_entries.len(),
        }),
    );
    let submitter = MemoryContentLog::new(prudent_admission::transparency::LogId([0xAB; 32]));
    let pending = PendingLogged44::prepare(
        batch_env.clone(),
        prudent_core::codec::CosePurpose::DisasterBatch,
        &KeySetBytes::from(&site_secrets.public_keys()),
        submitter.log_id(),
        CommitmentOpening::new([0x31; 32]),
        AnchorEntropy::new([0x32; 32]),
    )
    .expect("prepare batch");
    let receipt = pending
        .submit(&submitter, NOW_MS / 1000)
        .now_or_never()
        .expect("model has no I/O")
        .expect("submit");
    emit_custom(
        &sink,
        13000,
        "batch.submitted",
        json!({
            "rekor_log_index": receipt.receipt.inclusion.log_index,
            "audit_trail_restored": true,
        }),
    );

    // ----- Phase 9 — operations restored -------------------------------
    // The STH cache disaster_mode flag stays true until the disaster
    // credentials issued during this round age out (≤30d per
    // ADMISSION §8.5). What's restored is the *audit trail*, not the
    // cache flag. Make this explicit in the timeline so the viewer
    // doesn't suggest a non-existent "flip back" mechanism.
    emit_custom(
        &sink,
        14000,
        "operations.restored",
        json!({
            "audit_trail_restored": true,
            "disaster_mode_active": cache.cache_stats().disaster_mode,
            "disaster_creds_expire_within_days": 30,
            "note": "disaster_mode flag clears when issued creds age out (≤30 days)",
        }),
    );

    sink.flush().expect("flush sink");
    let bytes = std::fs::metadata(&out_path)
        .expect("artifact must exist after flush")
        .len();
    eprintln!(
        "[viz] wrote {} ({} bytes); disaster_mode flag = {}",
        out_path.display(),
        bytes,
        cache.cache_stats().disaster_mode,
    );
    assert!(
        bytes > 1024,
        "expected JSONL artifact > 1KB (got {bytes}); something is wrong with emit"
    );
}
