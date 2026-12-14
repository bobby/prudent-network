//! Generate and verify the reciprocal disaster reconciliation corpus.
use base64::{engine::general_purpose::STANDARD, Engine as _};
use futures_util::FutureExt as _;
use prudent_admission::{
    disaster::{
        build_batch, verify_logged_batch, DisasterIssuerError, DisasterLog, InMemoryDisasterLog,
    },
    transparency::{
        verify_signed_checkpoint, MemoryContentLog, MemorySTHCache, PendingLogged44,
        PinnedContentLog, STHCache,
    },
    verifier::TrustedRoot,
};
use prudent_core::{
    codec::{cose::HybridEnvelope44, CosePurpose},
    credentials::DidUri,
    disaster::{
        chain::sign_entry, DisasterBatch, DisasterError, DisasterLogEntry, DisasterLogRecord,
        EntryType,
    },
    identity::{derive_keyset_from_seed, KeySetBytes, SecretKeyBundle},
    transparency::{AnchorEntropy, CommitmentOpening},
};
use signed_note::{Ed25519NoteSigner, KeyName, Note};
use std::{fs, path::Path};

const NOW: u64 = 1_700_500_000_000;
const ORIGIN: &str = "conformance.example/disaster-log";
const LOG_KEY_NAME: &str = "conformance.example/disaster-log-key";

fn sign_batch(batch: &DisasterBatch, root: &SecretKeyBundle) -> HybridEnvelope44 {
    HybridEnvelope44::sign(
        batch.encode_payload().unwrap(),
        CosePurpose::DisasterBatch,
        &root.ed25519,
        &root.mldsa,
    )
    .unwrap()
}

fn round(entries: Vec<DisasterLogEntry>, root: &SecretKeyBundle) -> DisasterBatch {
    let round_opened_at = entries.first().unwrap().timestamp;
    let round_closed_at = entries.last().unwrap().timestamp;
    let mut head = DisasterLogEntry::genesis_prev_hash();
    let mut records = Vec::new();
    for (seq, mut entry) in entries.into_iter().enumerate() {
        entry.seq = seq as u64;
        entry.prev_hash = head;
        head = entry.canonical_hash();
        let (_, envelope) = sign_entry(entry, &root.ed25519).unwrap();
        records.push(DisasterLogRecord::from_envelope(&envelope).unwrap());
    }
    DisasterBatch {
        site_did: DidUri::new("did:web:site.example").unwrap(),
        round_id: [0xAA; 8],
        round_opened_at,
        round_closed_at,
        log_entries: records,
        log_head_hash: head,
    }
}

fn main() {
    let corpus = Path::new("spec/vectors");
    let inputs = corpus.join("disaster-authorization");
    let dir = corpus.join("disaster-batch");
    fs::create_dir_all(&dir).unwrap();
    let (keys, root) = derive_keyset_from_seed([0x77; 32]);
    let opening =
        DisasterLogRecord::decode(&fs::read(inputs.join("round-open.cbor")).unwrap()).unwrap();
    let authorization = fs::read(inputs.join("authorization.cbor")).unwrap();
    let issue = DisasterLogEntry {
        seq: 1,
        prev_hash: opening.entry().canonical_hash(),
        round_id: opening.entry().round_id,
        timestamp: NOW,
        roughtime_proof: vec![],
        entry_type: EntryType::Issuance,
        payload: authorization,
    };
    let close = DisasterLogEntry {
        seq: 2,
        prev_hash: issue.canonical_hash(),
        round_id: issue.round_id,
        timestamp: NOW + 100,
        roughtime_proof: vec![],
        entry_type: EntryType::RoundClose,
        payload: vec![],
    };
    let good = round(
        vec![opening.entry().clone(), issue.clone(), close.clone()],
        &root,
    );
    #[cfg(all(feature = "durable-status", unix))]
    let floors = emit_prefix_floors(&dir, &good, &KeySetBytes::from(&keys));
    let log = InMemoryDisasterLog::new();
    for record in &good.log_entries {
        log.append_with_links(&mut |_, _, _| {
            Ok((record.entry().clone(), record.envelope().clone()))
        })
        .unwrap();
    }
    let (batch, envelope) = build_batch(&log, good.site_did.clone(), &root).unwrap();
    assert_eq!(batch, good);

    let mut bad_head = good.clone();
    bad_head.log_head_hash[0] ^= 1;
    let duplicate = round(
        vec![
            opening.entry().clone(),
            issue.clone(),
            issue.clone(),
            close.clone(),
        ],
        &root,
    );

    let mut unlinked = good.clone();
    let mut entry = close.clone();
    entry.prev_hash[0] ^= 1;
    unlinked.log_head_hash = entry.canonical_hash();
    let (_, signed) = sign_entry(entry, &root.ed25519).unwrap();
    unlinked.log_entries[2] = DisasterLogRecord::from_envelope(&signed).unwrap();

    let mut competing_open = opening.entry().clone();
    competing_open.timestamp -= 1;
    let competing = round(vec![competing_open, issue.clone(), close.clone()], &root);

    let mut unchecked = issue.decode_issuance().unwrap();
    unchecked.site_root_sig = None;
    let unsigned = round(
        vec![
            opening.entry().clone(),
            DisasterLogEntry {
                payload: unchecked.encode_payload(),
                ..issue
            },
            close,
        ],
        &root,
    );

    let items = [
        ("round", envelope),
        ("wrong-head", sign_batch(&bad_head, &root)),
        ("duplicate-issuance", sign_batch(&duplicate, &root)),
        ("broken-link", sign_batch(&unlinked, &root)),
        ("missing-countersignature", sign_batch(&unsigned, &root)),
        ("competing-round", sign_batch(&competing, &root)),
    ];
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x71; 32]);
    let key_name = KeyName::new(LOG_KEY_NAME.to_owned()).unwrap();
    let verifier_key =
        signed_note::new_encoded_ed25519_verifier_key(&key_name, &signing_key.verifying_key());
    let signer = Ed25519NoteSigner::new(key_name, signing_key);
    let pin = PinnedContentLog::new(ORIGIN.to_owned(), verifier_key.clone()).unwrap();
    let submitter = MemoryContentLog::new(pin.id());
    let trusted = TrustedRoot {
        site: good.site_did.clone(),
        root_pubkeys: KeySetBytes::from(&keys),
    };
    let logged: Vec<_> = items
        .into_iter()
        .enumerate()
        .map(|(i, (name, envelope))| {
            let item = PendingLogged44::prepare(
                envelope,
                CosePurpose::DisasterBatch,
                &trusted.root_pubkeys,
                pin.id(),
                CommitmentOpening::new([0x31; 32]),
                AnchorEntropy::new([0x41 + i as u8; 32]),
            )
            .unwrap()
            .submit(&submitter, NOW / 1000)
            .now_or_never()
            .unwrap()
            .unwrap();
            (name, item)
        })
        .collect();
    let head = submitter.proof_at_latest(0).unwrap().inclusion.checkpoint;
    let text = format!(
        "{ORIGIN}\n{}\n{}\n",
        head.tree_size,
        STANDARD.encode(head.root_hash)
    );
    let mut note = Note::new(text.as_bytes(), &[]).unwrap();
    note.add_sigs(&[&signer]).unwrap();
    let note = note.to_bytes();
    fs::write(dir.join("checkpoint.note"), &note).unwrap();
    let cache = MemorySTHCache::new();
    let checkpoint =
        verify_signed_checkpoint(&note, &verifier_key, Some(ORIGIN), NOW / 1000).unwrap();
    cache.advance(&pin.id(), checkpoint).unwrap();

    for (i, (name, mut item)) in logged.into_iter().enumerate() {
        item.receipt = submitter.proof_at_latest(i as u64).unwrap();
        let result = verify_logged_batch(&item, &trusted, pin.id(), &cache, NOW / 1000);
        #[cfg(all(feature = "durable-status", unix))]
        if matches!(name, "round" | "competing-round") {
            check_reconciliation(
                name,
                &item,
                &trusted,
                pin.id(),
                &cache,
                good.round_id,
                &floors,
            );
        }
        match name {
            "competing-round" => assert_eq!(result.unwrap(), competing),
            "round" => {
                assert_eq!(result.unwrap(), good);
                let mut bad_receipt = item.clone();
                bad_receipt.receipt.inclusion.merkle_path[0][0] ^= 1;
                assert!(matches!(
                    verify_logged_batch(&bad_receipt, &trusted, pin.id(), &cache, NOW / 1000),
                    Err(DisasterIssuerError::ContentLog(_))
                ));
                fs::write(
                    dir.join("invalid-receipt.cbor"),
                    bad_receipt.encode().unwrap(),
                )
                .unwrap();
            }
            "broken-link" => assert!(matches!(
                result,
                Err(DisasterIssuerError::Wire(
                    DisasterError::LogChainBroken { .. }
                ))
            )),
            "missing-countersignature" => assert!(matches!(
                result,
                Err(DisasterIssuerError::Wire(DisasterError::SiteRootSigMissing))
            )),
            _ => assert!(matches!(result, Err(DisasterIssuerError::Audit(_)))),
        }
        fs::write(dir.join(format!("{name}.cbor")), item.encode().unwrap()).unwrap();
    }
}

#[cfg(all(feature = "durable-status", unix))]
fn emit_prefix_floors(
    dir: &Path,
    batch: &DisasterBatch,
    keys: &KeySetBytes,
) -> Vec<prudent_admission::disaster::DisasterLogFloor> {
    use prudent_admission::disaster::{DisasterLogFloor, SqliteDisasterLog};

    let protected = tempfile::tempdir().unwrap();
    let path = protected.path().join("round.sqlite");
    let root = TrustedRoot {
        site: batch.site_did.clone(),
        root_pubkeys: keys.clone(),
    };
    SqliteDisasterLog::initialize(&path, root.clone(), batch.round_id).unwrap();
    let store =
        SqliteDisasterLog::open_existing(&path, root, batch.round_id, DisasterLogFloor::EMPTY)
            .unwrap();
    let mut floors = vec![store.recovery_floor().unwrap()];
    for record in &batch.log_entries {
        store
            .append_with_links(&mut |_, _, _| {
                Ok((record.entry().clone(), record.envelope().clone()))
            })
            .unwrap();
        floors.push(store.recovery_floor().unwrap());
    }
    let mut text = String::new();
    for floor in &floors {
        use std::fmt::Write as _;

        write!(&mut text, "{} ", floor.record_count).unwrap();
        for byte in floor.fingerprint {
            write!(&mut text, "{byte:02x}").unwrap();
        }
        text.push('\n');
    }
    fs::write(dir.join("recovery-floors.txt"), text).unwrap();
    floors
}

#[cfg(all(feature = "durable-status", unix))]
fn check_reconciliation(
    name: &str,
    item: &prudent_core::transparency::LoggedEnvelope44,
    trusted: &TrustedRoot,
    log: prudent_admission::transparency::LogId,
    cache: &MemorySTHCache,
    round_id: [u8; 8],
    floors: &[prudent_admission::disaster::DisasterLogFloor],
) {
    use prudent_admission::disaster::{reconcile_logged_batch, RetainedDisasterRound};
    use prudent_core::clock::{DecisionTime, DecisionTimeError, IntervalClock, TimeInterval};
    use std::sync::Arc;

    #[derive(Debug)]
    struct FixedInterval(TimeInterval);
    impl IntervalClock for FixedInterval {
        fn checked_interval(&self) -> Result<TimeInterval, DecisionTimeError> {
            Ok(self.0)
        }
    }
    let reconcile = |round_id, floor, earliest, latest| {
        let bounds = TimeInterval::new(earliest, latest).unwrap();
        reconcile_logged_batch(
            item,
            trusted,
            RetainedDisasterRound { round_id, floor },
            log,
            cache,
            DecisionTime::from_interval_clock(Arc::new(FixedInterval(bounds))),
        )
    };
    let result = reconcile(round_id, floors[1], NOW + 100, NOW + 200);
    if name == "competing-round" {
        assert!(matches!(result, Err(DisasterIssuerError::LogFloor)));
        return;
    }
    assert_eq!(result.unwrap().1, floors[3]);
    assert_eq!(
        reconcile(round_id, floors[3], NOW + 100, NOW + 200)
            .unwrap()
            .1,
        floors[3]
    );
    assert!(matches!(
        reconcile(round_id, floors[0], NOW + 100, NOW + 200),
        Err(DisasterIssuerError::LogFloor)
    ));
    assert!(matches!(
        reconcile([0xBB; 8], floors[1], NOW + 100, NOW + 200),
        Err(DisasterIssuerError::LogFloor)
    ));
    assert!(matches!(
        reconcile(round_id, floors[1], NOW + 99, NOW + 200),
        Err(DisasterIssuerError::Audit(_))
    ));
    assert!(matches!(
        reconcile(round_id, floors[1], NOW + 100, NOW + 86_400_000),
        Err(DisasterIssuerError::Time(DecisionTimeError::Expired { .. }))
    ));
}
