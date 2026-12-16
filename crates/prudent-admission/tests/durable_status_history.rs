//! Real transactional provider persistence, not shared-memory restart proxies.
#![cfg(all(feature = "durable-status", unix, not(madsim)))]
use prudent_admission::verifier::{
    build_file_status_provider, AdmissionSnapshot, InMemoryRawStatusProvider, KnownStatusRef,
    KnownStatusReferences, RawStatusBucketProvider, SignedStatusProvider, SnapshotBucket,
    StatusBucketProvider, StatusError, StatusHistory, StatusHistoryError, StatusHistoryId,
    StatusRollback, ADMISSION_SNAPSHOT_VERSION,
};
use prudent_core::{
    clock::TimeInterval,
    codec::{cose_sign1::Ed25519Envelope, CosePurpose},
    credentials::{DidUri, StatusListRef},
    identity::{derive_keyset_from_seed, SecretKeyBundle},
    status_list::{StatusListBucket, MAX_BUCKET_VALIDITY_MS},
};
use std::{collections::HashMap, io::Write as _, path::PathBuf};
const NOW: u64 = 1_750_000_000_000;
const URL: &str = "https://site.example/status/durable";
struct World {
    dir: tempfile::TempDir,
    path: PathBuf,
    id: StatusHistoryId,
    raw: InMemoryRawStatusProvider,
    key: SecretKeyBundle,
}

fn known(url: &str, index: u32) -> KnownStatusReferences {
    KnownStatusReferences::new(vec![KnownStatusRef {
        issuer: World::did(),
        reference: StatusListRef::new(url, 0, index).unwrap(),
    }])
    .unwrap()
}

#[test]
fn retained_sql_queries_require_observations_and_survive_reopen_without_a_source() {
    let w = World::new();
    let reader = w.provider();
    assert!(matches!(
        reader.check_known(&known(URL, 0), NOW),
        Err(StatusError::MissingObservation(_))
    ));
    w.publish(0, 0, NOW);
    World::fetch(&reader, NOW).unwrap();
    let writer = w.provider();
    w.publish(1, 0x80, NOW + 1);
    World::fetch(&writer, NOW + 1).unwrap();
    w.raw.remove(URL);
    assert!(matches!(
        reader.check_known(&known(URL, 0), NOW + 1),
        Err(StatusError::KnownRevoked(_))
    ));
    drop(reader);
    drop(writer);
    assert!(matches!(
        w.provider().check_known(&known(URL, 0), NOW + 1),
        Err(StatusError::KnownRevoked(_))
    ));
    assert!(matches!(
        w.provider().check_known(&known(URL, 1), NOW),
        Err(StatusError::Rollback(StatusRollback::ObservationTime))
    ));
    assert!(matches!(
        w.provider()
            .check_known(&known(URL, 0), NOW + 2 * MAX_BUCKET_VALIDITY_MS),
        Err(StatusError::KnownRevoked(_))
    ));
}

#[test]
fn retained_sql_queries_reauthenticate_rows_and_do_not_cache_missing_or_corrupt_state() {
    let w = World::new();
    w.publish(0, 0, NOW);
    let reader = w.provider();
    World::fetch(&reader, NOW).unwrap();
    let db = rusqlite::Connection::open(&w.path).unwrap();
    let (identity, observation): (Vec<u8>, Vec<u8>) = db
        .query_row(
            "SELECT identity,observation FROM prudent_status_buckets",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    db.execute("DELETE FROM prudent_status_buckets", [])
        .unwrap();
    assert!(matches!(
        reader.check_known(&known(URL, 0), NOW),
        Err(StatusError::MissingObservation(_))
    ));
    db.execute(
        "INSERT INTO prudent_status_buckets(identity,observation) VALUES(?1,?2)",
        rusqlite::params![identity, observation],
    )
    .unwrap();
    assert!(
        reader
            .check_known(&known(URL, 0), NOW)
            .unwrap()
            .valid_until()
            > NOW
    );
    // Deliberately corrupt the protected store from a separate test connection;
    // normal producers cannot bypass the normative SQL size constraint.
    db.pragma_update(None, "ignore_check_constraints", true)
        .unwrap();
    db.execute(
        "UPDATE prudent_status_buckets SET observation=?1",
        [vec![0; MAX_HISTORY_RECORD_BYTES_FOR_TEST + 1]],
    )
    .unwrap();
    assert!(reader.check_known(&known(URL, 0), NOW).is_err());
    db.execute(
        "UPDATE prudent_status_buckets SET observation=?1",
        [&observation],
    )
    .unwrap();
    db.pragma_update(None, "ignore_check_constraints", false)
        .unwrap();
    use dcbor::{ByteString, CBORCase, CBOR};
    let value = prudent_core::codec::cbor::decode_with_limit(
        &observation,
        MAX_HISTORY_RECORD_BYTES_FOR_TEST,
    )
    .unwrap();
    let CBORCase::Map(map) = value.as_case() else {
        panic!("local observation map")
    };
    let encoded = map.get::<&str, ByteString>("envelope").unwrap();
    let mut signed = Ed25519Envelope::decode(encoded.as_ref()).unwrap();
    signed.signature[0] ^= 1;
    let mut forged = map.clone();
    forged.insert("envelope", ByteString::from(signed.encode().unwrap()));
    db.execute(
        "UPDATE prudent_status_buckets SET observation=?1",
        [CBOR::from(forged).to_cbor_data()],
    )
    .unwrap();
    assert!(matches!(
        reader.check_known(&known(URL, 0), NOW),
        Err(StatusError::SignatureRejected(_))
    ));
    let mut future = map.clone();
    future.insert("observed_at", NOW + 10);
    db.execute(
        "UPDATE prudent_status_buckets SET observation=?1",
        [CBOR::from(future).to_cbor_data()],
    )
    .unwrap();
    assert!(matches!(
        reader.check_known(&known(URL, 0), NOW + 20),
        Err(StatusError::History(StatusHistoryError::Format(_)))
    ));
    db.execute(
        "UPDATE prudent_status_buckets SET observation=?1",
        [observation],
    )
    .unwrap();
    assert!(
        reader
            .check_known(&known(URL, 0), NOW)
            .unwrap()
            .valid_until()
            > NOW
    );
    db.execute("UPDATE prudent_status_meta SET body=?1", [vec![0u8]])
        .unwrap();
    assert!(reader.check_known(&known(URL, 0), NOW).is_err());
}

const MAX_HISTORY_RECORD_BYTES_FOR_TEST: usize =
    prudent_admission::verifier::status_history::MAX_HISTORY_RECORD_BYTES;

fn publish_window(w: &World, url: &str, generation: u64, until: u64) {
    w.publish_url(url, generation, 0, NOW);
    let env = w.raw.fetch_envelope(url).unwrap();
    let mut bucket = StatusListBucket::decode_payload(&env.payload).unwrap();
    bucket.valid_until = until;
    w.raw.insert(
        url,
        Ed25519Envelope::sign(
            bucket.encode_payload(),
            CosePurpose::StatusBucket,
            &w.key.ed25519,
        )
        .unwrap(),
    );
}

#[test]
fn rejected_file_seed_and_lookup_preserve_the_last_accepted_history_across_reopen() {
    let w = World::new();
    let path = w.dir.path().join("status.cbor");
    let open = || StatusHistory::open_existing(&w.path, w.id, w.pins()).unwrap();
    let write_snapshot = |generation, deadline| {
        publish_window(&w, URL, generation, deadline);
        let snapshot = AdmissionSnapshot {
            version: ADMISSION_SNAPSHOT_VERSION,
            log_id: [0x36; 32],
            captured_at_ms: NOW,
            buckets: vec![SnapshotBucket {
                url: URL.into(),
                envelope_bytes: w.raw.fetch_envelope(URL).unwrap().encode().unwrap(),
            }],
        };
        std::fs::write(&path, snapshot.encode()).unwrap();
        snapshot
    };
    let ready = write_snapshot(1, NOW + 50);
    let history = open();
    let provider = build_file_status_provider(&path, history.clone()).unwrap();
    ready.validate_status_seeds(provider.as_ref(), NOW).unwrap();
    let accepted = history.durable_fingerprint().unwrap();

    let next = write_snapshot(2, NOW + 10);
    let overlaps_expiry = TimeInterval::new(NOW + 1, NOW + 10).unwrap();
    assert!(next
        .validate_status_seeds_at_interval(provider.as_ref(), overlaps_expiry)
        .is_err());
    assert_eq!(history.durable_fingerprint().unwrap(), accepted);
    let reference = StatusListRef::new(URL, 0, 0).unwrap();
    assert!(matches!(
        provider.fetch_at_interval(&World::did(), &reference, overlaps_expiry),
        Err(StatusError::InvalidBucket(
            prudent_core::status_list::StatusListBucketError::Expired { .. }
        ))
    ));
    drop(provider);
    drop(history);

    let reopened = open();
    assert_eq!(reopened.durable_fingerprint().unwrap(), accepted);
    assert_eq!(reopened.observation_time_floor().unwrap(), NOW);
    assert_eq!(
        reopened
            .check_known(&known(URL, 0), NOW + 10)
            .unwrap()
            .valid_until(),
        NOW + 50
    );
    let provider = build_file_status_provider(&path, reopened.clone()).unwrap();
    let contained = TimeInterval::new(NOW + 1, NOW + 9).unwrap();
    next.validate_status_seeds_at_interval(provider.as_ref(), contained)
        .unwrap();
    assert_ne!(reopened.durable_fingerprint().unwrap(), accepted);
    assert_eq!(
        reopened
            .check_known(&known(URL, 0), NOW + 1)
            .unwrap()
            .valid_until(),
        NOW + 10
    );
}

#[test]
fn concurrent_sql_queries_observe_one_batch_snapshot_not_mixed_row_versions() {
    let w = World::new();
    let other = "https://site.example/status/second";
    let writer = w.provider();
    for (url, until) in [(URL, NOW + 10), (other, NOW + 30)] {
        publish_window(&w, url, 0, until);
        writer
            .fetch(&World::did(), &StatusListRef::new(url, 0, 0).unwrap(), NOW)
            .unwrap();
    }
    let reader = w.provider();
    let mut refs = vec![KnownStatusRef {
        issuer: World::did(),
        reference: StatusListRef::new(URL, 0, 0).unwrap(),
    }];
    // Exercise the full bounded batch. Distinct authenticated records between
    // the changing endpoints expose mixed snapshots without adding test hooks
    // or sleeps to production code; the total read work remains bounded.
    for index in 0..prudent_admission::verifier::MAX_KNOWN_STATUS_REFERENCES - 2 {
        let url = format!("https://site.example/status/padding/{index}");
        publish_window(&w, &url, 0, NOW + 30);
        let reference = StatusListRef::new(url, 0, 0).unwrap();
        writer.fetch(&World::did(), &reference, NOW).unwrap();
        refs.push(KnownStatusRef {
            issuer: World::did(),
            reference,
        });
    }
    refs.push(KnownStatusRef {
        issuer: World::did(),
        reference: StatusListRef::new(other, 0, 0).unwrap(),
    });
    let refs = KnownStatusReferences::new(refs).unwrap();
    let start = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            start.wait();
            let mut generation = 0;
            for _ in 0..80 {
                // Tighten one before extending the other. Every coherent
                // committed state has minimum NOW+10, never NOW+30.
                for (url, until) in [
                    (other, NOW + 10),
                    (URL, NOW + 30),
                    (URL, NOW + 10),
                    (other, NOW + 30),
                ] {
                    generation += 1;
                    publish_window(&w, url, generation, until);
                    writer
                        .fetch(&World::did(), &StatusListRef::new(url, 0, 0).unwrap(), NOW)
                        .unwrap();
                }
            }
        });
        start.wait();
        for _ in 0..8 {
            assert_eq!(
                reader.check_known(&refs, NOW).unwrap().valid_until(),
                NOW + 10
            );
        }
    });
}
impl World {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("history.sqlite");
        let id = StatusHistoryId::new([0xC2; 32]).unwrap();
        StatusHistory::initialize(&path, id).unwrap();
        let (_, key) = derive_keyset_from_seed([0xC2; 32]);
        Self {
            dir,
            path,
            id,
            raw: InMemoryRawStatusProvider::new(),
            key,
        }
    }
    fn did() -> DidUri {
        DidUri::new("did:web:site.example").unwrap()
    }
    fn pins(&self) -> HashMap<DidUri, ed25519_dalek::VerifyingKey> {
        HashMap::from([(Self::did(), self.key.public_keys().ed25519)])
    }
    fn provider(&self) -> SignedStatusProvider<InMemoryRawStatusProvider> {
        SignedStatusProvider::new(
            self.raw.clone(),
            StatusHistory::open_existing(&self.path, self.id, self.pins()).unwrap(),
        )
    }
    fn publish(&self, generation: u64, bits: u8, issued: u64) {
        self.publish_url(URL, generation, bits, issued);
    }
    fn publish_url(&self, url: &str, generation: u64, bits: u8, issued: u64) {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&[bits]).unwrap();
        let b = StatusListBucket {
            bucket: 0,
            bucket_url: url.into(),
            issuer_did: Self::did(),
            size: 8,
            frozen: false,
            issued_at: issued,
            valid_until: issued + MAX_BUCKET_VALIDITY_MS,
            generation,
            bitstring: gz.finish().unwrap(),
        };
        self.raw.insert(
            url,
            Ed25519Envelope::sign(
                b.encode_payload(),
                CosePurpose::StatusBucket,
                &self.key.ed25519,
            )
            .unwrap(),
        );
    }
    fn fetch(p: &dyn StatusBucketProvider, now: u64) -> Result<StatusListBucket, StatusError> {
        p.fetch(&Self::did(), &StatusListRef::new(URL, 0, 0).unwrap(), now)
    }
}
#[test]
fn explicit_initialization_refuses_overwrite_and_normal_open_never_creates() {
    let w = World::new();
    assert!(StatusHistory::initialize(&w.path, w.id).is_err());
    let missing = w.dir.path().join("missing.sqlite");
    assert!(StatusHistory::open_existing(&missing, w.id, w.pins()).is_err());
    assert!(!missing.exists());
    let empty = w.dir.path().join("empty.sqlite");
    std::fs::write(&empty, []).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&empty, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(StatusHistory::open_existing(&empty, w.id, w.pins()).is_err());
    assert_eq!(std::fs::metadata(empty).unwrap().len(), 0);
}
#[test]
fn reopened_provider_rejects_older_and_cleared_revocation_publications() {
    let w = World::new();
    w.publish(4, 0x80, NOW);
    {
        let p = w.provider();
        assert!(World::fetch(&p, NOW).unwrap().is_revoked(0).unwrap());
    }
    w.publish(3, 0, NOW);
    assert!(matches!(
        World::fetch(&w.provider(), NOW + 1),
        Err(StatusError::Rollback(StatusRollback::Generation))
    ));
    w.publish(5, 0, NOW);
    assert!(matches!(
        World::fetch(&w.provider(), NOW + 1),
        Err(StatusError::Rollback(StatusRollback::RevocationCleared))
    ));
    w.publish(5, 0xC0, NOW);
    assert!(World::fetch(&w.provider(), NOW + 2)
        .unwrap()
        .is_revoked(0)
        .unwrap());
}
#[test]
fn global_time_floor_survives_restart_and_applies_to_new_lists() {
    let w = World::new();
    w.publish(0, 0, NOW);
    World::fetch(&w.provider(), NOW + 10).unwrap();
    let p = w.provider();
    assert!(matches!(
        World::fetch(&p, NOW + 9),
        Err(StatusError::Rollback(StatusRollback::ObservationTime))
    ));
    let other = "https://site.example/status/other";
    w.publish_url(other, 0, 0, NOW);
    assert!(matches!(
        p.fetch(
            &World::did(),
            &StatusListRef::new(other, 0, 0).unwrap(),
            NOW + 9
        ),
        Err(StatusError::Rollback(StatusRollback::ObservationTime))
    ));
    World::fetch(&p, NOW + 11).unwrap();
}

#[test]
fn durable_capacity_limits_reject_without_evicting_committed_revocations() {
    use prudent_admission::verifier::status::{
        MAX_STATUS_HISTORY_BYTES, MAX_TRACKED_STATUS_BUCKETS,
    };
    for size in [8, prudent_core::status_list::MAX_BUCKET_SIZE] {
        let w = World::new();
        let p = w.provider();
        let mut bits = vec![0; size as usize / 8];
        bits[0] = 0x80;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&bits).unwrap();
        let compressed = gz.finish().unwrap();
        let limit = MAX_TRACKED_STATUS_BUCKETS.min(MAX_STATUS_HISTORY_BYTES / bits.len());
        for number in 0..=limit {
            let bucket = StatusListBucket {
                bucket: number as u32,
                bucket_url: URL.into(),
                issuer_did: World::did(),
                size,
                frozen: false,
                issued_at: NOW,
                valid_until: NOW + MAX_BUCKET_VALIDITY_MS,
                generation: 4,
                bitstring: compressed.clone(),
            };
            w.raw.insert(
                URL,
                Ed25519Envelope::sign(
                    bucket.encode_payload(),
                    CosePurpose::StatusBucket,
                    &w.key.ed25519,
                )
                .unwrap(),
            );
            let result = p.fetch(
                &World::did(),
                &StatusListRef::new(URL, number as u32, 0).unwrap(),
                NOW,
            );
            if number == limit {
                assert!(matches!(result, Err(StatusError::HistoryFull)));
            } else {
                assert!(result.unwrap().is_revoked(0).unwrap());
            }
        }
        drop(p);
        // Opening authenticates every retained row and checks persisted accounting.
        let reopened = w.provider();
        w.publish(3, 0, NOW);
        assert!(matches!(
            World::fetch(&reopened, NOW),
            Err(StatusError::Rollback(StatusRollback::Generation))
        ));
    }
}
#[test]
fn expired_retained_records_still_prevent_revocation_resurrection() {
    let w = World::new();
    w.publish(4, 0x80, NOW);
    World::fetch(&w.provider(), NOW).unwrap();
    let later = NOW + 2 * MAX_BUCKET_VALIDITY_MS;
    w.publish(5, 0, later);
    assert!(matches!(
        World::fetch(&w.provider(), later),
        Err(StatusError::Rollback(StatusRollback::RevocationCleared))
    ));
    w.publish(5, 0x80, later);
    World::fetch(&w.provider(), later).unwrap();
}
#[test]
fn independent_live_connections_compare_the_latest_committed_record() {
    let w = World::new();
    let first = w.provider();
    let second = w.provider();
    w.publish(4, 0x80, NOW);
    World::fetch(&first, NOW).unwrap();
    w.publish(3, 0, NOW);
    assert!(matches!(
        World::fetch(&second, NOW),
        Err(StatusError::Rollback(StatusRollback::Generation))
    ));
    w.publish(5, 0x80, NOW);
    World::fetch(&second, NOW + 1).unwrap();
    w.publish(4, 0x80, NOW);
    assert!(matches!(
        World::fetch(&first, NOW + 1),
        Err(StatusError::Rollback(StatusRollback::Generation))
    ));
}
#[test]
fn namespace_pin_and_database_corruption_are_not_empty_history_fallbacks() {
    let w = World::new();
    w.publish(4, 0x80, NOW);
    World::fetch(&w.provider(), NOW).unwrap();
    assert!(matches!(
        StatusHistory::open_existing(&w.path, StatusHistoryId::new([9; 32]).unwrap(), w.pins()),
        Err(StatusError::History(StatusHistoryError::IdMismatch))
    ));
    let (other, _) = derive_keyset_from_seed([9; 32]);
    assert!(matches!(
        StatusHistory::open_existing(
            &w.path,
            w.id,
            HashMap::from([(World::did(), other.ed25519)])
        ),
        Err(StatusError::History(StatusHistoryError::KeyChanged(_)))
    ));
    std::fs::write(&w.path, b"broken database").unwrap();
    assert!(StatusHistory::open_existing(&w.path, w.id, w.pins()).is_err());
}

#[test]
fn failed_transaction_preserves_previous_observation_and_recovers() {
    let w = World::new();
    let p = w.provider();
    w.publish(4, 0x80, NOW);
    World::fetch(&p, NOW).unwrap();
    let control = rusqlite::Connection::open(&w.path).unwrap();
    control.execute_batch("CREATE TRIGGER reject_meta BEFORE UPDATE ON prudent_status_meta BEGIN SELECT RAISE(ABORT,'injected storage failure'); END;").unwrap();
    w.publish(5, 0xC0, NOW);
    assert!(matches!(
        World::fetch(&p, NOW + 1),
        Err(StatusError::History(StatusHistoryError::Sqlite(_)))
    ));
    control.execute_batch("DROP TRIGGER reject_meta").unwrap();
    // Failed replacement did not consume generation 5 or lose prior revoked bits.
    w.publish(5, 0x80, NOW);
    assert_eq!(World::fetch(&p, NOW + 2).unwrap().generation, 5);
    w.publish(6, 0, NOW);
    assert!(matches!(
        World::fetch(&p, NOW + 3),
        Err(StatusError::Rollback(StatusRollback::RevocationCleared))
    ));
}
#[test]
fn busy_writer_is_an_explicit_failure_then_the_same_candidate_can_retry() {
    let w = World::new();
    let p = w.provider();
    w.publish(4, 0x80, NOW);
    let other = rusqlite::Connection::open(&w.path).unwrap();
    other.execute_batch("BEGIN IMMEDIATE").unwrap();
    let error = World::fetch(&p, NOW).unwrap_err();
    assert!(is_busy(&error), "{error:?}");
    other.execute_batch("ROLLBACK").unwrap();
    World::fetch(&p, NOW).unwrap();
}
fn is_busy(e: &StatusError) -> bool {
    matches!(e,StatusError::History(StatusHistoryError::Sqlite(rusqlite::Error::SqliteFailure(code,_))) if matches!(code.code,rusqlite::ErrorCode::DatabaseBusy|rusqlite::ErrorCode::DatabaseLocked))
}
#[test]
fn persisted_accounting_and_time_floor_must_match_authenticated_records() {
    use dcbor::{CBORCase, CBOR};
    for field in ["count", "inflated_bytes", "time_floor"] {
        let w = World::new();
        w.publish(4, 0x80, NOW);
        World::fetch(&w.provider(), NOW).unwrap();
        let conn = rusqlite::Connection::open(&w.path).unwrap();
        let bytes: Vec<u8> = conn
            .query_row("SELECT body FROM prudent_status_meta WHERE id=1", [], |r| {
                r.get(0)
            })
            .unwrap();
        let value = prudent_core::codec::cbor::decode_with_limit(&bytes, 4096).unwrap();
        let CBORCase::Map(mut map) = value.into_case() else {
            panic!("map")
        };
        map.insert(field, if field == "time_floor" { NOW + 1 } else { 0u64 });
        conn.execute(
            "UPDATE prudent_status_meta SET body=?1",
            [CBOR::from(map).to_cbor_data()],
        )
        .unwrap();
        drop(conn);
        assert!(matches!(
            StatusHistory::open_existing(&w.path, w.id, w.pins()),
            Err(StatusError::History(StatusHistoryError::Format(
                "history accounting or time floor"
            )))
        ));
    }
}
#[test]
fn persisted_observation_signature_and_key_binding_are_authenticated() {
    use dcbor::{ByteString, CBORCase, CBOR};
    for tamper_root in [false, true] {
        let w = World::new();
        w.publish(4, 0x80, NOW);
        World::fetch(&w.provider(), NOW).unwrap();
        let conn = rusqlite::Connection::open(&w.path).unwrap();
        let bytes: Vec<u8> = conn
            .query_row("SELECT observation FROM prudent_status_buckets", [], |r| {
                r.get(0)
            })
            .unwrap();
        let value = prudent_core::codec::cbor::decode_with_limit(&bytes, 102400).unwrap();
        let CBORCase::Map(mut map) = value.into_case() else {
            panic!("map")
        };
        if tamper_root {
            map.insert("root_ed25519", ByteString::from([9u8; 32].as_slice()));
        } else {
            let mut envelope: Vec<u8> = map
                .get::<&str, ByteString>("envelope")
                .unwrap()
                .as_ref()
                .to_vec();
            let last = envelope.len() - 1;
            envelope[last] ^= 1;
            map.insert("envelope", ByteString::from(envelope));
        }
        conn.execute(
            "UPDATE prudent_status_buckets SET observation=?1",
            [CBOR::from(map).to_cbor_data()],
        )
        .unwrap();
        drop(conn);
        let result = StatusHistory::open_existing(&w.path, w.id, w.pins());
        if tamper_root {
            assert!(matches!(
                result,
                Err(StatusError::History(StatusHistoryError::KeyChanged(_)))
            ));
        } else {
            assert!(matches!(result, Err(StatusError::SignatureRejected(_))));
        }
    }
}
#[test]
fn persistence_rejects_insecure_permissions_symlinks_and_relative_paths() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let w = World::new();
    std::fs::set_permissions(&w.path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        StatusHistory::open_existing(&w.path, w.id, w.pins()),
        Err(StatusError::History(StatusHistoryError::Permissions))
    ));
    std::fs::set_permissions(&w.path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let alias = w.dir.path().join("alias.sqlite");
    symlink(&w.path, &alias).unwrap();
    assert!(StatusHistory::open_existing(&alias, w.id, w.pins()).is_err());
    assert!(matches!(
        StatusHistory::initialize(std::path::Path::new("relative.sqlite"), w.id),
        Err(StatusError::History(StatusHistoryError::Path))
    ));
    assert!(!std::path::Path::new("relative.sqlite").exists());
    std::fs::set_permissions(w.dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(StatusHistory::open_existing(&w.path, w.id, w.pins()).is_err());
    std::fs::set_permissions(w.dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
}
#[test]
#[ignore = "subprocess fixture; invoked by acknowledged_commit_survives_abrupt_process_exit"]
fn subprocess_writer_fixture() {
    let path = PathBuf::from(std::env::var_os("PRUDENT_STATUS_CHILD_PATH").expect("fixture path"));
    let id = StatusHistoryId::new([0xC2; 32]).unwrap();
    let (_, key) = derive_keyset_from_seed([0xC2; 32]);
    let raw = InMemoryRawStatusProvider::new();
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&[0x80]).unwrap();
    let bucket = StatusListBucket {
        bucket: 0,
        bucket_url: URL.into(),
        issuer_did: World::did(),
        size: 8,
        frozen: false,
        issued_at: NOW,
        valid_until: NOW + MAX_BUCKET_VALIDITY_MS,
        generation: 4,
        bitstring: gz.finish().unwrap(),
    };
    raw.insert(
        URL,
        Ed25519Envelope::sign(
            bucket.encode_payload(),
            CosePurpose::StatusBucket,
            &key.ed25519,
        )
        .unwrap(),
    );
    let p = SignedStatusProvider::new(
        raw,
        StatusHistory::open_existing(
            &path,
            id,
            HashMap::from([(World::did(), key.public_keys().ed25519)]),
        )
        .unwrap(),
    );
    World::fetch(&p, NOW + 10).unwrap();
    println!("PRUDENT_STATUS_COMMITTED");
    std::io::stdout().flush().unwrap();
    loop {
        std::thread::park();
    }
}
#[test]
fn acknowledged_commit_survives_abrupt_process_exit() {
    use std::{
        io::BufRead as _,
        process::{Command, Stdio},
    };
    let w = World::new();
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "subprocess_writer_fixture",
            "--nocapture",
        ])
        .env("PRUDENT_STATUS_CHILD_PATH", &w.path)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    struct KillOnDrop(std::process::Child);
    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut child = KillOnDrop(child);
    let stdout = child.0.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        let found = std::io::BufReader::new(stdout)
            .lines()
            .any(|line| line.is_ok_and(|line| line.contains("PRUDENT_STATUS_COMMITTED")));
        let _ = tx.send(found);
    });
    assert_eq!(
        rx.recv_timeout(std::time::Duration::from_secs(10)),
        Ok(true)
    );
    reader.join().unwrap();
    let wal = PathBuf::from(format!("{}-wal", w.path.display()));
    assert!(std::fs::metadata(wal).unwrap().len() > 0);
    child.0.kill().unwrap();
    let exit = child.0.wait().unwrap();
    assert!(!exit.success());
    // No provider or database destructor ran in the killed writer process.
    w.publish(3, 0, NOW);
    assert!(matches!(
        World::fetch(&w.provider(), NOW + 11),
        Err(StatusError::Rollback(StatusRollback::Generation))
    ));
    w.publish(5, 0, NOW);
    assert!(matches!(
        World::fetch(&w.provider(), NOW + 11),
        Err(StatusError::Rollback(StatusRollback::RevocationCleared))
    ));
}

#[derive(Clone)]
struct FixedEnvelope(Ed25519Envelope);
impl prudent_admission::verifier::RawStatusBucketProvider for FixedEnvelope {
    fn fetch_envelope(&self, _: &str) -> Result<Ed25519Envelope, StatusError> {
        Ok(self.0.clone())
    }
}
#[test]
fn simultaneous_independent_connections_cannot_accept_equivocating_payloads() {
    use prudent_admission::verifier::RawStatusBucketProvider as _;
    let w = World::new();
    let mut providers = Vec::new();
    for bits in 0..8 {
        w.publish(4, bits, NOW);
        let envelope = w.raw.fetch_envelope(URL).unwrap();
        providers.push(SignedStatusProvider::new(
            FixedEnvelope(envelope),
            StatusHistory::open_existing(&w.path, w.id, w.pins()).unwrap(),
        ));
    }
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
    let mut workers = Vec::new();
    for provider in providers {
        let b = barrier.clone();
        workers.push(std::thread::spawn(move || {
            b.wait();
            World::fetch(&provider, NOW)
        }));
    }
    let mut accepted = 0;
    for worker in workers {
        match worker.join().unwrap() {
            Ok(_) => accepted += 1,
            Err(StatusError::Rollback(StatusRollback::Equivocation)) => (),
            Err(error) if is_busy(&error) => (),
            Err(other) => panic!("unexpected result: {other:?}"),
        }
    }
    assert_eq!(accepted, 1);
}
#[path = "support/rac_world.rs"]
mod rac;
#[test]
fn persistent_status_write_failure_never_consumes_a_valid_rac_challenge() {
    use prudent_admission::{
        issuer::rac::{ChallengeStore, InMemoryChallengeStore},
        verifier::Verifier,
    };
    use std::sync::Arc;
    let mut world = rac::World::scoped(0);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rac-history.sqlite");
    let id = StatusHistoryId::new([0xD2; 32]).unwrap();
    StatusHistory::initialize(&path, id).unwrap();
    let pins = HashMap::from([(
        world.sites[0].did.clone(),
        world.sites[0].secret.public_keys().ed25519,
    )]);
    let provider = SignedStatusProvider::new(
        world.raw.clone(),
        StatusHistory::open_existing(&path, id, pins).unwrap(),
    );
    world.verifier = Verifier::new(
        vec![world.sites[0].root()],
        Arc::new(provider),
        world.cache.clone(),
        rac::LOG,
    )
    .with_admission_audience(rac::rac_audience());
    let challenges = Arc::new(InMemoryChallengeStore::new());
    let server = world.server(challenges.clone());
    let challenge = world.challenge(&server, rac::NOW);
    let proof = world.proof(&challenge, rac::NOW);
    let control = rusqlite::Connection::open(&path).unwrap();
    control.execute_batch("CREATE TRIGGER reject_meta BEFORE UPDATE ON prudent_status_meta BEGIN SELECT RAISE(ABORT,'injected storage failure'); END;").unwrap();
    assert!(matches!(
        server.handle_proof(
            &proof.encode(),
            &world.evidence,
            prudent_core::clock::FixedClock::new(rac::NOW + 1).decision(),
            [0x77; 16]
        ),
        Err(prudent_admission::issuer::rac::RacError::Membership(
            prudent_admission::verifier::VerifierError::StatusFetch(StatusError::History(
                StatusHistoryError::Sqlite(_)
            ))
        ))
    ));
    assert!(challenges.get(&rac::ID).unwrap().is_some());
    control.execute_batch("DROP TRIGGER reject_meta").unwrap();
    server
        .handle_proof(
            &proof.encode(),
            &world.evidence,
            prudent_core::clock::FixedClock::new(rac::NOW + 2).decision(),
            [0x77; 16],
        )
        .unwrap();
    assert!(challenges.get(&rac::ID).unwrap().is_none());
}
