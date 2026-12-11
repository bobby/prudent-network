//! End-to-end coverage for the Phase 1C.0 agents scaffold: the
//! [`RevocationPoller`] + watch-channel emission + per-agent
//! `Agent::apply_state` contract via a tiny stub agent.

use std::collections::HashSet;
use std::io::Write;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

use flate2::write::GzEncoder;
use flate2::Compression;
use prudent_admission::agents::{
    Agent, AgentError, AgentState, FixedClock, MemberView, PollerConfig, RevocationPoller,
    MAX_ISSUERS_PER_POLLER,
};
use prudent_admission::verifier::status::InMemoryStatusProvider;
use prudent_core::capability::ScopeSet;
use prudent_core::credentials::{DidUri, StatusListRef};
use prudent_core::identity::{KeySetBytes, PubkeyThumbprint};
use prudent_core::status_list::StatusListBucket;

fn gzip_bitstring(size: u32, revoked: &[u32]) -> Vec<u8> {
    let bytes_needed = (size as usize).div_ceil(8);
    let mut bits = vec![0u8; bytes_needed];
    for idx in revoked {
        let byte = (*idx / 8) as usize;
        let bit_in_byte = 7 - (*idx % 8) as u8;
        bits[byte] |= 1 << bit_in_byte;
    }
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&bits).expect("encode");
    enc.finish().expect("gzip finalise")
}

fn bucket(url: &str, issuer: &str, revoked: &[u32]) -> (String, StatusListBucket) {
    let b = StatusListBucket {
        bucket: 0,
        bucket_url: url.to_string(),
        issuer_did: DidUri::new(issuer).unwrap(),
        size: 1024,
        frozen: false,
        issued_at: 1_700_000_000_000,
        valid_until: (1_700_000_000_000) + prudent_core::status_list::MAX_BUCKET_VALIDITY_MS,
        generation: 0,
        bitstring: gzip_bitstring(1024, revoked),
    };
    (url.to_string(), b)
}

fn view(thumb: u8, issuer: &str, bucket_url: &str, idx: u32) -> MemberView {
    MemberView {
        vc_id: [thumb; 16],
        issuer: DidUri::new(issuer).unwrap(),
        subject_pubkey_thumbprint: PubkeyThumbprint([thumb; 32]),
        subject_keys: KeySetBytes {
            ed25519: [thumb; 32],
            mldsa: vec![thumb; 1312],
            x25519: [thumb; 32],
            mlkem: vec![thumb; 1184],
        },
        capabilities: ScopeSet::from_strings(vec!["mesh.peer".to_string()]).unwrap(),
        valid_until: 1_900_000_000_000,
        status_list_ref: StatusListRef::new(bucket_url, 0, idx).unwrap(),
    }
}

/// Stub agent: counts how many `apply_state` calls landed + the
/// number of members seen on the latest call. Used to confirm the
/// poller → watch channel → agent loop holds together.
struct CountingAgent {
    applied: Arc<AtomicUsize>,
    last_member_count: Arc<AtomicUsize>,
    last_revoked_count: Arc<AtomicUsize>,
}

impl CountingAgent {
    fn new() -> Self {
        Self {
            applied: Arc::new(AtomicUsize::new(0)),
            last_member_count: Arc::new(AtomicUsize::new(0)),
            last_revoked_count: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl Agent for CountingAgent {
    type Output = ();

    fn apply_state(&self, state: &AgentState) -> Result<Self::Output, AgentError> {
        self.applied.fetch_add(1, Ordering::SeqCst);
        self.last_member_count
            .store(state.members.len(), Ordering::SeqCst);
        self.last_revoked_count
            .store(state.revoked_thumbprints.len(), Ordering::SeqCst);
        Ok(())
    }
}

#[test]
fn poller_to_agent_round_trip() {
    let provider = InMemoryStatusProvider::new();
    let (url, b) = bucket(
        "https://site.example/status/0.cbor",
        "did:web:site.example",
        &[],
    );
    provider.insert(url.clone(), b);

    let (poller, _rx) = RevocationPoller::new(
        Arc::new(provider.clone()),
        PollerConfig::default(),
        Arc::new(FixedClock::new(1_700_000_000_000)),
    );
    poller
        .register_member(view(1, "did:web:site.example", &url, 0))
        .unwrap();
    poller
        .register_member(view(2, "did:web:site.example", &url, 1))
        .unwrap();

    let agent = CountingAgent::new();
    let state = poller
        .tick(prudent_core::clock::FixedClock::new(1_700_000_500_000).decision())
        .unwrap();
    agent.apply_state(&state).unwrap();

    assert_eq!(agent.applied.load(Ordering::SeqCst), 1);
    assert_eq!(agent.last_member_count.load(Ordering::SeqCst), 2);
    assert_eq!(agent.last_revoked_count.load(Ordering::SeqCst), 0);
}

#[test]
fn revocation_delta_surfaces_to_agent() {
    let provider = InMemoryStatusProvider::new();
    let (url, b) = bucket(
        "https://site.example/status/0.cbor",
        "did:web:site.example",
        &[],
    );
    provider.insert(url.clone(), b);

    let (poller, _rx) = RevocationPoller::new(
        Arc::new(provider.clone()),
        PollerConfig::default(),
        Arc::new(FixedClock::new(1_700_000_000_000)),
    );
    poller
        .register_member(view(1, "did:web:site.example", &url, 0))
        .unwrap();
    poller
        .register_member(view(2, "did:web:site.example", &url, 1))
        .unwrap();

    let agent = CountingAgent::new();
    let s1 = poller
        .tick(prudent_core::clock::FixedClock::new(1_700_000_500_000).decision())
        .unwrap();
    agent.apply_state(&s1).unwrap();

    // Flip bit 0 to revoked.
    let (_, b2) = bucket(
        "https://site.example/status/0.cbor",
        "did:web:site.example",
        &[0],
    );
    provider.insert("https://site.example/status/0.cbor", b2);

    let s2 = poller
        .tick(prudent_core::clock::FixedClock::new(1_700_000_600_000).decision())
        .unwrap();
    agent.apply_state(&s2).unwrap();

    assert_eq!(agent.applied.load(Ordering::SeqCst), 2);
    assert_eq!(agent.last_member_count.load(Ordering::SeqCst), 1);
    assert_eq!(agent.last_revoked_count.load(Ordering::SeqCst), 1);
}

#[test]
fn multi_issuer_fan_out() {
    // Two issuers, two buckets, one member each. Tick consumes
    // both buckets; the resulting state holds both members.
    let provider = InMemoryStatusProvider::new();
    let (url_a, ba) = bucket("https://a.example/status/0.cbor", "did:web:a.example", &[]);
    let (url_b, bb) = bucket("https://b.example/status/0.cbor", "did:web:b.example", &[]);
    provider.insert(url_a.clone(), ba);
    provider.insert(url_b.clone(), bb);

    let (poller, _rx) = RevocationPoller::new(
        Arc::new(provider),
        PollerConfig::default(),
        Arc::new(FixedClock::new(1_700_000_000_000)),
    );
    poller
        .register_member(view(1, "did:web:a.example", &url_a, 0))
        .unwrap();
    poller
        .register_member(view(2, "did:web:b.example", &url_b, 0))
        .unwrap();

    let state = poller
        .tick(prudent_core::clock::FixedClock::new(1_700_000_500_000).decision())
        .unwrap();
    let issuers: HashSet<_> = state.members.iter().map(|m| m.issuer.as_str()).collect();
    assert_eq!(state.members.len(), 2);
    assert!(issuers.contains("did:web:a.example"));
    assert!(issuers.contains("did:web:b.example"));
}

/// Helper to construct a `MemberView` with a thumbprint derived from
/// a u16 (so we get more than 256 distinct values for the
/// MAX_ISSUERS_PER_POLLER overflow test).
fn view_u16(idx: u16, issuer: &str) -> MemberView {
    let mut thumbprint = [0u8; 32];
    thumbprint[0] = (idx & 0xFF) as u8;
    thumbprint[1] = ((idx >> 8) & 0xFF) as u8;
    let mut ed = [0u8; 32];
    ed[0..2].copy_from_slice(&thumbprint[0..2]);
    MemberView {
        vc_id: thumbprint[..16].try_into().unwrap(),
        issuer: DidUri::new(issuer).unwrap(),
        subject_pubkey_thumbprint: PubkeyThumbprint(thumbprint),
        subject_keys: KeySetBytes {
            ed25519: ed,
            mldsa: vec![0; 1312],
            x25519: ed,
            mlkem: vec![0; 1184],
        },
        capabilities: ScopeSet::from_strings(vec!["mesh.peer".to_string()]).unwrap(),
        valid_until: 1_900_000_000_000,
        status_list_ref: StatusListRef::new("https://x.example/status/0.cbor", 0, 0).unwrap(),
    }
}

#[test]
fn register_rejects_too_many_issuers() {
    // Saturate the poller with MAX_ISSUERS_PER_POLLER distinct
    // issuers, then try to register a member from a new (different)
    // issuer.
    let provider = InMemoryStatusProvider::new();
    let (poller, _rx) = RevocationPoller::new(
        Arc::new(provider),
        PollerConfig::default(),
        Arc::new(FixedClock::new(1_700_000_000_000)),
    );
    for i in 0..MAX_ISSUERS_PER_POLLER {
        let issuer = format!("did:web:s{i}.example");
        poller.register_member(view_u16(i as u16, &issuer)).unwrap();
    }
    // 257th distinct issuer = overflow. Distinct thumbprint, distinct issuer.
    let err = poller
        .register_member(view_u16(0xFFFF, "did:web:overflow.example"))
        .unwrap_err();
    assert!(matches!(
        err,
        AgentError::TooManyIssuers {
            count: c,
            max: MAX_ISSUERS_PER_POLLER,
        } if c == MAX_ISSUERS_PER_POLLER + 1
    ));
}

#[test]
fn idempotent_re_registration_of_same_thumbprint_does_not_inflate_issuer_count() {
    // Re-registering the same thumbprint replaces the prior view
    // but MUST NOT push the issuer count up.
    let provider = InMemoryStatusProvider::new();
    let (poller, _rx) = RevocationPoller::new(
        Arc::new(provider),
        PollerConfig::default(),
        Arc::new(FixedClock::new(1_700_000_000_000)),
    );
    for _ in 0..3 {
        poller
            .register_member(view(
                7,
                "did:web:s.example",
                "https://x.example/status/0.cbor",
                0,
            ))
            .unwrap();
    }
    assert_eq!(poller.len(), 1);
}

#[test]
fn generation_monotonic() {
    let provider = InMemoryStatusProvider::new();
    let (url, b) = bucket(
        "https://site.example/status/0.cbor",
        "did:web:site.example",
        &[],
    );
    provider.insert(url.clone(), b);
    let (poller, _rx) = RevocationPoller::new(
        Arc::new(provider),
        PollerConfig::default(),
        Arc::new(FixedClock::new(1_700_000_000_000)),
    );
    poller
        .register_member(view(1, "did:web:site.example", &url, 0))
        .unwrap();
    let s1 = poller
        .tick(prudent_core::clock::FixedClock::new(1_700_000_500_000).decision())
        .unwrap();
    let s2 = poller
        .tick(prudent_core::clock::FixedClock::new(1_700_000_600_000).decision())
        .unwrap();
    let s3 = poller
        .tick(prudent_core::clock::FixedClock::new(1_700_000_700_000).decision())
        .unwrap();
    assert!(s2.generation > s1.generation);
    assert!(s3.generation > s2.generation);
}

#[test]
fn unregister_member_returns_true_when_present_false_when_absent() {
    // L11 observability signal: removing an unknown thumbprint
    // surfaces `false` so callers can log it.
    let provider = InMemoryStatusProvider::new();
    let (poller, _rx) = RevocationPoller::new(
        Arc::new(provider),
        PollerConfig::default(),
        Arc::new(FixedClock::new(1_700_000_000_000)),
    );
    poller
        .register_member(view(
            7,
            "did:web:site.example",
            "https://site.example/status/0.cbor",
            0,
        ))
        .unwrap();
    assert!(poller.unregister_member(&PubkeyThumbprint([7; 32])));
    // Second remove returns false (no-op).
    assert!(!poller.unregister_member(&PubkeyThumbprint([7; 32])));
    // Unknown thumbprint returns false.
    assert!(!poller.unregister_member(&PubkeyThumbprint([99; 32])));
}

/// Cross-lane test: spawns `run()`, drives both the FixedClock and
/// the tokio (virtual under madsim, `pause()`d under non-madsim)
/// time forward, and asserts the emitted `AgentState::now_ms`
/// tracks the FixedClock rather than wall clock. Closes the L18
/// determinism gap surfaced by the review of `6583863` — under
/// madsim the multi-seed lane re-runs this test 20 times and
/// `MADSIM_TEST_CHECK_DETERMINISM=1` rejects any deviation.
#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test(start_paused = true))]
async fn run_loop_reads_supplied_clock_not_wall_clock() {
    use std::time::Duration;
    let provider = InMemoryStatusProvider::new();
    let (url, b) = bucket(
        "https://site.example/status/0.cbor",
        "did:web:site.example",
        &[],
    );
    provider.insert(url.clone(), b);

    let clock = FixedClock::new(1_700_000_000_000);
    let (poller, mut rx) = RevocationPoller::new(
        Arc::new(provider),
        PollerConfig {
            interval: Duration::from_secs(1),
            tick_budget: Duration::from_secs(10),
        },
        Arc::new(clock.clone()),
    );
    poller
        .register_member(view(1, "did:web:site.example", &url, 0))
        .unwrap();

    let poller_run = poller.clone();
    let handle = tokio::spawn(async move { poller_run.run().await });

    // First interval tick fires immediately on entering `run()`.
    rx.changed().await.expect("first tick");
    let s1 = rx.borrow_and_update().clone();
    assert_eq!(s1.now_ms, 1_700_000_000_000);

    // Advance both clocks by one interval. The FixedClock value is
    // what `run()` MUST read for `now_ms`; if `run()` were still
    // calling `SystemTime::now()` the emitted `now_ms` would be
    // host-real-time instead.
    clock.advance(1_000);
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    rx.changed().await.expect("second tick");
    let s2 = rx.borrow_and_update().clone();
    assert_eq!(s2.now_ms, 1_700_000_001_000);
    assert!(s2.generation > s1.generation);

    // Advance once more to prove monotonic tracking.
    clock.advance(1_000);
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    rx.changed().await.expect("third tick");
    let s3 = rx.borrow_and_update().clone();
    assert_eq!(s3.now_ms, 1_700_000_002_000);
    assert!(s3.generation > s2.generation);

    handle.abort();
}
