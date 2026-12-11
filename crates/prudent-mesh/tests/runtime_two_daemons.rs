//! Integration test for 3-D.3a.4 — the ADR-0069 exit gate.
//!
//! Spawns two `run_runtime` instances in-process against real
//! `PeerEndpoint`s on `127.0.0.1` and points daemon-B's bootstrap
//! list at daemon-A. Verifies that within a short window the
//! `TreeRunner` snapshot on each side reflects the other peer as
//! registered — proving the end-to-end stack (accept loop on A +
//! bootstrap loop on B + per-peer inbound tasks on both sides +
//! TreeRunner consuming `TransportEvent::PeerUp` from its mailbox)
//! is functioning under realistic conditions.
//!
//! Shutdown semantics are also exercised: both runtimes are sent a
//! shutdown broadcast and `tokio::time::timeout` confirms they
//! drain within `RUNTIME_SHUTDOWN_BUDGET`.

#![cfg(all(unix, feature = "daemon", not(madsim)))]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use prudent_core::address::NetworkGid;
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint};
use prudent_mesh::bootstrap::BootstrapPeer;
use prudent_mesh::daemon::runtime::run_runtime;
use prudent_mesh::metrics::MeshMetrics;
use prudent_mesh::quic::PeerEndpoint;
use prudent_mesh::tls::{build_self_signed_hybrid_cert, HybridCertParams, TrustMode};
use prudent_mesh::tun::NoOpTunDevice;
use tokio::sync::broadcast;
use tokio::time::timeout;

const TEST_GID: NetworkGid = NetworkGid([0xAB, 0xCD, 0xEF, 0x01, 0x02]);

struct Daemon {
    endpoint: PeerEndpoint,
    metrics: Arc<MeshMetrics>,
    secrets: prudent_core::identity::SecretKeyBundle,
    self_keyset: KeySetBytes,
    thumb: PubkeyThumbprint,
}

fn build_daemon(long_term_seed: [u8; 32], tls_seed: [u8; 32]) -> Daemon {
    let (keyset, secrets) = derive_keyset_from_seed(long_term_seed);
    let now: u64 = 1_900_000_000;
    let params = HybridCertParams {
        not_before_unix_secs: 1_600_000_000,
        not_after_unix_secs: now + 365 * 24 * 60 * 60,
        serial_number: [0x77; 20],
        tls_mldsa_seed: tls_seed,
    };
    let bundle = build_self_signed_hybrid_cert(&keyset, &secrets, TEST_GID, params).unwrap();
    let thumb = keyset.thumbprint();
    let self_keyset = KeySetBytes::from(&keyset);
    let metrics = MeshMetrics::arc();
    let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let endpoint =
        PeerEndpoint::bind(bind, bundle, TEST_GID, TrustMode::TofuOpen, metrics.clone()).unwrap();
    Daemon {
        endpoint,
        metrics,
        secrets,
        self_keyset,
        thumb,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_daemons_in_process_observe_each_other_via_run_runtime() {
    let daemon_a = build_daemon([0xC1; 32], [0xC2; 32]);
    let daemon_b = build_daemon([0xC3; 32], [0xC4; 32]);

    let a_addr = daemon_a.endpoint.local_addr().unwrap();
    let a_thumb = daemon_a.thumb;
    let b_thumb = daemon_b.thumb;

    // daemon-A: no bootstrap entries (waits for inbound only).
    // NoOpTunDevice: no data-plane assertions in this test —
    // the two-daemon e2e is control-plane scoped. Real TUN
    // wiring is exercised by `tests/runtime_outbound_loop.rs`
    // (3-D.3b.2) and the eventual ping6 e2e (3-D.3b.4).
    let (a_shutdown_tx, a_shutdown_rx) = broadcast::channel::<()>(4);
    let a_handle = tokio::spawn(run_runtime(
        a_thumb,
        daemon_a.self_keyset.clone(),
        daemon_a.secrets,
        Vec::new(),
        None,
        daemon_a.endpoint.clone(),
        Arc::new(NoOpTunDevice::new()),
        Arc::clone(&daemon_a.metrics),
        false,                                     // ADR-0077: not a gateway in this test
        tokio::sync::watch::channel(false).1, // no gateway hot-reload here (sender dropped → no-op)
        Vec::new(),                           // no federated prefixes (M5)
        tokio::sync::watch::channel(Vec::new()).1, // no federated-prefix hot-reload (M5.1c)
        // 3-D.3c.3: TofuOpen test — admission context is None
        // (this fixture builds PeerEndpoint with
        // TrustMode::TofuOpen, so requires_vc_exchange()==false
        // and the gate is a no-op).
        #[cfg(feature = "admission-trust")]
        None,
        a_shutdown_rx,
    ));

    // daemon-B: bootstrap list contains daemon-A.
    let bootstrap_for_b = vec![BootstrapPeer {
        thumbprint: a_thumb,
        addresses: vec![a_addr],
        comment: Some("test daemon-A".into()),
    }];
    let (b_shutdown_tx, b_shutdown_rx) = broadcast::channel::<()>(4);
    let b_handle = tokio::spawn(run_runtime(
        b_thumb,
        daemon_b.self_keyset.clone(),
        daemon_b.secrets,
        bootstrap_for_b,
        None,
        daemon_b.endpoint.clone(),
        Arc::new(NoOpTunDevice::new()),
        Arc::clone(&daemon_b.metrics),
        false,                                     // ADR-0077: not a gateway in this test
        tokio::sync::watch::channel(false).1, // no gateway hot-reload here (sender dropped → no-op)
        Vec::new(),                           // no federated prefixes (M5)
        tokio::sync::watch::channel(Vec::new()).1, // no federated-prefix hot-reload (M5.1c)
        #[cfg(feature = "admission-trust")]
        None,
        b_shutdown_rx,
    ));

    // Poll the production counters on both sides until each shows a
    // peer connected, or fail after 5 s. The counters are bumped
    // inside `handle_accepted_connection` (called by both the
    // accept loop on A and the bootstrap loop on B) — so seeing
    // them both at ≥1 confirms the runner mailbox got fed and the
    // runtime is end-to-end functional.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut a_saw_peer = false;
    let mut b_saw_peer = false;
    while Instant::now() < deadline {
        a_saw_peer = daemon_a.metrics.production_peer_connected_total() >= 1;
        b_saw_peer = daemon_b.metrics.production_peer_connected_total() >= 1;
        if a_saw_peer && b_saw_peer {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    assert!(
        a_saw_peer,
        "daemon-A's accept loop never registered a peer; production_peer_connected_total = {}",
        daemon_a.metrics.production_peer_connected_total()
    );
    assert!(
        b_saw_peer,
        "daemon-B's bootstrap loop never registered a peer; production_peer_connected_total = {} (attempts = {}, failures = {})",
        daemon_b.metrics.production_peer_connected_total(),
        daemon_b.metrics.production_bootstrap_connect_attempts_total(),
        daemon_b.metrics.production_bootstrap_connect_failures_total(),
    );

    // Daemon-B's bootstrap path: ≥1 attempt, 0 failures.
    assert!(
        daemon_b
            .metrics
            .production_bootstrap_connect_attempts_total()
            >= 1,
        "daemon-B bootstrap attempts = 0; bootstrap loop didn't run"
    );
    assert_eq!(
        daemon_b
            .metrics
            .production_bootstrap_connect_failures_total(),
        0,
        "unexpected bootstrap failures: {}",
        daemon_b
            .metrics
            .production_bootstrap_connect_failures_total()
    );

    // Daemon-A's bootstrap path: zero attempts (empty bootstrap
    // list). Pinning this independently rather than inferring from
    // overall daemon health verifies the bootstrap loop exited
    // cleanly on the empty-list input instead of silently looping.
    assert_eq!(
        daemon_a
            .metrics
            .production_bootstrap_connect_attempts_total(),
        0,
        "daemon-A bootstrap attempts = {}; expected 0 because daemon-A has no bootstrap peers",
        daemon_a
            .metrics
            .production_bootstrap_connect_attempts_total()
    );
    assert_eq!(
        daemon_a
            .metrics
            .production_bootstrap_connect_failures_total(),
        0,
        "daemon-A bootstrap failures = {}; expected 0",
        daemon_a
            .metrics
            .production_bootstrap_connect_failures_total()
    );

    // Encode-failure counter should stay at 0 in both directions —
    // no envelope encode failures during normal mesh chatter.
    assert_eq!(
        daemon_a.metrics.production_envelope_encode_failed_total(),
        0
    );
    assert_eq!(
        daemon_b.metrics.production_envelope_encode_failed_total(),
        0
    );

    // Nonce minting succeeded throughout. The production
    // mint_nonce closure (review followup) aborts the daemon on
    // any `getrandom::fill` failure; a non-zero counter here would
    // mean a scrape landed between the failure-bump and the
    // process::abort(). Pinning the negative invariant guards the
    // discipline.
    assert_eq!(
        daemon_a.metrics.production_nonce_mint_rng_failures_total(),
        0,
        "daemon-A reported a kernel RNG failure"
    );
    assert_eq!(
        daemon_b.metrics.production_nonce_mint_rng_failures_total(),
        0,
        "daemon-B reported a kernel RNG failure"
    );

    // Shut both runtimes down. Each must drain within
    // RUNTIME_SHUTDOWN_BUDGET; we add a small wall-clock margin.
    let _ = a_shutdown_tx.send(());
    let _ = b_shutdown_tx.send(());

    let join_deadline = Duration::from_secs(8);
    let a_result = timeout(join_deadline, a_handle).await;
    let b_result = timeout(join_deadline, b_handle).await;

    assert!(
        matches!(a_result, Ok(Ok(Ok(())))),
        "daemon-A runtime did not drain cleanly within {join_deadline:?}: {a_result:?}"
    );
    assert!(
        matches!(b_result, Ok(Ok(Ok(())))),
        "daemon-B runtime did not drain cleanly within {join_deadline:?}: {b_result:?}"
    );
}
