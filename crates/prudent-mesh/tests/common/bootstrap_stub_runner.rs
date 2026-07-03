//! BootstrapStubRunner — sim-only [`TreeRunnerLike`] implementation.
//!
//! Proves that [`BootstrapManager`] produces candidates end-to-end under
//! the actor simulator (L18).  The runner ignores routing frames and
//! simply records every [`BootstrapCandidate`] discovered by the
//! manager in its snapshot.

use std::sync::Arc;

use prudent_core::address::NetworkGid;
use prudent_core::identity::PubkeyThumbprint;
use prudent_mesh::transport::{PeerDelivery, TransportEvent};
use prudent_sim::runner::StubFrame;
use prudent_sim::runner::{TreeRunnerLike, TreeSnapshotLike};
use tokio::sync::{broadcast, mpsc, watch, Mutex};
use tokio::task::JoinHandle;

// ADR-0070 Wave B.0: relocated from `prudent-mesh/src/bootstrap/sim_runner.rs`
// into the integration-test fixture tree. The `super::` imports that
// reached into the `bootstrap` module's siblings become absolute
// `prudent_mesh::bootstrap::*` paths now.
use prudent_mesh::bootstrap::manager::BootstrapManager;
use prudent_mesh::bootstrap::types::{BootstrapCandidate, BootstrapConfig};

// ------------------------------------------------------------------
// Snapshot
// ------------------------------------------------------------------

/// Observable bootstrap state published via the runner's watch channel.
#[derive(Clone, Debug)]
pub struct BootstrapSnapshot {
    pub self_thumb: PubkeyThumbprint,
    pub candidates: Vec<BootstrapCandidate>,
    pub peers_seen: usize,
}

impl TreeSnapshotLike for BootstrapSnapshot {
    fn elected_root(&self) -> Option<PubkeyThumbprint> {
        Some(self.self_thumb)
    }
    fn current_parent(&self) -> PubkeyThumbprint {
        self.self_thumb
    }
    fn registered_peer_count(&self) -> usize {
        self.peers_seen
    }
    fn merge_accepted(&self) -> u64 {
        self.candidates.len() as u64
    }
    fn unknown_issuer(&self) -> u64 {
        0
    }
    fn crdt_record_count(&self) -> usize {
        self.candidates.len()
    }
}

// ------------------------------------------------------------------
// Config
// ------------------------------------------------------------------

/// Construction-time parameters for [`BootstrapStubRunner`].
#[derive(Clone, Debug)]
pub struct BootstrapStubRunnerConfig {
    /// Bootstrap config (static list path, mDNS toggle, admission toggle).
    pub bootstrap: BootstrapConfig,
    /// Network GID used for mDNS filtering + advertising.
    pub network_gid: NetworkGid,
    /// QUIC port advertised via mDNS.
    pub port: u16,
}

impl Default for BootstrapStubRunnerConfig {
    fn default() -> Self {
        Self {
            bootstrap: BootstrapConfig::default(),
            network_gid: NetworkGid::new([0; 5]),
            port: 4242,
        }
    }
}

// ------------------------------------------------------------------
// Runner
// ------------------------------------------------------------------

/// Sim-only runner that exercises the bootstrap stack.
pub struct BootstrapStubRunner {
    snapshot_rx: watch::Receiver<BootstrapSnapshot>,
    #[allow(dead_code)]
    event_task: JoinHandle<()>,
}

impl BootstrapStubRunner {
    /// Latest snapshot — convenience accessor for tests.
    pub fn candidates(&self) -> Vec<BootstrapCandidate> {
        self.snapshot_rx.borrow().candidates.clone()
    }
}

impl TreeRunnerLike for BootstrapStubRunner {
    type Config = BootstrapStubRunnerConfig;
    type Snapshot = BootstrapSnapshot;
    type Frame = StubFrame;

    fn spawn(
        self_thumb: PubkeyThumbprint,
        _delivery: Arc<dyn PeerDelivery<Self::Frame>>,
        mut mailbox_rx: mpsc::Receiver<TransportEvent<Self::Frame>>,
        mut shutdown_rx: broadcast::Receiver<()>,
        config: Self::Config,
    ) -> Self {
        let (snapshot_tx, snapshot_rx) = watch::channel(BootstrapSnapshot {
            self_thumb,
            candidates: Vec::new(),
            peers_seen: 0,
        });

        let state = Arc::new(Mutex::new(BootstrapState {
            self_thumb,
            candidates: Vec::new(),
            peers_seen: 0,
        }));

        // Start the bootstrap manager.
        let (manager_handle, mut candidates_rx) = BootstrapManager::spawn(
            config.bootstrap,
            config.network_gid,
            self_thumb,
            config.port,
        );

        // Task 1: drain candidates from the manager and update state.
        let candidate_state = state.clone();
        let candidate_snapshot_tx = snapshot_tx.clone();
        let candidate_task = tokio::spawn(async move {
            while let Some(candidate) = candidates_rx.recv().await {
                let mut s = candidate_state.lock().await;
                s.candidates.push(candidate);
                let snap = s.snapshot();
                let _ = candidate_snapshot_tx.send(snap);
            }
        });

        // Task 2: handle transport events (PeerUp / PeerDown / Frame).
        let event_state = state.clone();
        let event_snapshot_tx = snapshot_tx;
        let event_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.recv() => {
                        candidate_task.abort();
                        manager_handle.abort();
                        return;
                    }
                    maybe = mailbox_rx.recv() => {
                        match maybe {
                            Some(event) => {
                                let mut s = event_state.lock().await;
                                match event {
                                    TransportEvent::PeerUp(_) => {
                                        s.peers_seen += 1;
                                    }
                                    TransportEvent::PeerDown(_) => {
                                        // no-op for bootstrap stub
                                    }
                                    TransportEvent::Frame { .. } => {
                                        // bootstrap doesn't process frames
                                    }
                                    // VC role authorization is a
                                    // TreeRunner concern (ADR-0077 /
                                    // M5); explicit no-op arms so a
                                    // future variant still forces a
                                    // decision here.
                                    TransportEvent::VcGatewayAuthorization { .. }
                                    | TransportEvent::VcFederationAuthorization { .. } => {}
                                }
                                let snap = s.snapshot();
                                let _ = event_snapshot_tx.send(snap);
                            }
                            None => break,
                        }
                    }
                }
            }
        });

        Self {
            snapshot_rx,
            event_task,
        }
    }

    fn snapshot(&self) -> Self::Snapshot {
        self.snapshot_rx.borrow().clone()
    }

    fn subscribe(&self) -> watch::Receiver<Self::Snapshot> {
        self.snapshot_rx.clone()
    }
}

// ------------------------------------------------------------------
// Internal state
// ------------------------------------------------------------------

struct BootstrapState {
    self_thumb: PubkeyThumbprint,
    candidates: Vec<BootstrapCandidate>,
    peers_seen: usize,
}

impl BootstrapState {
    fn snapshot(&self) -> BootstrapSnapshot {
        BootstrapSnapshot {
            self_thumb: self.self_thumb,
            candidates: self.candidates.clone(),
            peers_seen: self.peers_seen,
        }
    }
}
