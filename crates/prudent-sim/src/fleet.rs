//! [`Fleet`] — orchestrator over a set of [`crate::actor::NodeActor`]s.
//!
//! Owns the aggregator task and a map of actors keyed by
//! [`PubkeyThumbprint`]. Spawning a node is `spawn_node(idx)`, which
//! mixes `(top_seed, idx)` into a per-node 32-byte seed and runs the
//! canonical four-keygen pipeline (Ed25519 → ML-DSA-44 → X25519 →
//! ML-KEM-768). The pipeline itself — including the load-bearing
//! RNG-consumption order and the L5 locked-vector canary — lives in
//! [`prudent_core::derive_keyset_from_seed`]. Do not duplicate its
//! contract here: audit `prudent_core::derive` before changing any
//! keygen order.
//!
//! Wiring a bidirectional link is `wire_link(a, b, kind)` which clones
//! each side's mailbox into the other's `VirtualTransport`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use prudent_core::{derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint};
use thiserror::Error;
use tokio::sync::{broadcast, mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::actor::{NodeActor, NodeActorConfig};
use crate::aggregator::{aggregator, AggregatorConfig, AggregatorSummary, TickReport};
use crate::link::{LinkKind, LinkParams};
use crate::peer::PeerTransport;
use crate::runner::{TreeRunnerLike, TreeSnapshotLike};
use crate::topology::mix_seed;
use crate::transport::FrameSize;

/// Fleet-wide construction parameters.
pub struct FleetConfig<R: TreeRunnerLike> {
    /// Workspace seed; per-node identity + transport-RNG seeds derive
    /// deterministically from this.
    pub top_seed: [u8; 32],
    /// Runner config applied to every actor.
    pub runner_cfg: R::Config,
    /// Aggregator behaviour (checkpoint cadence, stability window,
    /// optional CSV output).
    pub aggregator: AggregatorConfig,
    /// Mailbox capacity per actor. Defaults to 256 (test scale per
    /// ADR-0002 §8).
    pub mailbox_capacity: usize,
    /// Default `LinkKind` for `wire_link` when no kind is supplied.
    pub default_link_kind: LinkKind,
    /// Per-node tick report cadence.
    pub report_interval: Duration,
}

impl<R: TreeRunnerLike> FleetConfig<R> {
    /// Constructor — the only one. We don't impl Default because
    /// `R::Config` doesn't necessarily implement Default and we don't
    /// want to leak that bound up to the fleet config.
    pub fn new(top_seed: [u8; 32], runner_cfg: R::Config) -> Self {
        Self {
            top_seed,
            runner_cfg,
            aggregator: AggregatorConfig::default(),
            mailbox_capacity: 256,
            default_link_kind: LinkKind::Loopback,
            report_interval: Duration::from_millis(200),
        }
    }
}

#[derive(Debug, Error)]
pub enum FleetError {
    #[error("node {0:?} is not in the fleet")]
    UnknownNode(PubkeyThumbprint),
    #[error("cannot wire a link from a node to itself")]
    SelfLink,
}

#[derive(Debug, Error)]
pub enum AwaitConvergenceError {
    #[error("convergence not reached within timeout (distinct_roots={distinct_roots})")]
    Timeout { distinct_roots: usize },
}

pub struct Fleet<R: TreeRunnerLike>
where
    R::Frame: FrameSize,
{
    cfg: FleetConfig<R>,
    actors: HashMap<PubkeyThumbprint, NodeActor<R>>,
    aggregator_tx: mpsc::Sender<TickReport<R::Snapshot>>,
    aggregator_handle: JoinHandle<AggregatorSummary>,
    aggregator_shutdown_tx: broadcast::Sender<()>,
    /// Live-membership verifying-key directory (Tier 2 node-join
    /// plumbing). Tracks nodes admitted via [`Self::spawn_node_live`]
    /// and is broadcast on every membership change. A signature-
    /// verifying production runner subscribes via
    /// [`Self::vk_directory_rx`]; the Phase-0 stub ignores it. Bulk
    /// [`Self::spawn_node`] does NOT populate this (it is the static
    /// pre-verification setup path), so a directory-driven test should
    /// admit *all* its nodes through `spawn_node_live`.
    directory: HashMap<PubkeyThumbprint, KeySetBytes>,
    vk_directory_tx: watch::Sender<Arc<HashMap<PubkeyThumbprint, KeySetBytes>>>,
}

impl<R: TreeRunnerLike> Fleet<R>
where
    R::Frame: FrameSize,
{
    /// Construct a new fleet and start the aggregator task.
    pub fn spawn(cfg: FleetConfig<R>) -> Self {
        let (aggregator_tx, aggregator_rx) =
            mpsc::channel::<TickReport<R::Snapshot>>(cfg.aggregator.aggregator_channel_capacity);
        let (aggregator_shutdown_tx, aggregator_shutdown_rx) = broadcast::channel::<()>(4);
        let agg_cfg = cfg.aggregator.clone();
        let aggregator_handle =
            tokio::spawn(aggregator(aggregator_rx, agg_cfg, aggregator_shutdown_rx));
        let (vk_directory_tx, _vk_directory_rx) = watch::channel(Arc::new(HashMap::new()));
        Self {
            cfg,
            actors: HashMap::new(),
            aggregator_tx,
            aggregator_handle,
            aggregator_shutdown_tx,
            directory: HashMap::new(),
            vk_directory_tx,
        }
    }

    /// Derive the keyset directory for nodes 0..n under the configured
    /// top_seed without spawning actors. Useful when a test scenario
    /// wants to pre-populate verifying-key directories before any
    /// network activity.
    ///
    /// The result is recomputed from the seed on every call — the
    /// `Fleet` itself does NOT cache the directory. At Phase 0 the
    /// stub runner does not verify signatures, so no consumer in
    /// sim-actor needs the directory; this method exists for test
    /// scenarios that want one. When Phase 1's `mesh-routing-core`
    /// runner lands and starts verifying signatures, the directory
    /// becomes a per-runner argument plumbed at spawn time — caching
    /// it here would invite the L19 per-fixture-parallel-index trap.
    pub fn derive_directory(&self, n: u32) -> Arc<HashMap<PubkeyThumbprint, KeySetBytes>> {
        let mut map = HashMap::with_capacity(n as usize);
        for idx in 0..n {
            // ADR-0004: derive_keyset_from_seed now returns the secret
            // bundle alongside the public keyset. Sim-actor still does
            // no signing, so we destructure-and-drop the secrets here;
            // ZeroizeOnDrop scrubs them at end of iteration.
            let (typed, _secrets) = derive_keyset_from_seed(mix_seed(self.cfg.top_seed, idx));
            let thumb = typed.thumbprint();
            map.insert(thumb, KeySetBytes::from(&typed));
        }
        Arc::new(map)
    }

    /// Spawn a fresh node at index `idx`. Identity derived
    /// deterministically from `(top_seed, idx)` via the four-keygen
    /// pipeline.
    ///
    /// This is the bulk / static-setup path: it does NOT populate the
    /// live-membership [`Self::vk_directory_rx`] directory (skipping the
    /// `KeySetBytes` projection saves ~2.6 KB of allocation+memcpy per
    /// node — meaningful at the N=200 madsim scale). For node-join
    /// scenarios that need directory propagation, use
    /// [`Self::spawn_node_live`].
    pub fn spawn_node(&mut self, idx: u32) -> PubkeyThumbprint
    where
        R::Config: Clone,
    {
        let (typed, _secrets) = derive_keyset_from_seed(mix_seed(self.cfg.top_seed, idx));
        let thumb = typed.thumbprint();
        self.spawn_actor_for(thumb);
        thumb
    }

    /// Spawn a node and admit it to the live-membership directory.
    ///
    /// Identical wiring to [`Self::spawn_node`] (same deterministic
    /// `(top_seed, idx)` identity), but it also records the node's
    /// keyset in the directory and broadcasts the updated directory on
    /// the `vk_directory` watch channel ([`Self::vk_directory_rx`]).
    /// Works at setup time or mid-run — the latter is the **Tier 2
    /// node-join primitive**: spawn a joiner, then
    /// [`Self::wire_link`] it into the existing mesh.
    ///
    /// The Phase-0 [`crate::runner::StubTreeRunner`] does not consume
    /// the directory (it verifies no signatures), so the watch is
    /// forward-looking plumbing for the signature-verifying production
    /// runner. The broadcast is observable today, so join tests can
    /// assert membership propagation (L19: the directory is a single
    /// last-value-wins `watch`, never a per-fixture parallel index).
    pub fn spawn_node_live(&mut self, idx: u32) -> PubkeyThumbprint
    where
        R::Config: Clone,
    {
        // ADR-0004: secrets dropped on scope exit (ZeroizeOnDrop).
        let (typed, _secrets) = derive_keyset_from_seed(mix_seed(self.cfg.top_seed, idx));
        let thumb = typed.thumbprint();
        let bytes = KeySetBytes::from(&typed);
        self.spawn_actor_for(thumb);
        self.directory.insert(thumb, bytes);
        self.broadcast_directory();
        thumb
    }

    /// Build a [`NodeActor`] for `thumb` and insert it into the fleet.
    /// Shared by [`Self::spawn_node`] and [`Self::spawn_node_live`].
    fn spawn_actor_for(&mut self, thumb: PubkeyThumbprint)
    where
        R::Config: Clone,
    {
        let mut actor_cfg = NodeActorConfig::<R>::for_test(thumb, self.cfg.runner_cfg.clone());
        actor_cfg.mailbox_capacity = self.cfg.mailbox_capacity;
        actor_cfg.report_interval = self.cfg.report_interval;
        // ADR-0002 §5: the per-transport RNG seed is the thumbprint
        // verbatim (sylvan truncated the Ed25519 pubkey to 32 bytes;
        // the four-pubkey thumbprint is already that width).
        actor_cfg.transport_seed = thumb.0;

        let actor = NodeActor::spawn(actor_cfg, self.aggregator_tx.clone());
        self.actors.insert(thumb, actor);
    }

    /// Subscribe to the live-membership verifying-key directory. The
    /// receiver observes the latest directory snapshot and every
    /// subsequent change driven by [`Self::spawn_node_live`] /
    /// [`Self::kill_node`].
    pub fn vk_directory_rx(&self) -> watch::Receiver<Arc<HashMap<PubkeyThumbprint, KeySetBytes>>> {
        self.vk_directory_tx.subscribe()
    }

    /// Broadcast the current directory snapshot. `watch::Sender::send`
    /// only errs when there are no receivers, which is benign — the
    /// latest value is retained for future subscribers.
    fn broadcast_directory(&self) {
        let _ = self.vk_directory_tx.send(Arc::new(self.directory.clone()));
    }

    /// Wire a bidirectional link between two nodes with the kind's
    /// default params.
    pub async fn wire_link(
        &mut self,
        a: PubkeyThumbprint,
        b: PubkeyThumbprint,
        kind: LinkKind,
    ) -> Result<(), FleetError> {
        let params = kind.default_params();
        self.wire_link_with_params(a, b, kind, params).await
    }

    /// Wire a bidirectional link with explicit [`LinkParams`].
    ///
    /// Implemented as two [`Self::wire_link_directional`] calls so the
    /// symmetric and asymmetric paths share one wiring primitive. The
    /// first directional call validates both endpoints exist before it
    /// touches either half, so a failed wire leaves the fleet untouched.
    pub async fn wire_link_with_params(
        &mut self,
        a: PubkeyThumbprint,
        b: PubkeyThumbprint,
        kind: LinkKind,
        params: LinkParams,
    ) -> Result<(), FleetError> {
        self.wire_link_directional(a, b, kind, params.clone())
            .await?;
        self.wire_link_directional(b, a, kind, params).await?;
        Ok(())
    }

    /// Wire **one half** of a link: `from`'s [`crate::transport::VirtualTransport`] gains
    /// an outbound link to `to`, so `from` can send frames to `to`. The
    /// reverse direction is untouched.
    ///
    /// This is the asymmetric-link primitive (Tier 1): wiring only
    /// `a→b` models a link where `a` reaches `b` but `b` cannot reach
    /// `a`. A synthetic [`crate::peer::TransportEvent::PeerUp`] is
    /// delivered to `from`'s own mailbox (matching what an inbound QUIC
    /// accept would surface on the production path).
    pub async fn wire_link_directional(
        &mut self,
        from: PubkeyThumbprint,
        to: PubkeyThumbprint,
        kind: LinkKind,
        params: LinkParams,
    ) -> Result<(), FleetError> {
        if from == to {
            return Err(FleetError::SelfLink);
        }
        // `to`'s mailbox is the channel `from`'s transport pushes frames
        // into. Resolve both endpoints before the wiring `await` so a
        // missing node leaves nothing partially wired.
        let mailbox_to = self
            .actors
            .get(&to)
            .ok_or(FleetError::UnknownNode(to))?
            .mailbox_tx();
        let transport_from = self
            .actors
            .get(&from)
            .ok_or(FleetError::UnknownNode(from))?
            .transport();
        transport_from.wire_link(to, mailbox_to, kind, params).await;
        Ok(())
    }

    /// Unwire a bidirectional link. Triggers synthetic `PeerDown` on
    /// each side. Both endpoints are validated before either half is
    /// touched, so the unwire stays atomic.
    pub async fn unwire_link(
        &mut self,
        a: PubkeyThumbprint,
        b: PubkeyThumbprint,
    ) -> Result<(), FleetError> {
        if !self.actors.contains_key(&a) {
            return Err(FleetError::UnknownNode(a));
        }
        if !self.actors.contains_key(&b) {
            return Err(FleetError::UnknownNode(b));
        }
        self.unwire_link_directional(a, b).await?;
        self.unwire_link_directional(b, a).await?;
        Ok(())
    }

    /// Unwire **one half** of a link: remove `from`'s outbound link to
    /// `to`. `from` can no longer send to `to`, and a synthetic
    /// [`crate::peer::TransportEvent::PeerDown`] is delivered to `from`'s
    /// own mailbox so `from`'s runner observes the half-break (L11 — the
    /// directional loss is visible, not silent). The reverse direction
    /// is untouched, modelling a one-way link failure.
    pub async fn unwire_link_directional(
        &mut self,
        from: PubkeyThumbprint,
        to: PubkeyThumbprint,
    ) -> Result<(), FleetError> {
        let transport_from = self
            .actors
            .get(&from)
            .ok_or(FleetError::UnknownNode(from))?
            .transport();
        transport_from.unwire_link(to).await;
        Ok(())
    }

    /// All directed half-links currently wired, as `(from, to)` pairs:
    /// `from`'s [`crate::transport::VirtualTransport`] holds an outbound link to `to`. A
    /// healthy bidirectional link appears as two entries (`(a, b)` and
    /// `(b, a)`); an asymmetric link appears as one. Used by the churn
    /// driver's flap selector and by tests asserting topology.
    pub fn wired_links(&self) -> Vec<(PubkeyThumbprint, PubkeyThumbprint)> {
        let mut out = Vec::new();
        for (from, actor) in &self.actors {
            for to in actor.transport().connected_peers() {
                out.push((*from, to));
            }
        }
        out
    }

    /// Remove a node from the fleet. Triggers `PeerDown` on every
    /// remaining peer that had this node wired. Drops the actor. If the
    /// node was a live-membership member, removes it from the directory
    /// and rebroadcasts.
    pub async fn kill_node(&mut self, target: PubkeyThumbprint) -> Result<(), FleetError> {
        let actor = self
            .actors
            .remove(&target)
            .ok_or(FleetError::UnknownNode(target))?;
        for other in self.actors.values() {
            other.transport().unwire_link(target).await;
        }
        actor.shutdown().await;
        if self.directory.remove(&target).is_some() {
            self.broadcast_directory();
        }
        Ok(())
    }

    pub fn node_count(&self) -> usize {
        self.actors.len()
    }

    pub fn nodes(&self) -> impl Iterator<Item = PubkeyThumbprint> + '_ {
        self.actors.keys().copied()
    }

    pub fn snapshot(&self, thumb: PubkeyThumbprint) -> Option<R::Snapshot> {
        self.actors.get(&thumb).map(|a| a.snapshot())
    }

    /// Poll the fleet snapshots until every node elects the same root
    /// and that state holds for `stability_for`, or `timeout` elapses.
    pub async fn await_convergence(
        &self,
        timeout: Duration,
        stability_for: Duration,
        poll_interval: Duration,
    ) -> Result<PubkeyThumbprint, AwaitConvergenceError> {
        let deadline = Instant::now() + timeout;
        let mut stable_since: Option<Instant> = None;
        let mut last_root: Option<PubkeyThumbprint> = None;

        loop {
            if Instant::now() >= deadline {
                return Err(AwaitConvergenceError::Timeout {
                    distinct_roots: self.distinct_roots(),
                });
            }
            let snapshots: Vec<Option<PubkeyThumbprint>> = self
                .actors
                .values()
                .map(|a| a.snapshot().elected_root())
                .collect();
            let unanimous_root = snapshots
                .first()
                .and_then(|r| *r)
                .filter(|root| snapshots.iter().all(|r| r.as_ref() == Some(root)));
            match unanimous_root {
                Some(root) if Some(root) == last_root => {
                    if let Some(since) = stable_since {
                        if since.elapsed() >= stability_for {
                            return Ok(root);
                        }
                    } else {
                        stable_since = Some(Instant::now());
                    }
                }
                Some(root) => {
                    last_root = Some(root);
                    stable_since = Some(Instant::now());
                }
                None => {
                    last_root = None;
                    stable_since = None;
                }
            }
            tokio::time::sleep(poll_interval).await;
        }
    }

    fn distinct_roots(&self) -> usize {
        use std::collections::BTreeSet;
        let roots: BTreeSet<Option<PubkeyThumbprint>> = self
            .actors
            .values()
            .map(|a| a.snapshot().elected_root())
            .collect();
        roots.len()
    }

    /// Drain all actors and stop the aggregator. Returns the
    /// aggregator's summary.
    pub async fn shutdown(mut self) -> AggregatorSummary {
        let actors: Vec<NodeActor<R>> = self.actors.drain().map(|(_, a)| a).collect();
        for a in actors {
            a.shutdown().await;
        }
        let _ = self.aggregator_shutdown_tx.send(());
        drop(self.aggregator_tx);
        self.aggregator_handle.await.unwrap_or_default()
    }
}

/// Thin test-only shim: `mix_seed(top_seed, idx)` →
/// [`prudent_core::derive_keyset_from_seed`] → project to
/// [`KeySetBytes`] + compute thumbprint. Retained for the unit tests
/// below that pin the determinism + length invariants; production
/// callers (`spawn_node`, `derive_directory`) inline the same call
/// chain so they can skip the bytes projection when only the thumb is
/// needed. `#[cfg(test)]` so clippy `dead_code` doesn't flag it in the
/// release build.
#[cfg(test)]
fn derive_keyset(top_seed: [u8; 32], idx: u32) -> (PubkeyThumbprint, KeySetBytes) {
    let seed = mix_seed(top_seed, idx);
    let (typed, _secrets) = derive_keyset_from_seed(seed);
    let bytes = KeySetBytes::from(&typed);
    let thumb = typed.thumbprint();
    (thumb, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use prudent_core::{
        ED25519_PUBKEY_LEN, MLDSA44_PUBKEY_LEN, MLKEM768_PUBKEY_LEN, X25519_PUBKEY_LEN,
    };

    #[test]
    fn derive_keyset_is_deterministic_at_fixed_inputs() {
        let top = [3u8; 32];
        let (t1, ks1) = derive_keyset(top, 0);
        let (t2, ks2) = derive_keyset(top, 0);
        assert_eq!(t1, t2);
        assert_eq!(ks1.ed25519, ks2.ed25519);
        assert_eq!(ks1.mldsa, ks2.mldsa);
        assert_eq!(ks1.x25519, ks2.x25519);
        assert_eq!(ks1.mlkem, ks2.mlkem);
    }

    #[test]
    fn derive_keyset_differs_across_idx() {
        let top = [3u8; 32];
        let (t0, _) = derive_keyset(top, 0);
        let (t1, _) = derive_keyset(top, 1);
        assert_ne!(t0, t1);
    }

    #[test]
    fn keyset_pubkey_lengths_are_canonical() {
        let (_, ks) = derive_keyset([0u8; 32], 0);
        assert_eq!(ks.ed25519.len(), ED25519_PUBKEY_LEN);
        assert_eq!(ks.mldsa.len(), MLDSA44_PUBKEY_LEN);
        assert_eq!(ks.x25519.len(), X25519_PUBKEY_LEN);
        assert_eq!(ks.mlkem.len(), MLKEM768_PUBKEY_LEN);
    }
}
