//! [`VirtualTransport`] — in-process [`PeerTransport`] used by
//! [`crate::actor::NodeActor`] to wire simulated nodes to each other
//! via [`tokio::sync::mpsc`] channels.
//!
//! REWRITE from sylvan/sim-actor. The structure mirrors sylvan; the
//! trait dependencies are now Prudent-local (`crate::peer::PeerTransport`,
//! identifiers are `PubkeyThumbprint`, frames are the runner's
//! associated `Frame` type).
//!
//! Each actor owns one `Arc<VirtualTransport>`. Outbound state lives in
//! a per-peer [`OutboundLink`] holding a clone of the peer's mailbox
//! sender plus [`super::link::LinkParams`] controlling latency, drop
//! dice, and MTU before delivery. The drop / latency dice consume a
//! per-transport `ChaCha20Rng` so cross-frame randomness is
//! deterministic at a fixed seed (which is the per-node thumbprint —
//! see [`super::actor::NodeActor::spawn`]).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use rand::Rng as _;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use tokio::sync::mpsc;

use crate::link::{LinkKind, LinkParams};
// ADR-0070 Wave B.1: these types relocated to `prudent_mesh::transport`.
// Sim's `peer.rs` re-exports them for backward compatibility; this
// import goes through there to keep the surface area minimal.
use crate::peer::{PeerTransport, TransportError, TransportEvent, TransportRegistry};
use prudent_core::PubkeyThumbprint;

/// One half of a wired link. Held inside `VirtualTransport`'s internal
/// per-peer table (keyed by peer thumbprint). The `tx` is a clone of
/// the peer's mailbox sender — sending on it pushes a
/// [`TransportEvent::Frame`] into the peer's runner.
pub struct OutboundLink<F>
where
    F: Clone + Send + Sync + 'static,
{
    pub kind: LinkKind,
    pub params: LinkParams,
    pub tx: mpsc::Sender<TransportEvent<F>>,
}

// ADR-0070 Wave B.1: `FrameSize` relocated to
// `prudent_mesh::transport::FrameSize`. Re-exported for the existing
// `prudent_sim::transport::FrameSize` import path. `impl FrameSize for
// StubFrame` stays here (sim owns StubFrame; the orphan rule lets us
// impl the foreign trait on a local type).
pub use prudent_mesh::transport::FrameSize;

impl FrameSize for crate::runner::StubFrame {
    fn encoded_len(&self) -> usize {
        self.0.len()
    }
}

/// Serialization delay for `encoded_len` bytes on a link advertising
/// `throughput_bps` bits/sec: `encoded_len * 8 / bps` seconds. Returns
/// [`Duration::ZERO`] when the link advertises no throughput cap
/// (`None`) or a zero rate. Pure + deterministic — the throughput half
/// of the Tier 1 link model. Saturating arithmetic guards the
/// `bytes → bits → nanos` widening against overflow on absurd inputs.
fn serialization_delay(encoded_len: usize, throughput_bps: Option<u64>) -> Duration {
    match throughput_bps {
        Some(bps) if bps > 0 => {
            let ns = (encoded_len as u64)
                .saturating_mul(8)
                .saturating_mul(1_000_000_000)
                / bps;
            Duration::from_nanos(ns)
        }
        _ => Duration::ZERO,
    }
}

/// In-process [`PeerTransport`] implementation.
///
/// Generic over the runner's frame type. The frame type must impl
/// [`FrameSize`] so the MTU gate has an authoritative length.
pub struct VirtualTransport<F>
where
    F: Clone + Send + Sync + 'static + FrameSize,
{
    self_thumb: PubkeyThumbprint,
    /// Sender side of the mailbox feeding the owning actor's runner.
    /// `wire_link` delivers synthetic [`TransportEvent::PeerUp`]
    /// events here so the runner registers the peer (matches what a
    /// real `QuicPeerTransport` would do on accepting an inbound
    /// connection).
    events_tx: mpsc::Sender<TransportEvent<F>>,
    /// Per-peer link state.
    outbound: RwLock<HashMap<PubkeyThumbprint, OutboundLink<F>>>,
    /// Shared registry passed to the runner's `spawn()`. `wire_link`
    /// populates it with the peer's mailbox sender so the runner can
    /// reach peers directly (e.g. for periodic broadcast). This is
    /// the same `Arc` the actor passes to the runner.
    registry: Arc<TransportRegistry<F>>,
    /// Drop-dice / latency-sample RNG. Behind a mutex so the trait's
    /// `&self` API can mutate it.
    rng: Mutex<ChaCha20Rng>,
}

impl<F> VirtualTransport<F>
where
    F: Clone + Send + Sync + 'static + FrameSize,
{
    /// Construct a fresh transport bound to a mailbox. The `seed` is
    /// per-actor (derived from the actor's `PubkeyThumbprint`) so cross-
    /// frame randomness is deterministic. The `registry` is the same
    /// `Arc<TransportRegistry>` passed to the runner's `spawn()` —
    /// `wire_link` populates it with peer mailboxes so the runner can
    /// reach them.
    pub fn new(
        self_thumb: PubkeyThumbprint,
        events_tx: mpsc::Sender<TransportEvent<F>>,
        registry: Arc<TransportRegistry<F>>,
        seed: [u8; 32],
    ) -> Self {
        Self {
            self_thumb,
            events_tx,
            outbound: RwLock::new(HashMap::new()),
            registry,
            rng: Mutex::new(ChaCha20Rng::from_seed(seed)),
        }
    }

    /// Add (or replace) the outbound half of a link to `peer`. Also
    /// delivers a synthetic [`TransportEvent::PeerUp`] on the owning
    /// actor's mailbox so the runner observes the peer.
    ///
    /// `peer_events_tx` must be a clone of the peer's own mailbox
    /// sender — the channel the peer's runner is reading.
    pub async fn wire_link(
        &self,
        peer: PubkeyThumbprint,
        peer_events_tx: mpsc::Sender<TransportEvent<F>>,
        kind: LinkKind,
        params: LinkParams,
    ) {
        let link = OutboundLink {
            kind,
            params,
            tx: peer_events_tx.clone(),
        };
        self.outbound
            .write()
            .expect("outbound rwlock poisoned")
            .insert(peer, link);
        // Mirror the peer mailbox into the shared registry so the
        // runner's own `Arc<TransportRegistry>` lookups find it.
        self.registry.register(peer, peer_events_tx);
        let _ = self.events_tx.send(TransportEvent::PeerUp(peer)).await;
    }

    /// Remove the outbound half of a link and deliver a synthetic
    /// [`TransportEvent::PeerDown`] on the owning actor's mailbox.
    pub async fn unwire_link(&self, peer: PubkeyThumbprint) {
        let removed = self
            .outbound
            .write()
            .expect("outbound rwlock poisoned")
            .remove(&peer)
            .is_some();
        if removed {
            // Mirror the removal into the shared registry.
            self.registry.unregister(peer);
            let _ = self.events_tx.send(TransportEvent::PeerDown(peer)).await;
        }
    }

    async fn deliver(
        &self,
        peer: PubkeyThumbprint,
        frame: &F,
        non_blocking: bool,
    ) -> Result<(), TransportError> {
        // Snapshot the link state. We copy what we need from the map
        // entry so the read lock doesn't span the `await` points below.
        let (tx, params) = {
            let guard = self.outbound.read().expect("outbound rwlock poisoned");
            let Some(link) = guard.get(&peer) else {
                return Err(TransportError::PeerUnreachable { peer });
            };
            (link.tx.clone(), link.params.clone())
        };

        // L11 + ADR-0002 §3: surface oversize as a returned error, not a
        // silent drop. The MTU gate sits at the link advertisement —
        // matches the production path's behaviour at the Hello-time
        // wire_mtu cap.
        let encoded_len = frame.encoded_len();
        if let Some(cap) = params.wire_mtu {
            if encoded_len > usize::from(cap) {
                return Err(TransportError::OversizeRecord {
                    size: encoded_len,
                    max: usize::from(cap),
                });
            }
        }

        // Drop dice + latency sample. Both consume the per-transport
        // RNG so cross-frame randomness is deterministic at a fixed
        // seed.
        let (drop, propagation_delay) = {
            let mut rng = self.rng.lock().expect("rng mutex poisoned");
            let drop = params.drop_rate > 0.0 && rng.gen::<f64>() < params.drop_rate;
            let delay = params.latency.sample(&mut rng);
            (drop, delay)
        };

        // Throughput model (ADR-0002 §7 / Tier 1): add the *serialization
        // delay* — the time to clock `encoded_len` bytes onto a link of
        // `throughput_bps` bits/sec — on top of the propagation latency
        // sampled above. This is deterministic (derived purely from frame
        // size + the link's advertised rate, no RNG and no wall-clock), so
        // it composes with the L18 determinism lane. A v1 limitation: only
        // serialization is modelled, NOT queue backpressure — a saturated
        // link slows every frame by its serialization time but does not
        // build a queue, drop, or reorder. Token-bucket backpressure is
        // deferred (see plan "Open risks").
        let delay = propagation_delay
            .saturating_add(serialization_delay(encoded_len, params.throughput_bps));
        if drop {
            // Silent drop — matches a lossy radio.
            return Ok(());
        }

        let event = TransportEvent::Frame {
            from: self.self_thumb,
            frame: frame.clone(),
        };

        if delay.is_zero() {
            // Fast path: deliver inline.
            if non_blocking {
                tx.try_send(event).map_err(|err| match err {
                    mpsc::error::TrySendError::Full(_) => TransportError::PeerOverloaded { peer },
                    mpsc::error::TrySendError::Closed(_) => {
                        TransportError::PeerUnreachable { peer }
                    }
                })
            } else {
                tx.send(event)
                    .await
                    .map_err(|_| TransportError::PeerUnreachable { peer })
            }
        } else {
            // Latency path: spawn a detached task so the sender doesn't
            // block on the link's RTT. Receiver-dropped between the
            // sleep and the send becomes a silent drop — matches a
            // lossy real link.
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = tx.send(event).await;
            });
            Ok(())
        }
    }
}

#[async_trait]
impl<F> PeerTransport<F> for VirtualTransport<F>
where
    F: Clone + Send + Sync + 'static + FrameSize,
{
    fn kind(&self) -> &'static str {
        "virtual"
    }

    async fn send(&self, peer: PubkeyThumbprint, frame: &F) -> Result<(), TransportError> {
        self.deliver(peer, frame, false).await
    }

    async fn try_send(&self, peer: PubkeyThumbprint, frame: &F) -> Result<(), TransportError> {
        self.deliver(peer, frame, true).await
    }

    fn connected_peers(&self) -> Vec<PubkeyThumbprint> {
        self.outbound
            .read()
            .expect("outbound rwlock poisoned")
            .keys()
            .copied()
            .collect()
    }

    async fn shutdown(&self) {
        let peers: Vec<PubkeyThumbprint> = self
            .outbound
            .read()
            .expect("outbound rwlock poisoned")
            .keys()
            .copied()
            .collect();
        for peer in peers {
            self.unwire_link(peer).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::StubFrame;

    #[test]
    fn serialization_delay_no_cap_is_zero() {
        assert_eq!(serialization_delay(1500, None), Duration::ZERO);
        assert_eq!(serialization_delay(1500, Some(0)), Duration::ZERO);
    }

    #[test]
    fn serialization_delay_matches_bytes_over_rate() {
        // 1500 bytes = 12_000 bits. At 2 Mbit/s (HaLow default) that is
        // 12_000 / 2_000_000 = 6 ms of serialization time.
        let d = serialization_delay(1500, Some(2_000_000));
        assert_eq!(d, Duration::from_millis(6));
        // A 250-byte frame on the same link: 2000 bits / 2e6 = 1 ms.
        assert_eq!(
            serialization_delay(250, Some(2_000_000)),
            Duration::from_millis(1)
        );
    }

    #[test]
    fn serialization_delay_is_deterministic() {
        // Pure function of (len, rate): same inputs → identical output,
        // no RNG / wall-clock (L18).
        let a = serialization_delay(4096, Some(1_000_000));
        let b = serialization_delay(4096, Some(1_000_000));
        assert_eq!(a, b);
    }

    #[cfg_attr(madsim, madsim::test)]
    #[cfg_attr(not(madsim), tokio::test)]
    async fn wire_link_delivers_peer_up_to_own_mailbox() {
        let (tx_a, mut rx_a) = mpsc::channel::<TransportEvent<StubFrame>>(8);
        let (tx_b, _rx_b) = mpsc::channel::<TransportEvent<StubFrame>>(8);
        let self_thumb = PubkeyThumbprint([1u8; 32]);
        let peer_thumb = PubkeyThumbprint([2u8; 32]);
        let registry = Arc::new(TransportRegistry::<StubFrame>::new());
        let a = VirtualTransport::<StubFrame>::new(self_thumb, tx_a, registry, [0u8; 32]);
        a.wire_link(
            peer_thumb,
            tx_b,
            LinkKind::Loopback,
            LinkKind::Loopback.default_params(),
        )
        .await;
        let evt = rx_a.recv().await.expect("PeerUp delivered");
        assert!(matches!(evt, TransportEvent::PeerUp(p) if p == peer_thumb));
    }

    #[cfg_attr(madsim, madsim::test)]
    #[cfg_attr(not(madsim), tokio::test)]
    async fn wire_link_populates_registry() {
        let (tx_a, _rx_a) = mpsc::channel::<TransportEvent<StubFrame>>(8);
        let (tx_b, _rx_b) = mpsc::channel::<TransportEvent<StubFrame>>(8);
        let self_thumb = PubkeyThumbprint([1u8; 32]);
        let peer_thumb = PubkeyThumbprint([2u8; 32]);
        let registry = Arc::new(TransportRegistry::<StubFrame>::new());
        let a = VirtualTransport::<StubFrame>::new(self_thumb, tx_a, registry.clone(), [0u8; 32]);
        a.wire_link(
            peer_thumb,
            tx_b,
            LinkKind::Loopback,
            LinkKind::Loopback.default_params(),
        )
        .await;
        assert!(
            registry.get(peer_thumb).is_some(),
            "wire_link should publish peer mailbox to shared registry"
        );
        a.unwire_link(peer_thumb).await;
        assert!(
            registry.get(peer_thumb).is_none(),
            "unwire_link should remove peer mailbox from shared registry"
        );
    }

    #[cfg_attr(madsim, madsim::test)]
    #[cfg_attr(not(madsim), tokio::test)]
    async fn oversize_record_is_a_returned_error() {
        let (tx_a, _rx_a) = mpsc::channel::<TransportEvent<StubFrame>>(8);
        let (tx_b, _rx_b) = mpsc::channel::<TransportEvent<StubFrame>>(8);
        let self_thumb = PubkeyThumbprint([1u8; 32]);
        let peer_thumb = PubkeyThumbprint([2u8; 32]);
        let registry = Arc::new(TransportRegistry::<StubFrame>::new());
        let a = VirtualTransport::<StubFrame>::new(self_thumb, tx_a, registry, [0u8; 32]);
        // HaLow advertises wire_mtu = Some(1500). Send a 2000-byte frame.
        a.wire_link(
            peer_thumb,
            tx_b,
            LinkKind::HaLow,
            LinkKind::HaLow.default_params(),
        )
        .await;
        let big = StubFrame(vec![0u8; 2000]);
        let res = a.send(peer_thumb, &big).await;
        match res {
            Err(TransportError::OversizeRecord { size, max }) => {
                assert_eq!(size, 2000);
                assert_eq!(max, 1500);
            }
            other => panic!("expected OversizeRecord, got {other:?}"),
        }
    }
}
