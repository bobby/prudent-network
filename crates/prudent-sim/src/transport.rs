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

use async_trait::async_trait;
use rand::Rng as _;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use tokio::sync::mpsc;

use crate::link::{LinkKind, LinkParams};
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

/// Provider that knows how to compute the encoded length of a frame,
/// for MTU gating. Sim-actor doesn't bake any specific wire format in;
/// the framework's frame type is the runner's choice. To keep the MTU
/// gate functional the framework asks the runner-side caller to supply
/// an `encoded_len` for each `send`/`try_send`.
///
/// Phase 0.A's stub runner uses [`crate::runner::StubFrame`] whose
/// `Vec<u8>` length is the natural encoded length, but the trait stays
/// frame-agnostic.
pub trait FrameSize {
    /// Encoded byte length used by the MTU gate. Implementors of
    /// real wire-encoding paths should return the canonical
    /// CBOR / COSE-encoded length.
    fn encoded_len(&self) -> usize;
}

impl FrameSize for crate::runner::StubFrame {
    fn encoded_len(&self) -> usize {
        self.0.len()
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
        let (drop, delay) = {
            let mut rng = self.rng.lock().expect("rng mutex poisoned");
            let drop = params.drop_rate > 0.0 && rng.gen::<f64>() < params.drop_rate;
            let delay = params.latency.sample(&mut rng);
            (drop, delay)
        };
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
