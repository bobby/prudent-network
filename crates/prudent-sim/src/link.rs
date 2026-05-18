//! Per-link channel properties: latency distribution, drop rate, MTU,
//! link kind. These attach to the outbound side of each
//! [`super::transport::VirtualTransport`] link — when an actor sends to
//! a peer, the link properties shape delivery before the frame arrives
//! at the peer's mailbox.
//!
//! Properties model the *medium*, not the daemon's protocol-knob layer.
//!
//! PORT_ADAPT from sylvan/sim-actor. The `LoRa` variant is dropped per
//! `MESH_ROUTING §1` (Prudent does not natively route over LoRa — those
//! networks are reached via explicit MeshCore / Reticulum gateway nodes).
//! The lattice ordering `Loopback < Ethernet < HaLow` is preserved (the
//! sylvan ordering, sans LoRa).

use std::time::Duration;

use rand::Rng;
use rand_chacha::ChaCha20Rng;

/// Physical-medium classification. Drives the per-kind
/// [`LinkKind::default_params`] presets and surfaces in
/// [`super::aggregator::TickReport`] events for diagnostics.
///
/// Note the absence of a `LoRa` variant: see module-level docs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LinkKind {
    /// 802.11ah long-range Wi-Fi. ~8 ms RTT, low loss, 1500 B MTU.
    HaLow,
    /// Wired Ethernet / fast LAN. ~0.5 ms RTT, no advertised MTU cap.
    Ethernet,
    /// In-process loopback. Zero latency, zero loss, no MTU cap. Used
    /// in unit tests and as the trivial baseline for convergence checks.
    Loopback,
}

impl LinkKind {
    /// Sensible defaults for this medium. Tests / scenarios can override
    /// any field by constructing a [`LinkParams`] directly.
    pub fn default_params(self) -> LinkParams {
        match self {
            LinkKind::HaLow => LinkParams {
                latency: LatencyDist::Uniform {
                    min: Duration::from_millis(6),
                    max: Duration::from_millis(10),
                },
                drop_rate: 0.001,
                wire_mtu: Some(1500),
                throughput_bps: Some(2_000_000),
            },
            LinkKind::Ethernet => LinkParams {
                latency: LatencyDist::Uniform {
                    min: Duration::from_micros(400),
                    max: Duration::from_micros(600),
                },
                drop_rate: 0.0,
                wire_mtu: None,
                throughput_bps: None,
            },
            LinkKind::Loopback => LinkParams {
                latency: LatencyDist::Fixed(Duration::ZERO),
                drop_rate: 0.0,
                wire_mtu: None,
                throughput_bps: None,
            },
        }
    }

    /// The link kind a bridge between two zones inherits when those
    /// zones use different physical media: the **more constrained**
    /// (slower, lossier, smaller MTU) of the two. The strength ordering
    /// is `Loopback > Ethernet > HaLow`; `bridge_kind(a, b)` returns
    /// the side closer to `HaLow`. The bridge is the rate-limiting hop,
    /// so its characteristics govern the slow path.
    ///
    /// Examples (ADR-0002 §7 Phase 0.C / `heterogeneous_links`):
    /// * `bridge_kind(Loopback, Ethernet) = Ethernet`
    /// * `bridge_kind(Ethernet, HaLow)    = HaLow`
    /// * `bridge_kind(Loopback, HaLow)    = HaLow`
    ///
    /// This matches sylvan's `heterogeneous_links` bridge-kind semantics
    /// (the bridge inherits the lossy medium's properties, so the test
    /// genuinely stresses propagation across slow inter-zone paths). The
    /// Phase 0.C agent initially named this `weaker` and implemented
    /// the lattice-min direction matching the brief's literal examples,
    /// which inverted this semantics; corrected post-landing, then
    /// renamed `weaker` → `bridge_kind` to make the call-site reading
    /// unambiguous.
    pub fn bridge_kind(a: LinkKind, b: LinkKind) -> LinkKind {
        // Higher `rank` = physically weaker (more constrained).
        fn rank(k: LinkKind) -> u8 {
            match k {
                LinkKind::Loopback => 0,
                LinkKind::Ethernet => 1,
                LinkKind::HaLow => 2,
            }
        }
        if rank(a) >= rank(b) {
            a
        } else {
            b
        }
    }
}

/// Per-frame transformations the link applies before delivery.
#[derive(Clone, Debug)]
pub struct LinkParams {
    pub latency: LatencyDist,
    pub drop_rate: f64,
    /// Hello-time `wire_mtu` advertisement. `None` means "no MTU
    /// constraint advertised" — matches loopback / Ethernet / TCP.
    pub wire_mtu: Option<u16>,
    /// Soft throughput cap (bps). Not enforced in Phase 0.A; reserved
    /// for Phase 0.C heterogeneous-link scenarios.
    pub throughput_bps: Option<u64>,
}

/// Latency distribution for a single frame's delivery.
#[derive(Clone, Debug)]
pub enum LatencyDist {
    Fixed(Duration),
    Uniform { min: Duration, max: Duration },
}

impl LatencyDist {
    /// Sample a delay for one frame.
    pub fn sample(&self, rng: &mut ChaCha20Rng) -> Duration {
        match self {
            LatencyDist::Fixed(d) => *d,
            LatencyDist::Uniform { min, max } => {
                if max <= min {
                    return *min;
                }
                let span_ns = (max.as_nanos() - min.as_nanos()) as u64;
                let offset_ns = rng.gen_range(0..=span_ns);
                *min + Duration::from_nanos(offset_ns)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;

    #[test]
    fn halow_defaults_advertise_1500_mtu() {
        let p = LinkKind::HaLow.default_params();
        assert_eq!(p.wire_mtu, Some(1500));
    }

    #[test]
    fn ethernet_defaults_no_mtu_cap() {
        let p = LinkKind::Ethernet.default_params();
        assert_eq!(p.wire_mtu, None);
        assert_eq!(p.drop_rate, 0.0);
    }

    #[test]
    fn loopback_zero_latency_zero_drop() {
        let p = LinkKind::Loopback.default_params();
        let mut rng = ChaCha20Rng::seed_from_u64(42);
        assert_eq!(p.latency.sample(&mut rng), Duration::ZERO);
        assert_eq!(p.drop_rate, 0.0);
    }

    #[test]
    fn uniform_latency_sample_within_bounds() {
        let dist = LatencyDist::Uniform {
            min: Duration::from_millis(100),
            max: Duration::from_millis(200),
        };
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        for _ in 0..32 {
            let d = dist.sample(&mut rng);
            assert!(d >= Duration::from_millis(100));
            assert!(d <= Duration::from_millis(200));
        }
    }

    #[test]
    fn bridge_kind_picks_more_constrained_medium() {
        // Strength ordering: Loopback > Ethernet > HaLow.
        // `bridge_kind` returns the more-constrained side.
        assert_eq!(
            LinkKind::bridge_kind(LinkKind::Loopback, LinkKind::Ethernet),
            LinkKind::Ethernet
        );
        assert_eq!(
            LinkKind::bridge_kind(LinkKind::Ethernet, LinkKind::HaLow),
            LinkKind::HaLow
        );
        assert_eq!(
            LinkKind::bridge_kind(LinkKind::HaLow, LinkKind::Loopback),
            LinkKind::HaLow
        );
        // Same-kind input is idempotent.
        assert_eq!(
            LinkKind::bridge_kind(LinkKind::HaLow, LinkKind::HaLow),
            LinkKind::HaLow
        );
        // Symmetric.
        assert_eq!(
            LinkKind::bridge_kind(LinkKind::Ethernet, LinkKind::Loopback),
            LinkKind::bridge_kind(LinkKind::Loopback, LinkKind::Ethernet),
        );
    }
}
