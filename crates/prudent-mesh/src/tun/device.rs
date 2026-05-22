//! `TunDevice` trait — uniform async surface across the kernel +
//! in-memory test impls (Phase 2C.5, ADR-0052).
//!
//! Production implementers wrap a real TUN device (Linux
//! `/dev/net/tun`, macOS `utun`). Test implementers like
//! [`super::MemoryTunDevice`] back the trait with tokio mpsc
//! channels so the forwarding-pipeline tests can drive the surface
//! without kernel involvement.
//!
//! # Why a trait, not a struct
//!
//! The trait shape lets Phase 2C.7's forwarder be generic over the
//! TUN backing — kernel for production, memory for tests, and
//! a future namespace-isolated impl for CI fleets that have
//! `CAP_NET_ADMIN` in some lanes but not others.
//!
//! # Native `async fn` in trait — no `dyn TunDevice`
//!
//! Object-safety isn't required: the consumer (the 2C.7 forwarder)
//! takes the trait by generic parameter, not behind a `dyn`. Native
//! `async fn` (stable since 1.75) keeps the hot-path zero-cost — no
//! per-call boxed-future allocation, no `async_trait` proc-macro
//! expansion in the consumer.

use std::io;

use crate::tun::packet::PacketParseError;

/// L7 cap on a single TUN packet. The IPv6 MTU floor is 1280 B
/// (RFC 8200 §5); production TUN interfaces typically negotiate
/// 1500 B (Ethernet). The cap is generous to allow jumbograms and
/// larger MTUs operators configure for high-throughput inter-DC
/// links, but bounded so a kernel quirk can't push a multi-megabyte
/// packet into our allocator.
pub const MAX_TUN_PACKET_LEN: usize = 65_535;

/// Errors returned by [`TunDevice`] methods (L11).
#[derive(Debug, thiserror::Error)]
pub enum TunError {
    /// The underlying OS device returned an I/O error (read / write /
    /// open). Operator log surfaces the kind via `Display`.
    #[error("TUN I/O error: {0}")]
    Io(#[from] io::Error),

    /// The packet read from the device failed IPv6 header parsing.
    /// Bumps `tun_invalid_packets_total` at the call site; the
    /// returned variant lets the caller log the specific cause.
    #[error("invalid IPv6 packet from TUN: {0}")]
    Parse(#[from] PacketParseError),

    /// The packet length exceeded [`MAX_TUN_PACKET_LEN`]. The TUN
    /// device's negotiated MTU is normally well below this floor, so
    /// hitting the cap indicates either a misconfigured device or an
    /// adversarial / debugging input. Either way, drop + log.
    #[error("TUN packet length {len} exceeds L7 cap {max}", max = MAX_TUN_PACKET_LEN)]
    TooLarge { len: usize },

    /// The buffer supplied to `read_packet` is smaller than
    /// [`MAX_TUN_PACKET_LEN`] bytes. The kernel's `read(2)` would
    /// silently truncate; the impl rejects early so callers fix their
    /// allocation rather than seeing subtly corrupted packets.
    #[error("read_packet buffer {len}B < required minimum {min}B", min = MAX_TUN_PACKET_LEN)]
    BufferTooSmall { len: usize },
}

/// Uniform async TUN surface.
///
/// Implementers MUST be `Send + Sync` so the forwarder task can hold
/// the device across spawn points. `'static` is required because the
/// forwarder owns the device for the lifetime of the runner.
pub trait TunDevice: Send + Sync + 'static {
    /// Read the next IPv6 packet from the device into a caller-owned
    /// buffer. Returns the number of bytes written (always at least
    /// [`super::packet::IPV6_HEADER_LEN`] on success). The caller
    /// MUST pass a buffer of at least [`MAX_TUN_PACKET_LEN`] bytes —
    /// shorter buffers return [`TunError::BufferTooSmall`].
    ///
    /// The kernel TUN impl reads one packet per call (one-to-one
    /// with the kernel's `read(2)` syscall); the memory impl pops
    /// one packet off the mpsc channel.
    fn read_packet(
        &self,
        buf: &mut [u8],
    ) -> impl std::future::Future<Output = Result<usize, TunError>> + Send;

    /// Write one IPv6 packet to the device. The packet MUST be a
    /// complete IPv6 datagram (header + payload) — the device does
    /// not fragment.
    fn write_packet(
        &self,
        packet: &[u8],
    ) -> impl std::future::Future<Output = Result<(), TunError>> + Send;
}
