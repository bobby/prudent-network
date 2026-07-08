//! The L2 (Ethernet-frame) device abstraction — the substrate-agnostic
//! I/O surface `prudent-l2d` reads/writes frames on.
//!
//! This mirrors `prudent_mesh::tun::TunDevice`, but at **L2**: the unit
//! is a full Ethernet frame (14-byte header + payload), not an IPv6
//! datagram. The kernel TAP / TC-redirect plumbing (Gate V2) is a
//! future `KernelL2Device` behind a `tap-kernel` feature; today only
//! [`memory::MemoryL2Device`] exists so the seal/open path is testable
//! without root or batman-adv.

pub mod memory;

// Real kernel TAP device (Gate V2). Linux/macOS only, behind `daemon`,
// never under the madsim determinism lane. `tun-rs` `Layer::L2`, ADR-0073.
#[cfg(all(
    feature = "daemon",
    not(madsim),
    any(target_os = "linux", target_os = "macos")
))]
pub mod kernel;
#[cfg(all(
    feature = "daemon",
    not(madsim),
    any(target_os = "linux", target_os = "macos")
))]
pub use kernel::KernelL2Device;

use std::future::Future;

use prudent_core::l2::MacAddr;

/// Errors from an [`L2Device`].
#[derive(Debug, thiserror::Error)]
pub enum L2DeviceError {
    /// The read buffer was smaller than the incoming frame.
    #[error("read buffer too small: {frame} bytes, buffer {buf}")]
    BufferTooSmall { frame: usize, buf: usize },
    /// The device closed (peer dropped, kernel iface removed).
    #[error("l2 device closed")]
    Closed,
    /// A frame exceeded the device MTU on write.
    #[error("frame exceeds device MTU: {actual} > {mtu}")]
    FrameTooLarge { actual: usize, mtu: usize },
    /// An underlying kernel-device I/O error (TAP open / read / write).
    #[error("l2 device I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// A bidirectional L2 frame device. `read_frame` yields the next full
/// Ethernet frame; `write_frame` injects one. Both are `async` so the
/// same trait serves the in-memory test device and a future kernel TAP.
pub trait L2Device: Send + Sync + 'static {
    /// Read the next Ethernet frame into `buf`; returns its length.
    fn read_frame(
        &self,
        buf: &mut [u8],
    ) -> impl Future<Output = Result<usize, L2DeviceError>> + Send;

    /// Write one Ethernet frame.
    fn write_frame(&self, frame: &[u8]) -> impl Future<Output = Result<(), L2DeviceError>> + Send;

    /// This device's own originator MAC.
    fn mac(&self) -> MacAddr;

    /// The device MTU (max Ethernet frame length).
    fn mtu(&self) -> usize;
}
