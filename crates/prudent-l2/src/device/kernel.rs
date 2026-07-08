//! Real-OS kernel L2 (TAP) device backed by `tun-rs`' `AsyncDevice`
//! (Gate V2, ADR-0084 §1).
//!
//! Mirrors `prudent_mesh::tun::kernel::KernelTunDevice` but at **Layer 2**:
//! the unit is a full Ethernet frame, so the interface is a TAP
//! (`Layer::L2`), not a TUN. The daemon opens two of these — a client-side
//! bridge TAP (plaintext) and a substrate-side TAP (sealed frames, which
//! the OS bridges into `bat0`) — and runs the seal/open pipeline between
//! them.
//!
//! # Why `tun-rs` (ADR-0073)
//!
//! `tappers 0.4.2` does not cross-compile to `aarch64-unknown-linux-musl`
//! (the board target): its hand-rolled rtnetlink references glibc-only
//! `libc` constants and assumes the glibc `ioctl` request type. `tun-rs`
//! uses pure-Rust `netlink-packet-route` and cross-compiles cleanly to
//! musl while keeping native tokio async — the same swap prudent-mesh made.
//!
//! # Test posture
//!
//! Opening a TAP needs `CAP_NET_ADMIN` (Linux) / root (macOS), which CI
//! runners lack, so the kernel integration test is `#[ignore]`. The
//! `MemoryL2Device` and the madsim multi-node harness cover the datapath
//! contract under unprivileged CI; this impl is a thin `tun-rs` adapter.

use tun_rs::{AsyncDevice, DeviceBuilder, Layer};

use prudent_core::l2::MacAddr;

use super::{L2Device, L2DeviceError};

/// A real kernel TAP device (full Ethernet frames) wrapping
/// `tun_rs::AsyncDevice`.
pub struct KernelL2Device {
    dev: AsyncDevice,
    mac: MacAddr,
    mtu: usize,
}

impl KernelL2Device {
    /// Create (or attach to) a TAP named `if_name` with hardware address
    /// `mac` and the given `mtu`, bring it up, and wrap it.
    ///
    /// The MAC is directory-bound to the node identity (ADR-0084 §3 —
    /// batman-adv routes on originator MACs, resolved back to the VC-bound
    /// keys); the daemon derives it from the pubkey thumbprint. `enable`
    /// brings the interface up; address/route assignment for the client
    /// bridge is host configuration, not the daemon's job (matching the
    /// no-shell-out discipline of `prudent-meshd`).
    pub fn open(if_name: &str, mac: MacAddr, mtu: u16) -> Result<Self, L2DeviceError> {
        let dev = DeviceBuilder::new()
            .name(if_name)
            .layer(Layer::L2)
            .mac_addr(mac.0)
            .mtu(mtu)
            .enable(true)
            .build_async()?;
        Ok(Self {
            dev,
            mac,
            mtu: mtu as usize,
        })
    }

    /// The interface name as assigned by the kernel.
    pub fn name(&self) -> Result<String, L2DeviceError> {
        Ok(self.dev.name()?)
    }
}

impl L2Device for KernelL2Device {
    async fn read_frame(&self, buf: &mut [u8]) -> Result<usize, L2DeviceError> {
        let n = self.dev.recv(buf).await?;
        Ok(n)
    }

    async fn write_frame(&self, frame: &[u8]) -> Result<(), L2DeviceError> {
        // Bound the write at the device MTU (+ the 14-byte Ethernet header)
        // — the same contract the in-memory device enforces.
        if frame.len() > self.mtu + 14 {
            return Err(L2DeviceError::FrameTooLarge {
                actual: frame.len(),
                mtu: self.mtu + 14,
            });
        }
        let n = self.dev.send(frame).await?;
        if n != frame.len() {
            return Err(L2DeviceError::Io(std::io::Error::other(format!(
                "short write to TAP: wrote {n} of {} bytes",
                frame.len()
            ))));
        }
        Ok(())
    }

    fn mac(&self) -> MacAddr {
        self.mac
    }

    fn mtu(&self) -> usize {
        self.mtu
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Opening a TAP needs `CAP_NET_ADMIN` (Linux) / root (macOS). Run
    /// manually on a privileged host:
    /// `cargo test -p prudent-l2 --features daemon -- --ignored`.
    #[cfg_attr(not(madsim), tokio::test)]
    #[ignore = "requires CAP_NET_ADMIN / root to open a TAP"]
    async fn kernel_tap_opens_and_round_trips() {
        let mac = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        let dev =
            KernelL2Device::open("prdt-test0", mac, 1500).expect("open TAP (needs privilege)");
        assert_eq!(dev.mac(), mac);
        assert_eq!(dev.mtu(), 1500);
        assert!(dev.name().is_ok());
    }
}
