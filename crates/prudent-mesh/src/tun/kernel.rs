//! Real-OS TUN device backed by `tun-rs` `AsyncDevice`
//! (Phase 2C.5; ADR-0073, superseding ADR-0052's `tappers` choice).
//!
//! Linux + macOS only. Compiled in via
//! `#[cfg(any(target_os = "linux", target_os = "macos"))]` — Windows
//! (wintun) is deferred until a Prudent ops team needs it; iOS /
//! Android / FreeBSD are out of scope for v1.
//!
//! # Why `tun-rs` and not `tappers`
//!
//! ADR-0052 originally wrapped `tappers::tokio::AsyncTun`. `tappers
//! 0.4.2` does not cross-compile to `aarch64-unknown-linux-musl` (the
//! OpenWrt-native target for the H1 hardware bench): its hand-rolled
//! rtnetlink references `libc` constants musl's `libc` crate omits
//! (`RTA_NEWDST` / `RTA_PREF` / `RTA_EXPIRES`) and assumes the glibc
//! `ioctl` request type (`c_ulong` vs musl's `c_int`). `tun-rs` uses
//! pure-Rust `netlink-packet-route` for address config and cross-
//! compiles cleanly to musl while keeping native tokio async and
//! multi-platform coverage. See ADR-0073.
//!
//! # Test posture
//!
//! Opening a TUN device requires `CAP_NET_ADMIN` on Linux and
//! root-equivalent on macOS. Standard CI runners lack this privilege,
//! so the integration test that exercises the kernel device is
//! `#[ignore]` by default and gated on the `prudent_tun_test_kernel`
//! environment variable — set this in a privileged manual run.
//!
//! The `MemoryTunDevice` covers the trait contract under unprivileged
//! CI; the kernel impl is a thin adapter whose only meaningful logic
//! is the address-assignment plumbing.

#![cfg(any(target_os = "linux", target_os = "macos"))]

use tun_rs::{AsyncDevice, DeviceBuilder};

use prudent_core::address::Ipv6Address;

use crate::tun::device::{TunDevice, TunError, MAX_TUN_PACKET_LEN};

/// Host prefix length assigned to the mesh TUN interface. `MESH_ROUTING
/// §2.1` gives a `/48` per network with the IID consuming the low 80
/// bits; `/64` is the conventional host prefix the routing layer
/// expects on the interface.
const MESH_TUN_PREFIX_LEN: u8 = 64;

/// Production TUN device wrapping `tun_rs::AsyncDevice`.
///
/// The constructor brings the interface up and assigns the mesh-derived
/// IPv6 address. The address is the same one embedded in the node's
/// hybrid cert's `SubjectCommonName` (see
/// [`crate::tls::HybridCertBundle::ipv6_address`]).
pub struct KernelTunDevice {
    dev: AsyncDevice,
}

impl KernelTunDevice {
    /// Open a fresh TUN device, assign `address` (mesh-derived IPv6
    /// per `MESH_ROUTING.md §2.1`) as a `/64`, bring it up, and wrap.
    ///
    /// The interface name is OS-assigned (e.g. `utun4` on macOS,
    /// `tun0` on Linux). Callers that need a stable name pass it via
    /// [`Self::new_named`].
    pub fn new(address: Ipv6Address) -> Result<Self, TunError> {
        let ip = std::net::Ipv6Addr::from(address.0);
        let dev = DeviceBuilder::new()
            .ipv6(ip, MESH_TUN_PREFIX_LEN)
            .enable(true)
            .build_async()?;
        Ok(Self { dev })
    }

    /// Open a TUN device with a caller-supplied interface name.
    ///
    /// On macOS the name MUST match `utun<N>` (N ∈ 0..=255); on Linux
    /// it must be a valid `IFNAMSIZ`-bounded string. `tun-rs` returns
    /// an I/O error if the name is invalid.
    pub fn new_named(if_name: &str, address: Ipv6Address) -> Result<Self, TunError> {
        let ip = std::net::Ipv6Addr::from(address.0);
        let dev = DeviceBuilder::new()
            .name(if_name)
            .ipv6(ip, MESH_TUN_PREFIX_LEN)
            .enable(true)
            .build_async()?;
        Ok(Self { dev })
    }

    /// Borrow the underlying `tun-rs` handle. Exposed for tests + for
    /// the future runner integration that may want to query MTU /
    /// interface name dynamically.
    pub fn device(&self) -> &AsyncDevice {
        &self.dev
    }

    /// Interface name as assigned by the kernel. Returns an
    /// `OsString` so callers can decide on lossy / strict UTF-8
    /// conversion at their boundary.
    pub fn name(&self) -> Result<std::ffi::OsString, TunError> {
        let name = self.dev.name()?;
        Ok(std::ffi::OsString::from(name))
    }
}

impl TunDevice for KernelTunDevice {
    async fn read_packet(&self, buf: &mut [u8]) -> Result<usize, TunError> {
        // Enforce the same contract as `MemoryTunDevice`: a buffer
        // smaller than `MAX_TUN_PACKET_LEN` is a caller API violation.
        // The kernel's `read(2)` would silently truncate; we reject
        // early so the caller gets a discriminated error instead of
        // corrupted packet data.
        if buf.len() < MAX_TUN_PACKET_LEN {
            return Err(TunError::BufferTooSmall { len: buf.len() });
        }
        let n = self.dev.recv(buf).await?;
        Ok(n)
    }

    async fn write_packet(&self, packet: &[u8]) -> Result<(), TunError> {
        if packet.len() > MAX_TUN_PACKET_LEN {
            return Err(TunError::TooLarge { len: packet.len() });
        }
        let n = self.dev.send(packet).await?;
        if n != packet.len() {
            return Err(TunError::Io(std::io::Error::other(format!(
                "short write to TUN: wrote {n} of {} bytes",
                packet.len()
            ))));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The kernel impl needs `CAP_NET_ADMIN` (Linux) or root (macOS).
    /// Run manually with `PRUDENT_TUN_TEST_KERNEL=1 cargo test`.
    #[tokio::test]
    #[ignore = "requires CAP_NET_ADMIN / root — set PRUDENT_TUN_TEST_KERNEL=1 to enable"]
    async fn kernel_device_can_be_opened_and_brought_up() {
        // The address is a deterministic ULA — fdab:cdef:102::1.
        let addr = Ipv6Address([
            0xfd, 0xab, 0xcd, 0xef, 0x01, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
        ]);
        let device = KernelTunDevice::new(addr).expect("opening TUN requires CAP_NET_ADMIN");
        // If we got here, the OS assigned a name + we brought it up.
        assert!(device.name().is_ok());
    }
}
