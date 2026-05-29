//! User-facing IPv6 TUN device abstraction (Phase 2C.5, ADR-0052).
//!
//! Per `MESH_ROUTING.md §4.4` the mesh exposes a normal IPv6 network
//! interface to the host. Applications write IPv6 packets to a socket;
//! the kernel routes them to the TUN device; the mesh reads from TUN
//! and forwards via the §3.5 forwarding decision over the §4.1 QUIC
//! inter-peer link. Inbound packets travel the inverse path:
//! incoming QUIC `Data` frame → write to TUN → kernel delivers to the
//! receiving socket.
//!
//! # Module layout
//!
//! | Submodule | Role |
//! |-----------|------|
//! | [`device`] | `TunDevice` trait (native `async fn`) |
//! | [`memory`] | `MemoryTunDevice` for tests |
//! | [`packet`] | IPv6 header parsing helpers |
//! | [`kernel`] | `KernelTunDevice` (Linux + macOS, via `tun-rs`) |
//!
//! # What ships in 2C.5
//!
//! - The trait + memory impl + IPv6 packet parse helpers, all unit-
//!   tested under the unprivileged tokio test runtime.
//! - The kernel impl wrapping `tun_rs::AsyncDevice` — compiled
//!   in on Linux + macOS, gated by `#[cfg(target_os = ...)]`.
//!   (ADR-0073 swapped the backing crate from `tappers` to `tun-rs`.)
//! - Three new operator counters: `tun_packets_{received,written,
//!   invalid}_total`.
//!
//! # What does NOT ship in 2C.5
//!
//! - **Forwarder integration.** The wiring from `TunDevice` outbound
//!   reads → `PeerTable::find_by_address(dest_addr)` → forwarding
//!   decision → `PeerConnection::send_data` lands in Phase 2C.7
//!   along with the end-to-end `ping6` test through a 3-node mesh.
//! - **Privileged CI lane.** The kernel impl's integration test is
//!   `#[ignore]` by default; production validation requires a
//!   `CAP_NET_ADMIN`-equipped CI lane (or manual run).
//! - **Windows wintun.** `tun-rs` supports it (Wintun driver) but no
//!   Prudent ops team has requested it yet.

pub mod device;
pub mod memory;
pub mod noop;
pub mod packet;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod kernel;

pub use device::{TunDevice, TunError, MAX_TUN_PACKET_LEN};
pub use memory::{MemoryTunControl, MemoryTunDevice, MEMORY_TUN_CHANNEL_DEPTH};
pub use noop::NoOpTunDevice;
pub use packet::{
    check_ipv6_header, parse_destination, parse_source, PacketParseError, IPV6_HEADER_LEN,
    IPV6_VERSION,
};

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use kernel::KernelTunDevice;
