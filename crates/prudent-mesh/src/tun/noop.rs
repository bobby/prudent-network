//! `NoOpTunDevice` — a stub [`TunDevice`] that swallows writes and
//! blocks reads forever.
//!
//! Used by `daemon::run_daemon` as the placeholder TUN until
//! 3-D.3b.4 wires [`KernelTunDevice`](super::KernelTunDevice). The
//! daemon's data-plane spawn is unconditional once `run_runtime`
//! takes a `TunDevice` parameter (3-D.3b.2); a no-op stand-in lets
//! the production binary keep functioning as a control-plane-only
//! mesh participant — peer connections still form, `TreeRunner`
//! still ticks, but no IPv6 packets enter or leave the host until
//! a real TUN is wired underneath.
//!
//! # Semantics
//!
//! - [`read_packet`](super::TunDevice::read_packet) resolves to a never-completing future
//!   ([`std::future::pending`]). The data-plane `outbound_loop`
//!   that holds this `TunDevice` blocks indefinitely on its first
//!   read — equivalent to "no packets are ever generated on the
//!   host." The loop wakes only when its task handle is
//!   `abort()`ed at shutdown.
//! - [`write_packet`](super::TunDevice::write_packet) returns `Ok(())` without doing
//!   anything. The data-plane `inbound_loop_for_connection` (and
//!   the `dispatch` helper invoked by `outbound_loop` on `Local`
//!   decisions) hands the packet here and it's silently dropped.
//!
//! # Why no counters
//!
//! The L11 visibility discipline says silent drops should bump
//! counters. `NoOpTunDevice` deliberately doesn't bump
//! `tun_packets_*` counters because those counters describe
//! *actual TUN device activity* — a no-op TUN that incremented
//! them would lie about the host's IPv6 throughput. Operators of
//! a no-op-TUN daemon are expected to know they're running a
//! control-plane-only configuration; the absence of incrementing
//! `tun_packets_*` counters IS the signal.
//!
//! # Lifetime
//!
//! Removed (or moved behind a `#[cfg(test)]` gate) when 3-D.3b.4
//! lands kernel-TUN construction in `run_daemon`. Until then this
//! is the only production-shipped impl that keeps the daemon
//! binary working without root + a real TUN.

use std::future::pending;

use super::device::{TunDevice, TunError};

/// A [`TunDevice`] that silently discards writes and never returns
/// from reads. See module docs for full semantics + lifetime.
#[derive(Debug, Default)]
pub struct NoOpTunDevice;

impl NoOpTunDevice {
    /// Construct a new no-op TUN. Stateless; no allocation.
    pub fn new() -> Self {
        Self
    }
}

impl TunDevice for NoOpTunDevice {
    async fn read_packet(&self, _buf: &mut [u8]) -> Result<usize, TunError> {
        // Never resolves. The data-plane outbound_loop's `await`
        // here blocks forever; the loop only exits when its task
        // handle is aborted at shutdown.
        pending::<()>().await;
        unreachable!("pending() never resolves")
    }

    async fn write_packet(&self, _packet: &[u8]) -> Result<(), TunError> {
        // Silent discard — see module docs for why no counter.
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::time::timeout;

    #[tokio::test(flavor = "current_thread")]
    async fn write_packet_is_no_op() {
        let tun = NoOpTunDevice::new();
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x60; // IPv6 version nibble
        tun.write_packet(&pkt).await.expect("write Ok");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn read_packet_blocks_forever() {
        let tun = NoOpTunDevice::new();
        let mut buf = [0u8; 64];
        let result = timeout(Duration::from_millis(100), tun.read_packet(&mut buf)).await;
        assert!(
            result.is_err(),
            "NoOp read_packet must never resolve; expected timeout, got {result:?}"
        );
    }
}
