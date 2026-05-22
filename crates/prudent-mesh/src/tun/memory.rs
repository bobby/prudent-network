//! In-memory `TunDevice` impl backed by tokio mpsc channels
//! (Phase 2C.5, ADR-0052).
//!
//! Used by the 2C.5 unit tests and by the future 2C.7 forwarder
//! integration tests. Two channels — one for packets the "host"
//! sends to the mesh (outbound), one for packets the mesh delivers
//! to the "host" (inbound). The test driver pushes outbound packets
//! into the channel and pulls inbound packets back out, exactly
//! mirroring the kernel TUN's read / write semantics.
//!
//! # Usage shape
//!
//! ```rust,ignore
//! let (device, control) = MemoryTunDevice::new();
//! // Test driver pushes an outbound packet:
//! control.inject_outbound(packet_bytes).await;
//! // The runner consumes via TunDevice::read_packet:
//! let mut buf = vec![0u8; 1500];
//! let n = device.read_packet(&mut buf).await.unwrap();
//! assert_eq!(&buf[..n], &packet_bytes[..]);
//! // The runner writes an inbound packet:
//! device.write_packet(&payload).await.unwrap();
//! // Test driver checks delivery:
//! let received = control.recv_inbound().await.unwrap();
//! assert_eq!(received, payload);
//! ```

use std::sync::Arc;

use tokio::sync::{mpsc, Mutex};

use crate::tun::device::{TunDevice, TunError, MAX_TUN_PACKET_LEN};

/// Default buffer depth for both directions in [`MemoryTunDevice`].
/// Bounded so tests catch backpressure bugs immediately rather than
/// silently growing the channel.
pub const MEMORY_TUN_CHANNEL_DEPTH: usize = 64;

/// `TunDevice` impl backed by tokio mpsc channels. Test-only — the
/// production path uses [`super::kernel::KernelTunDevice`].
pub struct MemoryTunDevice {
    /// Packets the "host" has injected into the device — pulled by
    /// `read_packet`. Wrapped in `Mutex` so the trait surface stays
    /// `&self`.
    outbound_rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    /// Packets the mesh has written to the device — pushed by
    /// `write_packet`; received by the test driver.
    inbound_tx: mpsc::Sender<Vec<u8>>,
}

/// Test-driver handle for a [`MemoryTunDevice`].
///
/// Holds the two channel ends opposite to the ones the device owns:
/// the outbound sender (push packets so the device's `read_packet`
/// can return them) and the inbound receiver (pull packets the
/// device's `write_packet` has emitted).
pub struct MemoryTunControl {
    outbound_tx: mpsc::Sender<Vec<u8>>,
    inbound_rx: mpsc::Receiver<Vec<u8>>,
}

impl MemoryTunDevice {
    /// Construct a fresh `MemoryTunDevice` + matching control handle.
    pub fn new() -> (Arc<Self>, MemoryTunControl) {
        let (outbound_tx, outbound_rx) = mpsc::channel(MEMORY_TUN_CHANNEL_DEPTH);
        let (inbound_tx, inbound_rx) = mpsc::channel(MEMORY_TUN_CHANNEL_DEPTH);
        let device = Arc::new(Self {
            outbound_rx: Mutex::new(outbound_rx),
            inbound_tx,
        });
        let control = MemoryTunControl {
            outbound_tx,
            inbound_rx,
        };
        (device, control)
    }
}

impl MemoryTunControl {
    /// Push an outbound packet (host → mesh). The next
    /// `TunDevice::read_packet` call on the matching `MemoryTunDevice`
    /// will return these bytes.
    pub async fn inject_outbound(&self, packet: Vec<u8>) -> Result<(), TunError> {
        if packet.len() > MAX_TUN_PACKET_LEN {
            return Err(TunError::TooLarge { len: packet.len() });
        }
        self.outbound_tx
            .send(packet)
            .await
            .map_err(|e| TunError::Io(std::io::Error::other(e)))
    }

    /// Pull one inbound packet (mesh → host). Returns `None` when the
    /// matching `MemoryTunDevice` has been dropped.
    pub async fn recv_inbound(&mut self) -> Option<Vec<u8>> {
        self.inbound_rx.recv().await
    }
}

impl TunDevice for MemoryTunDevice {
    async fn read_packet(&self, buf: &mut [u8]) -> Result<usize, TunError> {
        let mut guard = self.outbound_rx.lock().await;
        let packet = guard
            .recv()
            .await
            .ok_or_else(|| TunError::Io(std::io::Error::other("MemoryTunDevice closed")))?;
        if packet.len() > buf.len() {
            return Err(TunError::TooLarge { len: packet.len() });
        }
        let n = packet.len();
        buf[..n].copy_from_slice(&packet);
        Ok(n)
    }

    async fn write_packet(&self, packet: &[u8]) -> Result<(), TunError> {
        if packet.len() > MAX_TUN_PACKET_LEN {
            return Err(TunError::TooLarge { len: packet.len() });
        }
        self.inbound_tx
            .send(packet.to_vec())
            .await
            .map_err(|e| TunError::Io(std::io::Error::other(e)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn small_ipv6() -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x60;
        p[7] = 64;
        p[8] = 0xfd;
        p[23] = 0x01;
        p[24] = 0xfd;
        p[39] = 0x02;
        p
    }

    #[tokio::test]
    async fn outbound_round_trip_returns_injected_packet() {
        let (device, control) = MemoryTunDevice::new();
        let packet = small_ipv6();
        control.inject_outbound(packet.clone()).await.unwrap();

        let mut buf = vec![0u8; 1500];
        let n = device.read_packet(&mut buf).await.unwrap();
        assert_eq!(n, packet.len());
        assert_eq!(&buf[..n], &packet[..]);
    }

    #[tokio::test]
    async fn inbound_round_trip_emits_written_packet() {
        let (device, mut control) = MemoryTunDevice::new();
        let payload = small_ipv6();
        device.write_packet(&payload).await.unwrap();
        let received = control.recv_inbound().await.unwrap();
        assert_eq!(received, payload);
    }

    #[tokio::test]
    async fn multiple_packets_preserve_fifo_order() {
        let (device, control) = MemoryTunDevice::new();
        let mut p1 = small_ipv6();
        p1[39] = 0xAA;
        let mut p2 = small_ipv6();
        p2[39] = 0xBB;
        let mut p3 = small_ipv6();
        p3[39] = 0xCC;
        control.inject_outbound(p1.clone()).await.unwrap();
        control.inject_outbound(p2.clone()).await.unwrap();
        control.inject_outbound(p3.clone()).await.unwrap();

        let mut buf = vec![0u8; 1500];
        for expected in [p1, p2, p3] {
            let n = device.read_packet(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], &expected[..]);
        }
    }

    #[tokio::test]
    async fn oversize_packet_is_rejected_on_inject() {
        let (_, control) = MemoryTunDevice::new();
        let huge = vec![0u8; MAX_TUN_PACKET_LEN + 1];
        let err = control.inject_outbound(huge).await.unwrap_err();
        match err {
            TunError::TooLarge { len } => assert_eq!(len, MAX_TUN_PACKET_LEN + 1),
            other => panic!("expected TooLarge, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn oversize_packet_is_rejected_on_write() {
        let (device, _control) = MemoryTunDevice::new();
        let huge = vec![0u8; MAX_TUN_PACKET_LEN + 1];
        let err = device.write_packet(&huge).await.unwrap_err();
        match err {
            TunError::TooLarge { len } => assert_eq!(len, MAX_TUN_PACKET_LEN + 1),
            other => panic!("expected TooLarge, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn read_packet_into_short_buffer_returns_too_large() {
        let (device, control) = MemoryTunDevice::new();
        let p = small_ipv6();
        control.inject_outbound(p.clone()).await.unwrap();
        let mut short = vec![0u8; 20];
        let err = device.read_packet(&mut short).await.unwrap_err();
        match err {
            TunError::TooLarge { len } => assert_eq!(len, p.len()),
            other => panic!("expected TooLarge, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn dropping_control_then_reading_returns_io_error() {
        let (device, control) = MemoryTunDevice::new();
        drop(control);
        let mut buf = vec![0u8; 1500];
        let err = device.read_packet(&mut buf).await.unwrap_err();
        assert!(matches!(err, TunError::Io(_)));
    }
}
