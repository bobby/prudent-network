//! In-memory L2 device for tests (the `MemoryTunDevice` analogue).
//!
//! [`MemoryL2Device::pair`] returns two crossed devices: a frame
//! written on one is read on the other. This lets the seal/open + shim
//! path be exercised end-to-end with no kernel, root, or batman-adv —
//! the Gate V2 kernel TAP is deferred.

use std::sync::Arc;

use prudent_core::l2::MacAddr;
use tokio::sync::mpsc;
use tokio::sync::Mutex;

use super::{L2Device, L2DeviceError};

/// Default MTU for the in-memory device — a HaLow-ish 1500 so the L7
/// frame caps are exercised realistically.
pub const MEMORY_MTU: usize = 1500;

/// An in-memory L2 device backed by a crossed mpsc pair.
pub struct MemoryL2Device {
    mac: MacAddr,
    tx: mpsc::UnboundedSender<Vec<u8>>,
    rx: Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
    mtu: usize,
}

impl MemoryL2Device {
    /// Create two crossed devices with the given MACs at [`MEMORY_MTU`]. A
    /// frame written on `a` is read on `b` and vice versa.
    pub fn pair(mac_a: MacAddr, mac_b: MacAddr) -> (Arc<Self>, Arc<Self>) {
        Self::pair_with_mtu(mac_a, mac_b, MEMORY_MTU)
    }

    /// Like [`pair`](Self::pair) but with an explicit MTU — control frames
    /// (a hybrid-signed `PairwiseResp` is ~5 KiB) exceed the 1500 data MTU,
    /// so the substrate side uses a larger one (batman-adv fragments it
    /// downstream on hardware).
    pub fn pair_with_mtu(mac_a: MacAddr, mac_b: MacAddr, mtu: usize) -> (Arc<Self>, Arc<Self>) {
        let (tx_a, rx_b) = mpsc::unbounded_channel();
        let (tx_b, rx_a) = mpsc::unbounded_channel();
        let a = Arc::new(Self {
            mac: mac_a,
            tx: tx_a,
            rx: Mutex::new(rx_a),
            mtu,
        });
        let b = Arc::new(Self {
            mac: mac_b,
            tx: tx_b,
            rx: Mutex::new(rx_b),
            mtu,
        });
        (a, b)
    }
}

impl L2Device for MemoryL2Device {
    async fn read_frame(&self, buf: &mut [u8]) -> Result<usize, L2DeviceError> {
        let frame = self
            .rx
            .lock()
            .await
            .recv()
            .await
            .ok_or(L2DeviceError::Closed)?;
        if frame.len() > buf.len() {
            return Err(L2DeviceError::BufferTooSmall {
                frame: frame.len(),
                buf: buf.len(),
            });
        }
        buf[..frame.len()].copy_from_slice(&frame);
        Ok(frame.len())
    }

    async fn write_frame(&self, frame: &[u8]) -> Result<(), L2DeviceError> {
        if frame.len() > self.mtu {
            return Err(L2DeviceError::FrameTooLarge {
                actual: frame.len(),
                mtu: self.mtu,
            });
        }
        self.tx
            .send(frame.to_vec())
            .map_err(|_| L2DeviceError::Closed)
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

    #[cfg_attr(madsim, madsim::test)]
    #[cfg_attr(not(madsim), tokio::test)]
    async fn crossed_pair_delivers() {
        let (a, b) = MemoryL2Device::pair(MacAddr([1; 6]), MacAddr([2; 6]));
        a.write_frame(&[0xAB; 64]).await.unwrap();
        let mut buf = [0u8; 128];
        let n = b.read_frame(&mut buf).await.unwrap();
        assert_eq!(n, 64);
        assert_eq!(&buf[..64], &[0xAB; 64]);
        assert_eq!(a.mac(), MacAddr([1; 6]));
        assert_eq!(b.mac(), MacAddr([2; 6]));
    }
}
