//! Errors surfaced by the [`crate::data_plane`] forwarder
//! (Phase 2C.7, ADR-0054).

use crate::quic::QuicError;
use crate::tun::TunError;

/// Discriminated cause of a forwarder failure (L11).
///
/// Drop decisions are NOT errors — they're observed via the
/// `forwarding_drop_total` counter. This enum only wraps the
/// unrecoverable transport / device failures that take down the
/// forwarder loop.
#[derive(Debug, thiserror::Error)]
pub enum DataPlaneError {
    /// The local TUN device returned an unrecoverable I/O error.
    #[error("TUN device error: {0}")]
    Tun(#[from] TunError),

    /// The QUIC layer returned an unrecoverable error (typically a
    /// `send_datagram` failure or a `recv_frame` post-handshake
    /// connection error).
    #[error("QUIC error: {0}")]
    Quic(#[from] QuicError),
}
