//! Discriminated error surface for the prudent-l2 data path (L11) —
//! every variant maps to exactly one drop/failure counter (L28).

use thiserror::Error;

/// Frame codec + seal/open errors.
#[derive(Debug, Error, Eq, PartialEq)]
pub enum L2FrameError {
    /// Frame shorter than the Ethernet + shim header + AEAD tag floor.
    #[error("frame too short: {actual} bytes, need at least {min}")]
    FrameTooShort { actual: usize, min: usize },

    /// Ciphertext exceeds the L7 cap (`MAX_CIPHERTEXT_LEN`).
    #[error("frame ciphertext too large: {actual} bytes, max {max}")]
    FrameTooLarge { actual: usize, max: usize },

    /// The Ethernet ethertype was not the prudent-l2 data ethertype.
    /// A counted drop — the frame is not ours (`PROTOCOLS.md §9.1`).
    #[error("unknown ethertype 0x{ethertype:04x}")]
    UnknownEthertype { ethertype: u16 },

    /// The shim-header version nibble was not [`L2_FRAME_VERSION`](prudent_core::l2::L2_FRAME_VERSION).
    #[error("unsupported frame version {ver}")]
    UnsupportedVersion { ver: u8 },

    /// A reserved flag bit (1–3) was set — MBZ per `PROTOCOLS.md §9.2`.
    #[error("reserved flag bit set: flags=0b{flags:04b}")]
    ReservedFlagSet { flags: u8 },

    /// The per-key counter would wrap; encryption is refused
    /// (`PROTOCOLS.md §9.4`).
    #[error("counter wrap refused")]
    CounterWrapRefused,

    /// AEAD authentication (open) failed — tampered/forged frame or
    /// wrong key.
    #[error("AEAD authentication failed")]
    AuthFailed,

    /// Inner payload exceeded the L7 cap on encrypt.
    #[error("inner payload too large: {actual} bytes, max {max}")]
    InnerPayloadTooLarge { actual: usize, max: usize },
}
