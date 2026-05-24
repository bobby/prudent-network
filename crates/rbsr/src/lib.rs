//! Range-Based Set Reconciliation (RBSR) — Rust implementation of the
//! Negentropy V1 protocol (Hoyte 2023).
//!
//! Pure protocol core, sans I/O.  The caller owns transport.
//!
//! # Example
//!
//! ```
//! use rbsr::{Item, VecStorage, Reconciler};
//!
//! let mut storage = VecStorage::new();
//! storage.insert(Item::new(1, [0u8; 32])).unwrap();
//! storage.seal();
//!
//! let mut reconciler = Reconciler::new(storage, 0).unwrap();
//! let msg = reconciler.initiate().unwrap();
//! ```

#![cfg_attr(not(feature = "std"), no_std)]
#![warn(missing_docs)]

extern crate alloc;

mod bound;
mod fingerprint;
mod frame;
mod item;
mod reconciler;
mod storage;
mod varint;

pub use bound::Bound;
pub use fingerprint::Fingerprint;
pub use frame::{Frame, Message};
pub use item::{Id, Item};
pub use reconciler::{Outcome, Reconciler};
pub use storage::{Storage, VecStorage};

/// Error type for the rbsr crate.
///
/// All variants are discriminated and carry enough context for the
/// caller to decide whether to retry, fall back, or abort.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// Frame size limit is non-zero but below the 4096-byte minimum.
    FrameSizeTooSmall,
    /// Frame size limit exceeds the 64 KB hard cap from `MESH_ROUTING.md` §6.4.
    FrameSizeTooLarge,
    /// `reconcile()` called before `initiate()` on the initiator side.
    NotInitiator,
    /// `initiate()` called twice on the same reconciler.
    AlreadyInitiated,
    /// Protocol version mismatch.
    UnsupportedVersion {
        /// Highest version this side supports.
        highest_local: u8,
        /// Version received from peer.
        remote: u8,
    },
    /// Wire buffer ended mid-field.
    Truncated,
    /// Varint exceeded the 10-byte cap (L7).
    InvalidVarint,
    /// ID prefix length exceeds 32 bytes.
    OversizedPrefix,
    /// IdList contains more than 1000 items (L7).
    OversizedIdList {
        /// Actual item count received.
        len: usize,
    },
    /// Total range payload exceeds 64 KB (L7, `MESH_ROUTING` §6.4).
    OversizedRange {
        /// Actual payload size in bytes.
        bytes: usize,
    },
    /// Reconciliation exceeded the maximum number of rounds (DoS
    /// mitigation — an adversarial peer could otherwise force
    /// unbounded back-and-forth).
    TooManyRounds {
        /// Maximum allowed rounds.
        max: u32,
    },
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self:?}")
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}
