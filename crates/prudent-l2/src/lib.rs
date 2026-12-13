//! prudent-l2 — the plane-tier data path for ADR-0084's end-to-end
//! payload-encryption shim over flat L2 substrates (first substrate:
//! unmodified batman-adv).
//!
//! This crate owns the forwarding-path correctness and the on-wire
//! frame protocol (a **plane-tier** artifact carrying the same review /
//! conformance obligations as prudent-mesh, per the ADR-0084 §1
//! taxonomy). The control-plane state machines — pairwise SA
//! establishment, the group-DEK epoch manager, the key schedule — live
//! in `prudent_admission::agents::l2_shim` (adapter tier); this crate
//! consumes them.
//!
//! # Layers
//!
//! - [`frame`]: the packed data-frame codec (`PROTOCOLS.md §9.2`) +
//!   AEAD [`seal`](fn@frame::seal)/[`open`](fn@frame::open).
//! - [`replay`]: the per-(sender, epoch) sliding replay window
//!   (`PROTOCOLS.md §9.4`).
//! - [`device`]: the [`L2Device`](device::L2Device) trait (Ethernet
//!   frames in/out) + an in-memory test device. Kernel TAP / TC is
//!   Gate V2.
//! - [`resolver`]: the destination-MAC → originator
//!   [`SubstrateResolver`](resolver::SubstrateResolver) boundary. The
//!   batman-adv adapter parses `batctl` output. Gate V4 still requires
//!   verification on the real substrate.
//! - [`counters`]: L28 per-reason operator counters.
//! - `daemon` (feature-gated): the `prudent-l2d` host-I/O half.
//!
//! Nothing here draws internal randomness or reads the wall clock —
//! entropy and time flow in from the control-plane agent (L18/L26).

pub mod control;
pub mod counters;
pub mod device;
pub mod error;
pub mod frame;
pub mod pipeline;
pub mod recv;
pub mod replay;
pub mod resolver;

#[cfg(all(unix, feature = "daemon", not(madsim)))]
pub mod daemon;

pub use error::L2FrameError;
