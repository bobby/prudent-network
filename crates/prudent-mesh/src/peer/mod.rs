//! Peer-table state + tier-aware selection policies (L14 day-one).
//!
//! The trait shape lands in 2B.1 so the routing runtime can consume a
//! `SelectionPolicy` from the start. Non-default impls
//! (`RandomReachable`, `SignalStrengthTopK`) land in 2B.3 as part of
//! `MESH_ROUTING §3.5` forwarding work.

pub mod selection;
pub mod table;

pub use selection::{
    PeerCandidate, PeerTier, RandomReachable, RoundRobin, SelectionFailure, SelectionPolicy,
    SignalStrengthTopK, DEFAULT_REACHABLE_WINDOW_MS, DEFAULT_SIGNAL_STRENGTH_K,
};
pub use table::{PeerEntry, PeerTable, UpdateOutcome, MAX_PEERS, STALE_PEER_AGE_MS};
