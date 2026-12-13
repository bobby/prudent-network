//! Consumer-agent drivers (Phase 1C, ADR-0024 onward).
//!
//! Each agent under this module projects admission-layer state
//! (verified Member VCs + revocation status) into one downstream
//! tool's native config format:
//!
//! - `agents::nebula` (feature `agent-nebula`) — Nebula CA driver
//! - `agents::yggdrasil` (feature `agent-yggdrasil`) — peering allowlist
//! - `agents::meshcore` (feature `agent-meshcore`) — LoRa group PSK rotation
//! - `agents::tor` (feature `agent-tor`) — Tor v3 client auth keys
//!
//! The shared trait surface ([`crate::agents::common::Agent`]) and the
//! polling primitive ([`crate::agents::common::RevocationPoller`]) live
//! in [`crate::agents::common`]. Each per-agent module is
//! feature-gated; the workspace's `--no-default-features` build (L22)
//! confirms each compiles in isolation.

pub mod common;

#[cfg(feature = "agent-nebula")]
pub mod nebula;

#[cfg(feature = "agent-yggdrasil")]
pub mod yggdrasil;

#[cfg(feature = "agent-meshcore")]
pub mod meshcore;

#[cfg(feature = "agent-tor")]
pub mod tor;

#[cfg(feature = "agent-l2-shim")]
pub mod l2_shim;

pub use common::{
    confirm_recorded_withdrawals, hex_lower, write_atomic, Agent, AgentError, AgentState, Clock,
    ConfirmedWithdrawals, FixedClock, MemberView, PollerConfig, RevocationPoller, SystemClock,
    MAX_ISSUERS_PER_POLLER, MAX_MEMBERS_PER_STATE,
};
