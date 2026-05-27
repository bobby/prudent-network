//! Routing state machine + runtime integration (Phase 2B.1+).
//!
//! The wire types ([`prudent_core::routing::RootAnnouncement`],
//! [`prudent_core::routing::PeerAdvertisement`],
//! [`prudent_core::routing::TreeCoordinate`]) live in `prudent-core`
//! per ADR-0041. This module houses everything stateful: the election
//! state machine, the `TreeRunnerLike` driver, and (in later
//! sub-phases) greedy + snake forwarding plus the root-grinding
//! detector.

pub mod distance;
pub mod election;
pub mod forward;
pub mod runner;
pub mod runner_traits;
