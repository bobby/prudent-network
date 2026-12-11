//! Credential-bound RAC issuer (ADR-0100). Full signed membership evidence
//! is mandatory at request and proof. The shared production verifier checks
//! signatures, status references, content receipts, TC paths and Groups.
//! No mutable raw-key registry or optional liveness source exists.
//!
//! Single-use challenges retain bounded nonce/ID tombstones (ADR-0099).
//! Bounded outage admission, signed source freshness, trusted time, restart
//! rollback and established-session withdrawal remain #63/#80/#72 gates.
pub mod error;
pub mod server;
pub mod store;
pub use error::RacError;
pub use server::{IssuedRac, NonceMaterial, RacServer};
pub use store::{
    CachedChallenge, ChallengeSnapshot, ChallengeStore, ChallengeStoreError,
    InMemoryChallengeStore, MAX_RETAINED_CHALLENGES,
};
