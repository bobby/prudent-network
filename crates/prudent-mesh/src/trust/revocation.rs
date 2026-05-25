//! Revocation propagation for Prudent Mesh (Phase 3B, ADR-0060).
//!
//! `RevocationMutation` is a new inter-peer frame type (tag `0x04`) that
//! carries a status-list mutation from the admission layer. When a node
//! receives a `RevocationMutation`, it verifies the Rekor inclusion proof,
//! adds it to the `RevocationCache`, and forwards it to all direct peers
//! except the sender.
//!
//! This file is a stub for Phase 3A. Full implementation lands in 3B.0–3B.2.
