//! Anti-entropy mesh (AEM) wire types + signing inputs
//! (Phase 2D.0, ADR-0055).
//!
//! Prudent Mesh's anti-entropy stack (`MESH_ROUTING.md §6`) is a
//! two-tier reconciliation protocol:
//!
//! - **§6.1 PinSketch primary path** — peers reconcile membership
//!   state via compact sketches (initial capacity 128, hard cap 1,024
//!   elements per CLAUDE.md Key Constants).
//! - **§6.2 Negentropy fallback** — when PinSketch decode fails, peers
//!   transition to multi-round Negentropy/RBSR reconciliation. ADR-0055
//!   decides this transition is **signalled** via an explicit
//!   [`PinSketchFailure`] wire artifact.
//!
//! # What lives where
//!
//! - **`prudent_core::aem`** (this module) — wire types
//!   ([`PinSketchFailure`] + its `decode_payload` / `encode_payload`),
//!   L25 signing-input helpers ([`pinsketch_failure_signing_input`]),
//!   and the project-wide-pinned domain tag
//!   ([`PINSKETCH_FAILURE_DOMAIN_TAG`]).
//! - **`prudent_mesh::aem`** (sibling crate) — engine state machine
//!   ([`ReconciliationEngine`](../../prudent_mesh/aem/engine/struct.ReconciliationEngine.html)),
//!   the [`Reconciler`](../../prudent_mesh/aem/reconciler/trait.Reconciler.html) trait
//!   that PinSketch (Phase 2D.1) and Negentropy (Phase 2D.3) will
//!   implement, the schedule + backoff (Phase 2D.4), and the operator
//!   metrics surface.

pub mod pinsketch;
pub mod pinsketch_failure;
pub mod signing_input;

pub use pinsketch::{
    PinSketch, PinSketchDecodeError, MAX_PINSKETCH_BITS, MAX_PINSKETCH_PAYLOAD,
    MAX_PINSKETCH_SKETCH_BYTES, PINSKETCH_TYPE_TAG,
};
pub use pinsketch_failure::{
    PinSketchFailure, PinSketchFailureDecodeError, PinSketchFailureReason,
    MAX_PINSKETCH_FAILURE_PAYLOAD, PINSKETCH_FAILURE_TYPE_TAG,
};
pub use signing_input::{
    pinsketch_failure_signing_input, PINSKETCH_FAILURE_DOMAIN_TAG, PINSKETCH_FAILURE_PAYLOAD_LEN,
};
