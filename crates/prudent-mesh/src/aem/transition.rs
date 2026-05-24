//! Re-exports of the `PinSketchFailure` wire-type from
//! [`prudent_core::aem`] for ergonomic access from the engine
//! (Phase 2D.0, ADR-0055).
//!
//! The wire-type itself lives in `prudent-core::aem::pinsketch_failure`
//! (matching the routing-module convention from ADR-0041 — wire
//! types live in core, the engine state machine that consumes them
//! lives in mesh). This module is a thin shim so the engine + tests
//! can `use crate::aem::transition::*` without reaching into the
//! sibling crate.

pub use prudent_core::aem::{
    pinsketch_failure_signing_input, PinSketch, PinSketchDecodeError, PinSketchFailure,
    PinSketchFailureDecodeError, PinSketchFailureReason, MAX_PINSKETCH_BITS,
    MAX_PINSKETCH_FAILURE_PAYLOAD, MAX_PINSKETCH_PAYLOAD, MAX_PINSKETCH_SKETCH_BYTES,
    PINSKETCH_FAILURE_DOMAIN_TAG, PINSKETCH_FAILURE_PAYLOAD_LEN, PINSKETCH_FAILURE_TYPE_TAG,
    PINSKETCH_TYPE_TAG,
};
