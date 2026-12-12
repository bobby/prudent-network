//! Local reconciliation failure reasons and the PinSketch wire type.

pub use prudent_core::aem::{
    PinSketch, PinSketchDecodeError, MAX_PINSKETCH_BITS, MAX_PINSKETCH_PAYLOAD,
    MAX_PINSKETCH_SKETCH_BYTES, PINSKETCH_TYPE_TAG,
};

/// Why the receiver's own PinSketch could not decode the received sketch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PinSketchFailureReason {
    /// The sketch lacks capacity for the difference.
    CapacityExceeded,
    /// The sketch bytes could not be parsed.
    DecodeError,
    /// The sketch size exceeds the accepted bounds.
    InvalidSketchSize,
}
