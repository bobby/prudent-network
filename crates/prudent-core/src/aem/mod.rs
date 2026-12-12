//! Wire types for mesh anti-entropy reconciliation (MESH_ROUTING §6).

pub mod pinsketch;

pub use pinsketch::{
    PinSketch, PinSketchDecodeError, MAX_PINSKETCH_BITS, MAX_PINSKETCH_PAYLOAD,
    MAX_PINSKETCH_SKETCH_BYTES, PINSKETCH_TYPE_TAG,
};
