//! prudent-l2 data-frame codec + AEAD seal/open (ADR-0084 §2,
//! `PROTOCOLS.md §9.2`).

pub mod codec;
pub mod control;
pub mod seal;

pub use codec::{
    aad_bytes, decode_data_frame, encode_data_frame, DataFrameRef, ShimHeader, AAD_LEN,
    AEAD_TAG_LEN, FLAG_GROUP_KEYED, FLAG_RESERVED_MASK, MAX_CIPHERTEXT_LEN, MAX_INNER_PAYLOAD,
    SHIM_HEADER_LEN,
};
pub use control::{
    decode_control_frame, encode_control_frame, ControlFrameRef, CTRL_PREFIX_LEN,
    MAX_CONTROL_ENVELOPE,
};
pub use seal::{open, seal};
