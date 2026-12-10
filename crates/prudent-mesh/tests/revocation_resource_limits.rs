//! A peer-controlled revocation frame must use the shared bounded decoder.

use prudent_core::codec::cbor::MAX_CBOR_DEPTH;
use prudent_mesh::trust::revocation::{RevocationError, RevocationMutation};

#[test]
fn revocation_frame_rejects_excessive_depth_before_decoding_its_map() {
    let mut bytes = vec![0x81; MAX_CBOR_DEPTH + 1];
    bytes.push(0);
    match RevocationMutation::decode_dcbor(&bytes) {
        Err(RevocationError::Codec(reason)) => assert!(reason.contains("nesting")),
        result => panic!("expected bounded parser rejection, got {result:?}"),
    }
}
