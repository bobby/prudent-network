//! AEM signing-input helpers (Phase 2D.0, ADR-0055).
//!
//! Prudent Mesh's anti-entropy stack (per `MESH_ROUTING.md §6`) is a
//! two-tier reconciliation protocol:
//!
//! - **§6.1 PinSketch primary path** — peers reconcile membership state
//!   via compact sketches (initial capacity 128, hard cap 1,024 elements).
//! - **§6.2 Negentropy fallback** — when PinSketch decode fails (the
//!   difference exceeded sketch capacity), peers transition to multi-
//!   round Negentropy/RBSR reconciliation.
//!
//! ADR-0055 decides §6.2's transition is **signalled** rather than
//! independently-detected: the receiver of a PinSketch that fails to
//! decode emits an explicit `PinSketchFailure` wire artifact back to
//! the initiator, which triggers both sides to switch to Negentropy
//! for the remainder of the cycle. This module defines the L25
//! signing input for that artifact.
//!
//! # Why this lives in prudent-core
//!
//! Same module pattern as [`crate::cert`] (Phase 2C.3, ADR-0050) and
//! [`crate::routing`] (Phase 2B.0, ADR-0041): the signing-input
//! helper sits in `prudent-core` so both signer (the mesh runner)
//! and verifier (the peer receiving the failure signal) consume
//! identical canonical bytes. The wire-type encode/decode + the
//! engine state machine live in `prudent-mesh::aem`.
//!
//! # Signing input
//!
//! ```text
//! payload = reason (1 byte u8)
//!         ‖ cycle_id (16 bytes — UUID-shaped opaque identifier)
//!
//! digest  = domain_separated_digest(
//!     tag      = b"prudent-mesh-aem-pinsketch-failure-v1\0"
//!     payload  = payload (17 bytes, fixed-width)
//! )
//! ```
//!
//! Both fields are fixed-width, so the SHA-256 input length is
//! constant. A future protocol revision that adds a field
//! version-bumps the tag to `-v2` and includes the new field in
//! the concatenation.

use crate::codec::domain_separated_digest;

/// Domain tag for the PinSketch-failure signing input.
///
/// Listed in the `project_wide_tag_and_length_prefix_pin` test in
/// [`crate::codec::domain_separated`] so any future drift in tag
/// bytes, the `u32 BE` length-prefix shape, or the SHA-256 layout
/// is caught at test time.
pub const PINSKETCH_FAILURE_DOMAIN_TAG: &[u8] = b"prudent-mesh-aem-pinsketch-failure-v1\0";

/// Fixed-width payload length for the signing input: `reason (1) ‖ cycle_id (16) = 17`.
pub const PINSKETCH_FAILURE_PAYLOAD_LEN: usize = 1 + 16;

/// Compute the canonical signing-input digest for a PinSketch-failure
/// signal.
///
/// `reason` is the wire-tag discriminator from
/// `prudent_mesh::aem::transition::PinSketchFailureReason` (1 =
/// CapacityExceeded, 2 = DecodeError, 3 = InvalidSketchSize). The
/// signing-input encoding stays at the byte level so the prudent-core
/// helper has no `prudent-mesh` dependency.
///
/// `cycle_id` is the 16-byte opaque identifier the engine assigns to
/// each reconciliation cycle; it ties the failure signal back to the
/// originating PinSketch round.
pub fn pinsketch_failure_signing_input(reason: u8, cycle_id: &[u8; 16]) -> [u8; 32] {
    let mut payload = [0u8; PINSKETCH_FAILURE_PAYLOAD_LEN];
    payload[0] = reason;
    payload[1..17].copy_from_slice(cycle_id);
    domain_separated_digest(PINSKETCH_FAILURE_DOMAIN_TAG, &payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_length_pin() {
        // 1-byte reason + 16-byte cycle_id = 17 bytes. A future
        // change that reorders or widens a field moves this constant;
        // any drift between the public constant + the per-call
        // construction is caught here.
        assert_eq!(PINSKETCH_FAILURE_PAYLOAD_LEN, 17);
    }

    #[test]
    fn signing_input_changes_with_each_field() {
        let zero_cycle = [0u8; 16];
        let baseline = pinsketch_failure_signing_input(1, &zero_cycle);

        // Bump reason.
        let with_reason = pinsketch_failure_signing_input(2, &zero_cycle);
        assert_ne!(baseline, with_reason, "reason must be in the digest");

        // Bump cycle_id byte 0.
        let mut c = zero_cycle;
        c[0] = 1;
        let with_cycle = pinsketch_failure_signing_input(1, &c);
        assert_ne!(baseline, with_cycle, "cycle_id must be in the digest");
    }

    #[test]
    fn signing_input_is_deterministic() {
        let reason = 1u8;
        let cycle_id = [0x42u8; 16];
        let a = pinsketch_failure_signing_input(reason, &cycle_id);
        let b = pinsketch_failure_signing_input(reason, &cycle_id);
        assert_eq!(a, b);
    }

    /// External witness — keep byte-portable to the second-implementation
    /// gate (Go). Reproduce with:
    ///
    /// ```text
    /// python3 -c "import hashlib; \
    ///   tag = b'prudent-mesh-aem-pinsketch-failure-v1\\x00'; \
    ///   payload = bytes([1]) + b'\\x00' * 16; \
    ///   print(hashlib.sha256(tag + (17).to_bytes(4, 'big') + payload).hexdigest())"
    /// ```
    #[test]
    fn external_witness_capacity_exceeded_zero_cycle() {
        let digest = pinsketch_failure_signing_input(1, &[0u8; 16]);
        let expected: [u8; 32] = [
            0x18, 0x9f, 0x1e, 0x01, 0x76, 0x1d, 0x43, 0x50, 0xa4, 0xe6, 0x40, 0xee, 0xfa, 0x03,
            0x5d, 0x34, 0x7c, 0x1b, 0x4d, 0xd2, 0x09, 0x13, 0xb6, 0x39, 0x16, 0x2d, 0xba, 0x45,
            0xa0, 0xb2, 0x5b, 0xe5,
        ];
        assert_eq!(
            digest, expected,
            "pinsketch_failure_signing_input layout drifted — \
             tag bytes, payload concat order, length prefix, or SHA-256 diverged"
        );
    }
}
