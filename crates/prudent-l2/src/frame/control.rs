//! prudent-l2 **control**-frame codec (ethertype [`L2_ETHERTYPE_CTRL`],
//! ADR-0084 §3, `PROTOCOLS.md §9.1`).
//!
//! Unlike the packed hot-path [data frame](super::codec), a control frame
//! is an ADR-0048-style leading-byte tag ‖ body, where the body is a
//! hybrid-signed [`HybridEnvelope44`](prudent_core::codec::cose::HybridEnvelope44)
//! carrying one of the four control payloads
//! ([`PairwiseInit`](prudent_core::l2::PairwiseInit),
//! [`PairwiseResp`](prudent_core::l2::PairwiseResp),
//! [`BootNonceAnnouncement`](prudent_core::l2::BootNonceAnnouncement),
//! [`GroupEpochEnvelope`](prudent_core::l2::GroupEpochEnvelope)):
//!
//! ```text
//! [dst:6][src:6][ethertype:2 = 0x88B6][tag:1][envelope: HybridEnvelope44 CBOR]
//! ```
//!
//! This module is the **framing only** — it splits `(dst, src, tag,
//! envelope)` and enforces the L7 size cap. Decoding the envelope body,
//! verifying its L25 signature against the sender's directory keys, and
//! driving the state machines is the [`crate::control`] module's job.

use prudent_core::l2::{MacAddr, L2_ETHERTYPE_CTRL};

use crate::error::L2FrameError;

/// Length of the fixed control-frame prefix: `dst(6) ‖ src(6) ‖
/// ethertype(2) ‖ tag(1)`.
pub const CTRL_PREFIX_LEN: usize = 15;

/// L7 cap on the envelope body of a control frame. The largest body is a
/// [`PairwiseResp`](prudent_core::l2::PairwiseResp) — two 1120-byte KEM
/// ciphertexts plus the hybrid signature (~2.5 KiB ML-DSA-44) ≈ 5 KiB;
/// 8 KiB is generous headroom, matching
/// [`prudent_core::l2::MAX_L2_CONTROL_PAYLOAD`].
pub const MAX_CONTROL_ENVELOPE: usize = 8 * 1024;

/// A borrowed view over a decoded control frame — the addressing + tag
/// plus a slice into the caller's buffer for the envelope (zero-copy).
#[derive(Clone, Copy, Debug)]
pub struct ControlFrameRef<'a> {
    pub dst: MacAddr,
    pub src: MacAddr,
    /// Leading-byte control tag (`CTRL_TAG_*` in `prudent_core::l2`).
    pub tag: u8,
    /// The hybrid-signed envelope body (`HybridEnvelope44` CBOR).
    pub envelope: &'a [u8],
}

/// Encode a full control frame (14-byte Ethernet header + tag +
/// envelope) into `out`. Ethertype is fixed to [`L2_ETHERTYPE_CTRL`].
/// Rejects an oversize envelope at the L7 cap.
pub fn encode_control_frame(
    dst: MacAddr,
    src: MacAddr,
    tag: u8,
    envelope: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), L2FrameError> {
    if envelope.len() > MAX_CONTROL_ENVELOPE {
        return Err(L2FrameError::FrameTooLarge {
            actual: envelope.len(),
            max: MAX_CONTROL_ENVELOPE,
        });
    }
    out.clear();
    out.reserve(CTRL_PREFIX_LEN + envelope.len());
    out.extend_from_slice(&dst.0);
    out.extend_from_slice(&src.0);
    out.extend_from_slice(&L2_ETHERTYPE_CTRL.to_be_bytes());
    out.push(tag);
    out.extend_from_slice(envelope);
    Ok(())
}

/// Decode a full Ethernet + control frame. Validates the ethertype and
/// the L7 envelope cap; all failures are discriminated (L11).
pub fn decode_control_frame(bytes: &[u8]) -> Result<ControlFrameRef<'_>, L2FrameError> {
    if bytes.len() < CTRL_PREFIX_LEN {
        return Err(L2FrameError::FrameTooShort {
            actual: bytes.len(),
            min: CTRL_PREFIX_LEN,
        });
    }
    let mut dst = [0u8; 6];
    dst.copy_from_slice(&bytes[0..6]);
    let mut src = [0u8; 6];
    src.copy_from_slice(&bytes[6..12]);
    let ethertype = u16::from_be_bytes([bytes[12], bytes[13]]);
    if ethertype != L2_ETHERTYPE_CTRL {
        return Err(L2FrameError::UnknownEthertype { ethertype });
    }
    let tag = bytes[14];
    let envelope = &bytes[CTRL_PREFIX_LEN..];
    if envelope.len() > MAX_CONTROL_ENVELOPE {
        return Err(L2FrameError::FrameTooLarge {
            actual: envelope.len(),
            max: MAX_CONTROL_ENVELOPE,
        });
    }
    Ok(ControlFrameRef {
        dst: MacAddr(dst),
        src: MacAddr(src),
        tag,
        envelope,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use prudent_core::l2::CTRL_TAG_PAIRWISE_INIT;

    #[test]
    fn round_trip() {
        let dst = MacAddr([0xFF; 6]);
        let src = MacAddr([0x02, 0, 0, 0, 0, 1]);
        let env = vec![0xAB; 200];
        let mut out = Vec::new();
        encode_control_frame(dst, src, CTRL_TAG_PAIRWISE_INIT, &env, &mut out).unwrap();
        assert_eq!(out.len(), CTRL_PREFIX_LEN + env.len());

        let f = decode_control_frame(&out).unwrap();
        assert_eq!(f.dst, dst);
        assert_eq!(f.src, src);
        assert_eq!(f.tag, CTRL_TAG_PAIRWISE_INIT);
        assert_eq!(f.envelope, &env[..]);
    }

    #[test]
    fn decode_rejects_wrong_ethertype() {
        let mut out = Vec::new();
        encode_control_frame(MacAddr([1; 6]), MacAddr([2; 6]), 0x04, &[0; 40], &mut out).unwrap();
        // Corrupt the ethertype to the DATA ethertype 0x88B5.
        out[12] = 0x88;
        out[13] = 0xB5;
        assert!(matches!(
            decode_control_frame(&out),
            Err(L2FrameError::UnknownEthertype { ethertype: 0x88B5 })
        ));
    }

    #[test]
    fn decode_rejects_too_short() {
        assert!(matches!(
            decode_control_frame(&[0u8; 10]),
            Err(L2FrameError::FrameTooShort { .. })
        ));
    }

    #[test]
    fn encode_rejects_oversize_envelope() {
        let mut out = Vec::new();
        let big = vec![0u8; MAX_CONTROL_ENVELOPE + 1];
        assert!(matches!(
            encode_control_frame(MacAddr([1; 6]), MacAddr([2; 6]), 0x01, &big, &mut out),
            Err(L2FrameError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn empty_envelope_decodes() {
        // A tag with no body is structurally valid framing (the envelope
        // decode in `control` will reject it); the codec allows it.
        let mut out = Vec::new();
        encode_control_frame(MacAddr([1; 6]), MacAddr([2; 6]), 0x03, &[], &mut out).unwrap();
        let f = decode_control_frame(&out).unwrap();
        assert_eq!(f.tag, 0x03);
        assert!(f.envelope.is_empty());
    }
}
