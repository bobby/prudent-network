//! Inter-peer datagram framing per `MESH_ROUTING.md §4.1`
//! (Phase 2C.0, ADR-0048).
//!
//! Each QUIC datagram between two adjacent mesh peers carries a
//! one-byte tag followed by tag-specific body bytes:
//!
//! | Tag | Body | Family |
//! |-----|------|--------|
//! | `0x01` | canonical-encoded `HybridEnvelope44(RootAnnouncement)` | Control |
//! | `0x02` | canonical-encoded `HybridEnvelope44(PeerAdvertisement)` | Control |
//! | `0x03` | raw IPv6 datagram bytes | Data |
//! | `0x04` | dCBOR-encoded `RevocationMutation` body | Control (Phase 3B) |
//! | `0x05` | raw PinSketch sketch bytes (anti-entropy) | Control (Phase 3F) |
//! | `0x06` | raw Negentropy v1 message bytes (anti-entropy) | Control (Phase 3F) |
//! | `0x07` | dCBOR-encoded `GroupFrame` envelope | Control (ADR-0078) |
//!
//! Other leading-byte values are RESERVED and MUST be dropped on
//! receipt with an L11-visible counter (`mesh_inter_peer_frame_unknown_tag_total`).
//!
//! The framing is intentionally NOT CBOR-encoded as a whole — a
//! one-byte tag avoids a CBOR-decode pass on every IPv6 datagram on
//! the data-plane hot path. The two control-frame bodies happen to be
//! canonical-CBOR (the COSE_Sign envelope from ADR-0041); the
//! data-frame body is opaque to this module.
//!
//! The encoder + decoder live in `prudent-core` (not `prudent-mesh`)
//! because the framing is L1-CDDL-first wire format. The mesh
//! runtime in `prudent-mesh` consumes these helpers and the existing
//! `RootAnnouncement` / `PeerAdvertisement` decoders.

use alloc::vec::Vec;

use thiserror::Error;

/// Tag for an inter-peer `RootAnnouncement` control frame.
pub const TAG_ROOT_ANNOUNCEMENT: u8 = 0x01;

/// Tag for an inter-peer `PeerAdvertisement` control frame.
pub const TAG_PEER_ADVERTISEMENT: u8 = 0x02;

/// Tag for an inter-peer encapsulated IPv6 data frame.
pub const TAG_DATA: u8 = 0x03;

/// Tag for an inter-peer `RevocationMutation` control frame (Phase 3B, ADR-0060).
pub const TAG_REVOCATION_MUTATION: u8 = 0x04;

/// Tag for an inter-peer AEM PinSketch reconciliation frame (Phase 3F, ADR-0066).
///
/// Body is the raw `minisketch_rs` sketch bytes; framing layer treats
/// them as opaque. The decoder for the inner sketch lives in
/// `prudent_mesh::aem::pinsketch_reconciler`.
pub const TAG_AEM_PINSKETCH: u8 = 0x05;

/// Tag for an inter-peer AEM Negentropy reconciliation frame (Phase 3F, ADR-0066).
///
/// Body is the raw Negentropy v1 message bytes; framing layer treats
/// them as opaque. The decoder for the inner message lives in
/// `prudent_mesh::aem::negentropy_reconciler`.
pub const TAG_AEM_NEGENTROPY: u8 = 0x06;

/// Tag for an inter-peer `GroupFrame` control frame (ADR-0078).
///
/// Body is the dCBOR-encoded [`crate::routing::group::GroupFrame`]
/// envelope `{ v, group_id, epoch, sender_thumbprint, member_set_ref,
/// ciphertext }`, where `ciphertext` is MLS-AEAD over the group payload.
/// The framing layer treats the body as opaque bytes; the structured
/// decoder lives in `crate::routing::group`.
///
/// MLS handshake messages (Commit/Welcome/Proposal) are large and
/// reliability-critical, so group frames ride QUIC **uni streams**, not
/// datagrams (ADR-0076 control-class carrier; ADR-0078 §3).
pub const TAG_GROUP: u8 = 0x07;

/// IPv6 header minimum size (RFC 8200 §3) — any data frame whose
/// body is shorter than this is malformed.
pub const IPV6_HEADER_MIN_LEN: usize = 40;

/// L7 cap on a single inter-peer datagram body. QUIC max-datagram-size
/// negotiation at handshake time will typically be 1200–1500 bytes
/// (the path MTU minus QUIC overhead), but the absolute upper bound
/// for an IPv6 payload over QUIC datagrams is 65 535 bytes (`uint16`
/// IPv6 payload length). We cap at 64 KiB as a generous L7 boundary;
/// real deployments will configure smaller MTU-derived limits at the
/// transport layer.
pub const MAX_FRAME_BODY_LEN: usize = 64 * 1024;

/// Decoded inter-peer datagram. The tag has been consumed; the body
/// is borrowed from the original buffer (control-frame bodies still
/// require a CBOR decode pass via the existing `RootAnnouncement` /
/// `PeerAdvertisement` decoders in this module's sibling files).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InterPeerDatagram<'a> {
    /// Control: a `HybridEnvelope44(RootAnnouncement)` body.
    RootAnnouncement(&'a [u8]),
    /// Control: a `HybridEnvelope44(PeerAdvertisement)` body.
    PeerAdvertisement(&'a [u8]),
    /// Data: an encapsulated IPv6 datagram.
    Data(&'a [u8]),
    /// Control: a dCBOR-encoded `RevocationMutation` body (Phase 3B, ADR-0060).
    RevocationMutation(&'a [u8]),
    /// Control: raw PinSketch sketch bytes (Phase 3F, ADR-0066).
    AemPinSketch(&'a [u8]),
    /// Control: raw Negentropy v1 message bytes (Phase 3F, ADR-0066).
    AemNegentropy(&'a [u8]),
    /// Control: a dCBOR-encoded `GroupFrame` envelope (ADR-0078).
    Group(&'a [u8]),
}

/// Errors returned by [`decode_frame`] (L11).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum FramingError {
    /// The datagram was empty (no tag byte). Real QUIC datagrams
    /// never produce this — the transport drops zero-length payloads
    /// — but the decoder reports it rather than panicking.
    #[error("inter-peer datagram is empty (no tag byte)")]
    Empty,

    /// The leading tag byte is in the RESERVED range
    /// (`0x00`, `0x08..=0xFF`). Receivers MUST drop and bump the
    /// `unknown_tag` counter per `MESH_ROUTING §4.1`.
    #[error(
        "unknown inter-peer datagram tag 0x{tag:02x} — RESERVED for future protocol additions"
    )]
    UnknownTag { tag: u8 },

    /// The body size exceeded [`MAX_FRAME_BODY_LEN`] (L7 cap).
    #[error("inter-peer datagram body size {size} exceeds cap {max}")]
    BodyTooLarge { size: usize, max: usize },

    /// A data-frame body was shorter than the minimum IPv6 header
    /// (RFC 8200 §3) — malformed, drop.
    #[error("data-frame body size {size} below IPv6 header minimum {min}")]
    DataFrameTooShort { size: usize, min: usize },
}

/// Encode a control frame containing a canonical-encoded
/// `HybridEnvelope44(RootAnnouncement)` body.
///
/// The caller is responsible for producing the canonical-CBOR envelope
/// bytes via [`prudent_core::routing::RootAnnouncement::encode_payload`](crate::routing::RootAnnouncement::encode_payload)
/// + the hybrid sign step from [`crate::crypto::hybrid::sign_hybrid_44`].
pub fn encode_root_announcement_frame(envelope_bytes: &[u8]) -> Result<Vec<u8>, FramingError> {
    encode_tagged_frame(TAG_ROOT_ANNOUNCEMENT, envelope_bytes)
}

/// Encode a control frame containing a canonical-encoded
/// `HybridEnvelope44(PeerAdvertisement)` body.
pub fn encode_peer_advertisement_frame(envelope_bytes: &[u8]) -> Result<Vec<u8>, FramingError> {
    encode_tagged_frame(TAG_PEER_ADVERTISEMENT, envelope_bytes)
}

/// Encode a control frame containing a dCBOR-encoded
/// `RevocationMutation` body (Phase 3B, ADR-0060).
///
/// The body is the canonical dCBOR encoding produced by
/// `prudent_mesh::trust::revocation::RevocationMutation::encode_dcbor`.
/// The framing layer treats it as opaque bytes.
pub fn encode_revocation_mutation_frame(body: &[u8]) -> Result<Vec<u8>, FramingError> {
    encode_tagged_frame(TAG_REVOCATION_MUTATION, body)
}

/// Encode a control frame containing raw PinSketch sketch bytes
/// (Phase 3F, ADR-0066).
///
/// The body is the binary sketch produced by
/// `prudent_mesh::aem::pinsketch_reconciler`'s `initiate` /
/// `step` outputs (ultimately from `minisketch_rs`). The framing layer
/// treats it as opaque bytes.
pub fn encode_aem_pinsketch_frame(body: &[u8]) -> Result<Vec<u8>, FramingError> {
    encode_tagged_frame(TAG_AEM_PINSKETCH, body)
}

/// Encode a control frame containing raw Negentropy v1 message bytes
/// (Phase 3F, ADR-0066).
///
/// The body is the binary message produced by
/// `prudent_mesh::aem::negentropy_reconciler`'s `initiate` / `step`
/// outputs (ultimately from `rbsr`). The framing layer treats it as
/// opaque bytes.
pub fn encode_aem_negentropy_frame(body: &[u8]) -> Result<Vec<u8>, FramingError> {
    encode_tagged_frame(TAG_AEM_NEGENTROPY, body)
}

/// Encode a control frame containing a dCBOR-encoded `GroupFrame`
/// envelope (ADR-0078).
///
/// The body is the canonical dCBOR encoding produced by
/// [`crate::routing::group::GroupFrame::encode`]. The framing layer
/// treats it as opaque bytes; the structured decoder is
/// [`crate::routing::group::GroupFrame::decode`].
pub fn encode_group_frame(body: &[u8]) -> Result<Vec<u8>, FramingError> {
    encode_tagged_frame(TAG_GROUP, body)
}

/// Encode a data frame containing an encapsulated IPv6 datagram.
///
/// Rejects payloads below the IPv6 header floor (40 bytes) and above
/// [`MAX_FRAME_BODY_LEN`].
pub fn encode_data_frame(ipv6_payload: &[u8]) -> Result<Vec<u8>, FramingError> {
    if ipv6_payload.len() < IPV6_HEADER_MIN_LEN {
        return Err(FramingError::DataFrameTooShort {
            size: ipv6_payload.len(),
            min: IPV6_HEADER_MIN_LEN,
        });
    }
    encode_tagged_frame(TAG_DATA, ipv6_payload)
}

fn encode_tagged_frame(tag: u8, body: &[u8]) -> Result<Vec<u8>, FramingError> {
    if body.len() > MAX_FRAME_BODY_LEN {
        return Err(FramingError::BodyTooLarge {
            size: body.len(),
            max: MAX_FRAME_BODY_LEN,
        });
    }
    let mut out = Vec::with_capacity(1 + body.len());
    out.push(tag);
    out.extend_from_slice(body);
    Ok(out)
}

/// Decode an inter-peer datagram, returning a typed enum whose
/// variants borrow from `bytes`.
///
/// On `UnknownTag`, the caller should drop the datagram + increment
/// an operator counter (per `MESH_ROUTING §4.1`).
pub fn decode_frame(bytes: &[u8]) -> Result<InterPeerDatagram<'_>, FramingError> {
    let (tag, body) = bytes.split_first().ok_or(FramingError::Empty)?;
    if body.len() > MAX_FRAME_BODY_LEN {
        return Err(FramingError::BodyTooLarge {
            size: body.len(),
            max: MAX_FRAME_BODY_LEN,
        });
    }
    match *tag {
        TAG_ROOT_ANNOUNCEMENT => Ok(InterPeerDatagram::RootAnnouncement(body)),
        TAG_PEER_ADVERTISEMENT => Ok(InterPeerDatagram::PeerAdvertisement(body)),
        TAG_DATA => {
            if body.len() < IPV6_HEADER_MIN_LEN {
                return Err(FramingError::DataFrameTooShort {
                    size: body.len(),
                    min: IPV6_HEADER_MIN_LEN,
                });
            }
            Ok(InterPeerDatagram::Data(body))
        }
        TAG_REVOCATION_MUTATION => Ok(InterPeerDatagram::RevocationMutation(body)),
        TAG_AEM_PINSKETCH => Ok(InterPeerDatagram::AemPinSketch(body)),
        TAG_AEM_NEGENTROPY => Ok(InterPeerDatagram::AemNegentropy(body)),
        TAG_GROUP => Ok(InterPeerDatagram::Group(body)),
        unknown => Err(FramingError::UnknownTag { tag: unknown }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv6_min_packet() -> Vec<u8> {
        // 40-byte all-zero IPv6 header is malformed at the IP layer
        // but well-formed at the framing layer. The framing module
        // doesn't validate IPv6 internals — that's the TUN layer's
        // job (or the kernel's, when ingested into the host stack).
        vec![0u8; IPV6_HEADER_MIN_LEN]
    }

    #[test]
    fn root_announcement_frame_round_trips() {
        let envelope = vec![0xAA; 128];
        let bytes = encode_root_announcement_frame(&envelope).unwrap();
        assert_eq!(bytes[0], TAG_ROOT_ANNOUNCEMENT);
        assert_eq!(&bytes[1..], &envelope[..]);
        let decoded = decode_frame(&bytes).unwrap();
        assert_eq!(decoded, InterPeerDatagram::RootAnnouncement(&envelope));
    }

    #[test]
    fn peer_advertisement_frame_round_trips() {
        let envelope = vec![0xBB; 256];
        let bytes = encode_peer_advertisement_frame(&envelope).unwrap();
        assert_eq!(bytes[0], TAG_PEER_ADVERTISEMENT);
        let decoded = decode_frame(&bytes).unwrap();
        assert_eq!(decoded, InterPeerDatagram::PeerAdvertisement(&envelope));
    }

    #[test]
    fn data_frame_round_trips() {
        let mut ipv6 = ipv6_min_packet();
        // Make it look slightly less zero-degenerate.
        ipv6[0] = 0x60; // IPv6 version nibble
        let bytes = encode_data_frame(&ipv6).unwrap();
        assert_eq!(bytes[0], TAG_DATA);
        let decoded = decode_frame(&bytes).unwrap();
        assert_eq!(decoded, InterPeerDatagram::Data(&ipv6));
    }

    #[test]
    fn empty_datagram_rejected() {
        assert_eq!(decode_frame(&[]), Err(FramingError::Empty));
    }

    #[test]
    fn unknown_tag_zero_rejected() {
        // 0x00 is RESERVED; receivers MUST drop.
        let bytes = [0x00u8];
        assert_eq!(
            decode_frame(&bytes),
            Err(FramingError::UnknownTag { tag: 0x00 }),
        );
    }

    #[test]
    fn unknown_tag_above_group_rejected() {
        // 3F.0 / ADR-0066 added 0x05 + 0x06; ADR-0078 added 0x07
        // (Group). The RESERVED range is now 0x00 + 0x08..=0xFF.
        for tag in [0x00u8, 0x08, 0x10, 0x42, 0xFE, 0xFF] {
            let bytes = [tag];
            assert_eq!(
                decode_frame(&bytes),
                Err(FramingError::UnknownTag { tag }),
                "tag 0x{tag:02x} must be RESERVED",
            );
        }
    }

    #[test]
    fn revocation_mutation_frame_round_trips() {
        let body = vec![0xCC; 64];
        let bytes = encode_revocation_mutation_frame(&body).unwrap();
        assert_eq!(bytes[0], TAG_REVOCATION_MUTATION);
        assert_eq!(&bytes[1..], &body[..]);
        let decoded = decode_frame(&bytes).unwrap();
        assert_eq!(decoded, InterPeerDatagram::RevocationMutation(&body));
    }

    #[test]
    fn aem_pinsketch_frame_round_trips() {
        let body = vec![0x55; 128];
        let bytes = encode_aem_pinsketch_frame(&body).unwrap();
        assert_eq!(bytes[0], TAG_AEM_PINSKETCH);
        assert_eq!(&bytes[1..], &body[..]);
        let decoded = decode_frame(&bytes).unwrap();
        assert_eq!(decoded, InterPeerDatagram::AemPinSketch(&body));
    }

    #[test]
    fn aem_negentropy_frame_round_trips() {
        let body = vec![0x66; 256];
        let bytes = encode_aem_negentropy_frame(&body).unwrap();
        assert_eq!(bytes[0], TAG_AEM_NEGENTROPY);
        assert_eq!(&bytes[1..], &body[..]);
        let decoded = decode_frame(&bytes).unwrap();
        assert_eq!(decoded, InterPeerDatagram::AemNegentropy(&body));
    }

    #[test]
    fn group_frame_round_trips() {
        let body = vec![0x77; 512];
        let bytes = encode_group_frame(&body).unwrap();
        assert_eq!(bytes[0], TAG_GROUP);
        assert_eq!(&bytes[1..], &body[..]);
        let decoded = decode_frame(&bytes).unwrap();
        assert_eq!(decoded, InterPeerDatagram::Group(&body));
    }

    #[test]
    fn group_frame_body_too_large_rejected_on_encode() {
        let too_big = vec![0u8; MAX_FRAME_BODY_LEN + 1];
        assert_eq!(
            encode_group_frame(&too_big),
            Err(FramingError::BodyTooLarge {
                size: MAX_FRAME_BODY_LEN + 1,
                max: MAX_FRAME_BODY_LEN,
            }),
        );
    }

    #[test]
    fn aem_pinsketch_empty_body_round_trips() {
        // PinSketch sketches can in principle be empty (no elements
        // inserted yet); framing must accept that.
        let body: Vec<u8> = vec![];
        let bytes = encode_aem_pinsketch_frame(&body).unwrap();
        assert_eq!(bytes, vec![TAG_AEM_PINSKETCH]);
        let decoded = decode_frame(&bytes).unwrap();
        assert_eq!(decoded, InterPeerDatagram::AemPinSketch(&body));
    }

    #[test]
    fn aem_body_too_large_rejected_on_encode() {
        let too_big = vec![0u8; MAX_FRAME_BODY_LEN + 1];
        assert_eq!(
            encode_aem_pinsketch_frame(&too_big),
            Err(FramingError::BodyTooLarge {
                size: MAX_FRAME_BODY_LEN + 1,
                max: MAX_FRAME_BODY_LEN,
            }),
        );
        assert_eq!(
            encode_aem_negentropy_frame(&too_big),
            Err(FramingError::BodyTooLarge {
                size: MAX_FRAME_BODY_LEN + 1,
                max: MAX_FRAME_BODY_LEN,
            }),
        );
    }

    #[test]
    fn data_frame_below_ipv6_header_floor_rejected() {
        // Encode side rejects.
        let short = vec![0xCCu8; IPV6_HEADER_MIN_LEN - 1];
        assert_eq!(
            encode_data_frame(&short),
            Err(FramingError::DataFrameTooShort {
                size: IPV6_HEADER_MIN_LEN - 1,
                min: IPV6_HEADER_MIN_LEN,
            }),
        );
        // Decode side rejects too (manually-constructed malformed
        // bytes; an attacker can produce these).
        let mut bytes = vec![TAG_DATA];
        bytes.extend_from_slice(&short);
        assert_eq!(
            decode_frame(&bytes),
            Err(FramingError::DataFrameTooShort {
                size: IPV6_HEADER_MIN_LEN - 1,
                min: IPV6_HEADER_MIN_LEN,
            }),
        );
    }

    #[test]
    fn body_too_large_rejected_on_encode() {
        let too_big = vec![0u8; MAX_FRAME_BODY_LEN + 1];
        assert_eq!(
            encode_root_announcement_frame(&too_big),
            Err(FramingError::BodyTooLarge {
                size: MAX_FRAME_BODY_LEN + 1,
                max: MAX_FRAME_BODY_LEN,
            }),
        );
    }

    #[test]
    fn body_too_large_rejected_on_decode() {
        // Construct a hypothetical malformed datagram larger than
        // the cap. (Real QUIC datagrams are bounded by transport
        // negotiation; this is the L7 defence-in-depth.)
        let mut bytes = vec![TAG_DATA];
        bytes.extend(core::iter::repeat_n(0u8, MAX_FRAME_BODY_LEN + 1));
        assert_eq!(
            decode_frame(&bytes),
            Err(FramingError::BodyTooLarge {
                size: MAX_FRAME_BODY_LEN + 1,
                max: MAX_FRAME_BODY_LEN,
            }),
        );
    }

    #[test]
    fn data_frame_at_exact_minimum_is_accepted() {
        let ipv6 = ipv6_min_packet();
        // 40 bytes exactly — the IPv6 header floor.
        let bytes = encode_data_frame(&ipv6).unwrap();
        let decoded = decode_frame(&bytes).unwrap();
        assert_eq!(decoded, InterPeerDatagram::Data(&ipv6[..]));
    }

    #[test]
    fn data_frame_at_maximum_is_accepted() {
        let ipv6 = vec![0u8; MAX_FRAME_BODY_LEN];
        let bytes = encode_data_frame(&ipv6).unwrap();
        // Decode at the upper boundary: bytes.len() = MAX + 1
        // including the tag, so body.len() = MAX, which is <= cap.
        let decoded = decode_frame(&bytes).unwrap();
        assert_eq!(decoded, InterPeerDatagram::Data(&ipv6[..]));
    }
}
