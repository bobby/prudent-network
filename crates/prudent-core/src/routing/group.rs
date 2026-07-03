//! `GroupFrame` wire envelope per ADR-0078 §3 (group-transport primitive).
//!
//! A `GroupFrame` carries one MLS-AEAD group payload from a sender to the
//! current members of a named group. It is the dCBOR body of a tag-`0x07`
//! inter-peer frame (see [`super::framing::TAG_GROUP`]); the framing layer
//! treats that body as opaque bytes and this module supplies the structured
//! codec.
//!
//! ```text
//! GroupFrame = {
//!     v                : 1,                       // protocol version (key "v")
//!     type             : "group_frame",
//!     group_id         : bstr .size 32,           // opaque MLS group id (ADR-0078 §1)
//!     epoch            : uint,                     // MLS epoch the ciphertext is keyed at
//!     sender_thumbprint: bstr .size 32,           // sender pubkey_thumbprint (L15)
//!     member_set_ref   : bstr,                     // opaque ref/slice of the member set (capped)
//!     ciphertext       : bstr,                     // MLS-AEAD over the group payload (capped)
//! }
//! ```
//!
//! # Authenticity & domain separation (ADR-0078 §3, L15 discipline)
//!
//! The envelope's metadata fields (`group_id`, `epoch`, `sender_thumbprint`,
//! `member_set_ref`) travel **in the clear** — they are routing/dedup hints.
//! Their integrity is bound to the ciphertext by feeding
//! [`group_frame_authenticated_data`] as the MLS **`authenticated_data`** (AAD)
//! when the payload is sealed (RFC 9420 §6.1 `FramedContent.authenticated_data`).
//! A relay that rewrites any cleartext field changes the AAD the receiver
//! reconstructs, so MLS AEAD verification fails — tamper-evident without a
//! second signature.
//!
//! The AAD is a **domain-tagged, length-prefixed** byte string per the
//! project's signing-input discipline (CLAUDE.md; corollary to L15): the
//! `"type"` CBOR discriminator is defense-in-depth, never the primary defense.
//! Note the AAD helper returns the **raw length-prefixed bytes**, not a
//! SHA-256 digest like the `*_signing_input` helpers — AEAD does its own
//! hashing over the additional data, so pre-hashing would be redundant and
//! would lose the per-field length-prefix structure a Go port must match.

use alloc::string::ToString;
use alloc::vec::Vec;

use dcbor::{Map, CBOR};

use super::error::RoutingWireError;
use crate::credentials::{
    extract_bytes32, extract_bytes_capped, extract_protocol_version, extract_string_capped,
    extract_u64, insert_bytes, open_map_with_limit, MAX_TYPE_DISCRIMINATOR_LEN,
};
use crate::identity::PubkeyThumbprint;

/// Fixed length of an MLS `group_id` (ADR-0078 §1 — opaque 32 B).
pub const GROUP_ID_LEN: usize = 32;

/// Per-artifact L7 cap on a [`GroupFrame`] CBOR payload. A `GroupFrame` is
/// the body of a tag-`0x07` inter-peer frame, so it must fit within the
/// framing-layer [`super::framing::MAX_FRAME_BODY_LEN`] (64 KiB). We cap the
/// whole envelope at that bound; the `ciphertext` + `member_set_ref` sub-caps
/// below leave headroom for the envelope overhead.
///
/// Groups large enough that an MLS Welcome/Commit exceeds 64 KiB (hundreds of
/// members) would need a higher cap and/or fragmentation — deferred; the
/// initial use-cases (admission group messaging, small SA groups) are far
/// under this bound.
pub const MAX_GROUP_FRAME_PAYLOAD: usize = 64 * 1024;

/// Byte budget reserved inside [`MAX_GROUP_FRAME_PAYLOAD`] for the dCBOR map
/// structure that wraps the two variable-length fields: the map header, the
/// seven keys, the fixed `group_id` / `epoch` / `sender_thumbprint` values, and
/// the two byte-string length prefixes. Worst case is ~163 B; 1 KiB is a
/// generous round number. The two variable sub-caps below sum to
/// `MAX_GROUP_FRAME_PAYLOAD - GROUP_FRAME_ENVELOPE_OVERHEAD`, so a frame at the
/// sub-cap boundary still encodes within (and decodes under)
/// [`MAX_GROUP_FRAME_PAYLOAD`].
pub const GROUP_FRAME_ENVELOPE_OVERHEAD: usize = 1024;

/// L7 cap on the `member_set_ref` field. This is a *reference* to (or a
/// subtree slice of) the member set — a hash/id or a short blinded list, not
/// the full member roster — so a few KiB is generous (ADR-0078 §4, open
/// question 3 on relay visibility).
pub const MAX_MEMBER_SET_REF_LEN: usize = 4 * 1024;

/// L7 cap on the `ciphertext` field (the MLS-AEAD output / handshake message).
/// Derived so that `ciphertext` + `member_set_ref` + the envelope overhead can
/// never exceed [`MAX_GROUP_FRAME_PAYLOAD`] — a frame whose two variable fields
/// are both at their sub-cap still fits the frame body cap (and the AAD/decode
/// path) rather than failing to encode.
pub const MAX_GROUP_CIPHERTEXT_LEN: usize =
    MAX_GROUP_FRAME_PAYLOAD - MAX_MEMBER_SET_REF_LEN - GROUP_FRAME_ENVELOPE_OVERHEAD;

// Compile-time guarantee that the two variable sub-caps plus the reserved
// envelope overhead exactly fill the per-frame payload cap — keeps the three
// constants in lockstep if any is later retuned.
const _: () = assert!(
    MAX_GROUP_CIPHERTEXT_LEN + MAX_MEMBER_SET_REF_LEN + GROUP_FRAME_ENVELOPE_OVERHEAD
        == MAX_GROUP_FRAME_PAYLOAD
);

/// L15 domain-separation tag for the [`GroupFrame`] authenticated-data
/// binding (ADR-0078 §3). Versioned + NUL-terminated per the project layout.
pub const GROUP_FRAME_DOMAIN_TAG: &[u8] = b"prudent-group-frame-v1\0";

/// Build the MLS `authenticated_data` (AAD) that binds a [`GroupFrame`]'s
/// cleartext metadata to its ciphertext (ADR-0078 §3).
///
/// Layout (domain-tag + per-field length prefix, identical discipline to
/// [`crate::reaffirmation::proof_signing_input`], but returning the raw bytes
/// rather than a digest — see the module docs):
///
/// ```text
/// GROUP_FRAME_DOMAIN_TAG
///   ‖ u32_be(32)            ‖ group_id            (32 B)
///   ‖ u64_be(epoch)
///   ‖ u32_be(32)            ‖ sender_thumbprint   (32 B)
///   ‖ u32_be(ref.len())     ‖ member_set_ref
/// ```
///
/// Both the sealing sender and the opening receiver MUST reconstruct this
/// byte-for-byte from the envelope fields; any divergence (or a relay
/// tampering with a cleartext field) makes the AEAD `open` fail.
pub fn group_frame_authenticated_data(
    group_id: &[u8; GROUP_ID_LEN],
    epoch: u64,
    sender_thumbprint: &PubkeyThumbprint,
    member_set_ref: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        GROUP_FRAME_DOMAIN_TAG.len() + 4 + GROUP_ID_LEN + 8 + 4 + 32 + 4 + member_set_ref.len(),
    );
    out.extend_from_slice(GROUP_FRAME_DOMAIN_TAG);
    out.extend_from_slice(&(GROUP_ID_LEN as u32).to_be_bytes());
    out.extend_from_slice(group_id);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&(sender_thumbprint.0.len() as u32).to_be_bytes());
    out.extend_from_slice(&sender_thumbprint.0);
    out.extend_from_slice(&(member_set_ref.len() as u32).to_be_bytes());
    out.extend_from_slice(member_set_ref);
    out
}

/// `GroupFrame` per ADR-0078 §3.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GroupFrame {
    /// Opaque 32-byte MLS group identifier (ADR-0078 §1).
    pub group_id: [u8; GROUP_ID_LEN],
    /// MLS epoch the `ciphertext` is keyed at. Receivers below the sender's
    /// epoch must process the intervening Commits before they can open it.
    pub epoch: u64,
    /// Sender's `pubkey_thumbprint` (L15 cross-binding — same identity as the
    /// sender's Member-VC subject and mesh IPv6 IID).
    pub sender_thumbprint: PubkeyThumbprint,
    /// Opaque reference to (or subtree slice of) the destination member set.
    /// May be empty for the v0 sender-side N-unicast delivery (ADR-0078 §2),
    /// where the delivery layer addresses each member directly.
    pub member_set_ref: Vec<u8>,
    /// MLS-AEAD ciphertext over the group payload at `epoch`, or an MLS
    /// handshake message (Commit/Welcome/Proposal). Opaque to this module.
    pub ciphertext: Vec<u8>,
}

impl GroupFrame {
    /// Canonical dCBOR encoding of the envelope.
    pub fn encode(&self) -> Vec<u8> {
        let cbor: CBOR = self.to_map().into();
        cbor.to_cbor_data()
    }

    /// Decode + L7-validate a `GroupFrame` from canonical dCBOR bytes.
    pub fn decode(payload: &[u8]) -> Result<Self, RoutingWireError> {
        let map = open_map_with_limit(payload, MAX_GROUP_FRAME_PAYLOAD)
            .map_err(RoutingWireError::Credential)?;
        extract_protocol_version(&map, 1).map_err(RoutingWireError::Credential)?;

        let ty = extract_string_capped(&map, "type", MAX_TYPE_DISCRIMINATOR_LEN)
            .map_err(RoutingWireError::Credential)?;
        if ty != "group_frame" {
            return Err(RoutingWireError::WrongTypeDiscriminator {
                expected: "group_frame",
                actual: ty,
            });
        }

        let group_id = extract_bytes32(&map, "group_id").map_err(RoutingWireError::Credential)?;
        let epoch = extract_u64(&map, "epoch").map_err(RoutingWireError::Credential)?;
        let sender_thumbprint = PubkeyThumbprint(
            extract_bytes32(&map, "sender_thumbprint").map_err(RoutingWireError::Credential)?,
        );
        let member_set_ref = extract_bytes_capped(&map, "member_set_ref", MAX_MEMBER_SET_REF_LEN)
            .map_err(RoutingWireError::Credential)?;
        let ciphertext = extract_bytes_capped(&map, "ciphertext", MAX_GROUP_CIPHERTEXT_LEN)
            .map_err(RoutingWireError::Credential)?;

        Ok(Self {
            group_id,
            epoch,
            sender_thumbprint,
            member_set_ref,
            ciphertext,
        })
    }

    /// The MLS `authenticated_data` (AAD) for this frame — see
    /// [`group_frame_authenticated_data`]. The receiver reconstructs the same
    /// bytes from the decoded envelope and MLS verifies them under AEAD.
    pub fn authenticated_data(&self) -> Vec<u8> {
        group_frame_authenticated_data(
            &self.group_id,
            self.epoch,
            &self.sender_thumbprint,
            &self.member_set_ref,
        )
    }

    fn to_map(&self) -> Map {
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("type", "group_frame".to_string());
        insert_bytes(&mut map, "group_id", &self.group_id);
        map.insert("epoch", self.epoch);
        insert_bytes(&mut map, "sender_thumbprint", &self.sender_thumbprint.0);
        insert_bytes(&mut map, "member_set_ref", &self.member_set_ref);
        insert_bytes(&mut map, "ciphertext", &self.ciphertext);
        map
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> GroupFrame {
        GroupFrame {
            group_id: [0x6D; GROUP_ID_LEN],
            epoch: 7,
            sender_thumbprint: PubkeyThumbprint([0xA1; 32]),
            member_set_ref: vec![0xC0, 0xFF, 0xEE],
            ciphertext: vec![0x99; 512],
        }
    }

    #[test]
    fn round_trip() {
        let gf = sample();
        let bytes = gf.encode();
        let decoded = GroupFrame::decode(&bytes).expect("decode");
        assert_eq!(decoded, gf);
    }

    #[test]
    fn empty_member_set_ref_round_trips() {
        // v0 N-unicast delivery carries no member-set reference.
        let mut gf = sample();
        gf.member_set_ref = Vec::new();
        let bytes = gf.encode();
        let decoded = GroupFrame::decode(&bytes).expect("decode");
        assert_eq!(decoded, gf);
        assert!(decoded.member_set_ref.is_empty());
    }

    #[test]
    fn rejects_wrong_type_discriminator() {
        let mut map = sample().to_map();
        map.insert("type", "not_a_group_frame".to_string());
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err = GroupFrame::decode(&bytes).expect_err("must reject");
        assert!(matches!(
            err,
            RoutingWireError::WrongTypeDiscriminator {
                expected: "group_frame",
                ..
            }
        ));
    }

    #[test]
    fn rejects_oversize_ciphertext_on_decode() {
        // An attacker-constructed envelope whose ciphertext exceeds the L7
        // sub-cap must be rejected at the decode boundary, not after.
        let mut gf = sample();
        gf.ciphertext = vec![0u8; MAX_GROUP_CIPHERTEXT_LEN + 1];
        let bytes = gf.encode();
        let err = GroupFrame::decode(&bytes).expect_err("must reject oversize ciphertext");
        assert!(matches!(
            err,
            RoutingWireError::Credential(crate::credentials::CredentialError::BytesTooLong {
                field: "ciphertext",
                ..
            })
        ));
    }

    #[test]
    fn sub_cap_boundary_frame_fits_payload_cap() {
        // A frame whose two variable fields are BOTH at their L7 sub-cap must
        // still encode within MAX_GROUP_FRAME_PAYLOAD and survive a round-trip
        // — i.e. the sub-caps leave real headroom for the envelope overhead, so
        // a legitimately-sized frame is never sendable-but-unreceivable.
        let mut gf = sample();
        gf.member_set_ref = vec![0xAB; MAX_MEMBER_SET_REF_LEN];
        gf.ciphertext = vec![0xCD; MAX_GROUP_CIPHERTEXT_LEN];
        let bytes = gf.encode();
        assert!(
            bytes.len() <= MAX_GROUP_FRAME_PAYLOAD,
            "sub-cap-boundary frame is {} B, exceeds payload cap {}",
            bytes.len(),
            MAX_GROUP_FRAME_PAYLOAD
        );
        let decoded = GroupFrame::decode(&bytes).expect("sub-cap-boundary frame must decode");
        assert_eq!(decoded, gf);
    }

    #[test]
    fn rejects_oversize_member_set_ref_on_decode() {
        let mut gf = sample();
        gf.member_set_ref = vec![0u8; MAX_MEMBER_SET_REF_LEN + 1];
        let bytes = gf.encode();
        let err = GroupFrame::decode(&bytes).expect_err("must reject oversize member_set_ref");
        assert!(matches!(
            err,
            RoutingWireError::Credential(crate::credentials::CredentialError::BytesTooLong {
                field: "member_set_ref",
                ..
            })
        ));
    }

    // --- AAD (authenticated_data) domain-separation pins ---

    #[test]
    fn aad_layout_is_byte_exact() {
        // Pin the exact AAD byte layout so a Go port can match it without a
        // hash oracle. Rebuild the expected bytes by hand.
        let group_id = [0x11u8; GROUP_ID_LEN];
        let epoch: u64 = 0x0102_0304_0506_0708;
        let sender = PubkeyThumbprint([0x22; 32]);
        let mref = [0xAA, 0xBB];
        let aad = group_frame_authenticated_data(&group_id, epoch, &sender, &mref);

        let mut expected = Vec::new();
        expected.extend_from_slice(b"prudent-group-frame-v1\0");
        expected.extend_from_slice(&32u32.to_be_bytes());
        expected.extend_from_slice(&group_id);
        expected.extend_from_slice(&epoch.to_be_bytes());
        expected.extend_from_slice(&32u32.to_be_bytes());
        expected.extend_from_slice(&sender.0);
        expected.extend_from_slice(&2u32.to_be_bytes());
        expected.extend_from_slice(&mref);
        assert_eq!(
            aad, expected,
            "AAD layout drifted — a Go port would diverge"
        );
    }

    #[test]
    fn aad_tag_is_load_bearing() {
        // First bytes must be the domain tag; nothing else may precede it.
        let gf = sample();
        let aad = gf.authenticated_data();
        assert!(aad.starts_with(GROUP_FRAME_DOMAIN_TAG));
    }

    #[test]
    fn aad_binds_every_metadata_field() {
        // Changing ANY cleartext field changes the AAD (so AEAD open fails
        // if a relay rewrites it). Verify each field independently.
        let base = sample().authenticated_data();

        let mut g = sample();
        g.group_id[0] ^= 0xFF;
        assert_ne!(g.authenticated_data(), base, "group_id not bound");

        let mut g = sample();
        g.epoch = g.epoch.wrapping_add(1);
        assert_ne!(g.authenticated_data(), base, "epoch not bound");

        let mut g = sample();
        g.sender_thumbprint.0[0] ^= 0xFF;
        assert_ne!(g.authenticated_data(), base, "sender_thumbprint not bound");

        let mut g = sample();
        g.member_set_ref.push(0x00);
        assert_ne!(g.authenticated_data(), base, "member_set_ref not bound");
    }

    #[test]
    fn aad_length_prefix_prevents_field_confusion() {
        // Without per-field length prefixes, moving a byte from member_set_ref
        // into the (variable-length) tail of another field could collide.
        // group_id‖"" must differ from a shifted split.
        let a =
            group_frame_authenticated_data(&[0x01; 32], 0, &PubkeyThumbprint([0x02; 32]), b"xy");
        let b = group_frame_authenticated_data(&[0x01; 32], 0, &PubkeyThumbprint([0x02; 32]), b"x");
        assert_ne!(
            a, b,
            "length-prefix must distinguish member_set_ref lengths"
        );
    }
}
