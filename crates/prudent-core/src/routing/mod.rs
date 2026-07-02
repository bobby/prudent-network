//! Routing wire types per `MESH_ROUTING.md §3` (Phase 2B.0, ADR-0041).
//!
//! Three wire types power the Yggdrasil-style tree routing primitive:
//!
//! - [`TreeCoordinate`] — a node's position in the elected spanning
//!   tree, expressed as a path of port numbers from the root down.
//!   Embedded in [`PeerAdvertisement`].
//! - [`RootAnnouncement`] — a candidate root claims the spanning-tree
//!   root role. Hybrid-signed; lowest-thumbprint-wins per §3.4.
//! - [`PeerAdvertisement`] — broadcast at 30s ± 5s jitter to every
//!   directly-connected peer. Hybrid-signed; embeds the node's
//!   current `TreeCoordinate` and IPv6 address (L15 mesh-side).
//!
//! # L25 day-one
//!
//! Both signed types route their signing input through
//! [`prudent_core::codec::domain_separated_digest`](crate::codec::domain_separated_digest)
//! via [`root_announcement_signing_input`] and
//! [`peer_advertisement_signing_input`] — the ADR-0040 canonical
//! `SHA-256(tag ‖ u32_be(len) ‖ payload)` shape. The
//! `project_wide_tag_and_length_prefix_pin` test in
//! `codec::domain_separated::tests` enumerates the two new tags
//! alongside the eleven Phase 1D tags; adding a new tag is a visible
//! event (the pin table must be extended in the same commit).
//!
//! # State machines NOT here
//!
//! 2B.0 ships wire types only. The root election state machine,
//! greedy + snake forwarding, tier-aware peer selection (L14), and
//! the root-grinding detector all live in the future `prudent-mesh`
//! crate (Phase 2B.1+). The runtime consumes these wire types;
//! drift in the byte format is a wire-spec change, not a runtime-
//! internal change.

pub mod error;
pub mod framing;
pub mod group;
pub mod peer_advertisement;
pub mod root_announcement;
pub mod tree_coordinate;

pub use error::RoutingWireError;
pub use framing::{
    decode_frame, encode_data_frame, encode_group_frame, encode_peer_advertisement_frame,
    encode_root_announcement_frame, FramingError, InterPeerDatagram, IPV6_HEADER_MIN_LEN,
    MAX_FRAME_BODY_LEN, TAG_DATA, TAG_GROUP, TAG_PEER_ADVERTISEMENT, TAG_ROOT_ANNOUNCEMENT,
};
pub use group::{
    group_frame_authenticated_data, GroupFrame, GROUP_FRAME_DOMAIN_TAG, GROUP_ID_LEN,
    MAX_GROUP_CIPHERTEXT_LEN, MAX_GROUP_FRAME_PAYLOAD, MAX_MEMBER_SET_REF_LEN,
};
pub use peer_advertisement::{
    peer_advertisement_signing_input, PeerAdvertisement, MAX_FEDERATED_PREFIXES,
    MAX_PEER_ADVERTISEMENT_PAYLOAD, PEER_ADVERTISEMENT_DOMAIN_TAG,
};
pub use root_announcement::{
    root_announcement_signing_input, RootAnnouncement, MAX_ROOT_ANNOUNCEMENT_PAYLOAD,
    ROOT_ANNOUNCEMENT_DOMAIN_TAG,
};
pub use tree_coordinate::{
    TreeCoordinate, MAX_PORT_NUMBER, MAX_TREE_COORDINATE_PAYLOAD, MAX_TREE_DEPTH,
};
