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
//! # COSE authentication
//!
//! Both signed types use the strict RFC 9052 profile with the operation-selected
//! `CosePurpose::RootAnnouncement` or `PeerAdvertisement` (ADR-0090). The caller
//! verifies both signature legs and the expected sender/network before use.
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
    PeerAdvertisement, MAX_FEDERATED_PREFIXES, MAX_PEER_ADVERTISEMENT_PAYLOAD,
};
pub use root_announcement::{RootAnnouncement, MAX_ROOT_ANNOUNCEMENT_PAYLOAD};
pub use tree_coordinate::{
    TreeCoordinate, MAX_PORT_NUMBER, MAX_TREE_COORDINATE_PAYLOAD, MAX_TREE_DEPTH,
};
