//! IPv6 address derivation for Prudent Mesh members (Phase 2A,
//! ADR-0039). Anchors the **L15 cross-binding** on the mesh side:
//! a verifier holding a member's admission-layer credential can
//! derive the expected IPv6 address from `subject_keys` and compare
//! against the address the peer used on the QUIC connection.
//!
//! # Surface
//!
//! - [`iid`] — RFC 4193 ULA per `MESH_ROUTING.md §2.1`; HKDF-SHA256
//!   over the four-pubkey concat. The default mode for v1
//!   deployments.
//! - [`orchidv2`] — RFC 7343 ORCHIDv2 per `MESH_ROUTING.md §2.2`;
//!   SHA-1 over `Context_ID ‖ ikm`, leftmost 100 bits, IANA
//!   `2001:20::/28` prefix. The collision-resistance upgrade option.
//! - [`cga`] — RFC 3972 CGA Sec verification per
//!   `MESH_ROUTING.md §2.2`. Brute-force-resistance hash extension
//!   layered atop either addressing mode. Verify only in 2A;
//!   generation is operator-side.
//! - [`mode::AddressMode`] + [`mode::expected_address`] — unified
//!   dispatch.
//! - [`error::AddressError`] — discriminated rejections (L11).
//!
//! # Pinned constants
//!
//! Every constant in this module is load-bearing for the L15
//! cross-binding (`CLAUDE.md` Key Constants). Drift in any of:
//!
//! - HKDF salt format (`network_GID ‖ "mesh-routing-v1-iid"`)
//! - Four-pubkey concat order
//! - ORCHIDv2 prefix / hash length
//! - CGA Sec leading-zero-bit interpretation
//!
//! …breaks the binding between admission credentials and mesh
//! addresses. The shared
//! [`crate::identity::four_pubkey_ikm`] helper makes the concat
//! a single code path so neither thumbprint nor address can drift
//! relative to the other.

pub mod cga;
pub mod error;
pub mod iid;
pub mod mode;
pub mod orchidv2;
pub mod prefix;

pub use cga::{verify_cga_sec, CgaCounter, CgaSec, CGA_HASH2_PREFIX_BITS_PER_SEC, CGA_SEC_MAX};
pub use error::AddressError;
pub use iid::{
    derive_address_rfc4193, derive_iid_rfc4193, Ipv6Address, Ipv6Iid, NetworkGid,
    NETWORK_GID_LEN_BYTES, RFC4193_IID_LEN_BITS, RFC4193_IID_LEN_BYTES, RFC4193_IID_SALT_SUFFIX,
    RFC4193_PREFIX_BYTE,
};
pub use mode::{expected_address, AddressMode};
pub use orchidv2::{
    derive_address_orchidv2, OrchidContextId, ORCHIDV2_HASH_LEN_BITS, ORCHIDV2_PREFIX_BITS,
    ORCHIDV2_PREFIX_BYTES,
};
pub use prefix::Ipv6Prefix;
