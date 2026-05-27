//! Peer-transport surface — re-exports from `prudent_mesh::transport`.
//!
//! Per ADR-0070 Wave B.1, the transport types relocated from this
//! crate into `prudent-mesh::transport` to fix the previous
//! production-depends-on-sim layering inversion. This module is
//! kept as a thin re-export shim so existing call sites that
//! import `prudent_sim::peer::{TransportEvent, TransportRegistry,
//! ...}` continue to compile unchanged.
//!
//! The semantics + types are identical; only the canonical home
//! moved. New code should prefer importing directly from
//! `prudent_mesh::transport`.

pub use prudent_mesh::transport::{
    PeerTransport, TransportError, TransportEvent, TransportRegistry,
};
