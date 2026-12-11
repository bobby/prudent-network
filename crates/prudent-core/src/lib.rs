//! `prudent-core` — algorithms, primitives, and wire types for both
//! Prudent Admission and Prudent Mesh.
//!
//! This crate is the **no-I/O algorithm-and-wire-types layer** that both
//! deployable runtimes ([`prudent-admission`] and [`prudent-mesh`])
//! consume. Per ADR-0003, the cross-protocol identity binding (L15) is
//! enforced by keeping every type that participates in the binding —
//! the four-pubkey [`identity::PubkeyThumbprint`], the HKDF inputs for
//! IPv6 IID derivation, the VC subject identifier, the COSE-Sign hybrid
//! envelope discipline (L4) — in a single crate. Drift between admission
//! and mesh on any of those bindings is a compile-time impossibility
//! rather than a coordination problem.
//!
//! # Module layout (per ADR-0003)
//!
//! | Module | Role | Phase |
//! |--------|------|-------|
//! | [`identity`] | Four-pubkey KeySet + `PubkeyThumbprint` (`PROTOCOLS §4.1`) | **Landed** (Phase 0.A→0.D) |
//! | [`codec::cbor`] | dCBOR strict subset (L1–L3) | **Landed** (Phase 0.F / ADR-0005) |
//! | [`codec::cose`] | `COSE_Sign` hybrid envelope rejection rules (L4) | **Landed** (Phase 0.F / ADR-0005) |
//! | [`crypto::primitives`] | Ed25519, ML-DSA, X25519, ML-KEM wrappers (L10) | **Landed** (Phase 0.E / ADR-0004) |
//! | [`crypto::hybrid`] | Hybrid sign/verify, 5-case cross-verify (L6) | **Landed** (Phase 0.E / ADR-0004) |
//! | `address` | RFC 4193 IID + ORCHIDv2 + CGA Sec | Phase 1 |
//! | `credentials` | VC, X-Site TC, RAC, Capability Delta, Federation Group wire types | Phase 1 |
//! | `status_list` | Bitstring Status List 2025 wire format + bucket math | Phase 1 |
//! | `capability` | ACE-OAuth scope grammar | Phase 1 |
//!
//! Phase 0 closed at 0.I (no_std + alloc migration, ADR-0008). The
//! `address` / `credentials` / `status_list` / `capability` rows are
//! still empty until Phase 1A.
//!
//! # Feature flags
//!
//! - `crypto` (default on) — pulls in the four crypto crates
//!   (`ed25519-dalek`, `ml-dsa`, `x25519-dalek`, `ml-kem`) plus
//!   `rand_chacha`/`rand_core` for the deterministic four-keygen
//!   pipeline. Also gates [`codec::cose`], which wraps
//!   the hybrid signature types from [`crypto::hybrid`].
//!   Parser-only consumers (no_std + alloc + no crypto) disable this
//!   and still get [`codec::cbor`] for dCBOR decoding.
//! - `std` (default on) — additively layers std on the codec deps
//!   (`dcbor/std`, `coset/std`, `thiserror/std`) and the classical
//!   crypto deps (`ed25519-dalek/std`, `rand_core/std`, `rand_chacha/std`).
//!   See `no_std posture` below.
//!
//! The `--no-default-features` CI lane (L22) stays green: with the
//! `crypto` feature off, the [`identity`] module still exposes
//! `KeySetBytes` and `PubkeyThumbprint`, but the typed-key surface
//! (`KeySetTyped`, `derive_keyset_from_seed`) and the [`codec::cose`]
//! module are unavailable.
//!
//! # `no_std` posture
//!
//! This crate is `no_std + alloc` capable per Phase 0.I / ADR-0008.
//! With the default `std` feature on, behaviour is byte-for-byte
//! identical to the pre-migration crate: std types are available, the
//! `std::error::Error` impl on `ThumbprintError` is active, and the
//! codec + classical-crypto deps pull in their std features. With
//! `--no-default-features --features crypto` the crate compiles for
//! embedded targets — LoRa gateways via MeshCore are the primary
//! motivator (see `CLAUDE.md` "What Prudent does not do"). The
//! `cargo check -p prudent-core --no-default-features --features crypto`
//! step in the CI `test-no-default-features` lane gates the embedded
//! build per PR.

// no_std + alloc capable per Phase 0.I / ADR-0008. With the `std`
// feature off, the crate compiles for embedded targets (LoRa gateways
// via MeshCore per CLAUDE.md). With it on (default), behaviour is
// identical to pre-migration — std types are available, the
// std::error::Error impl on ThumbprintError is active, and dcbor/coset
// pull in their std features.
#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub mod address;
// AEM wire types share the credential extractors, which require `crypto`.
// Keep parser-only builds independent of that feature (L22, ADR-0086).
#[cfg(feature = "crypto")]
pub mod aem;
pub mod capability;
pub mod cert;
pub mod clock;
pub mod codec;
#[cfg(feature = "crypto")]
pub mod credentials;
#[cfg(feature = "crypto")]
pub mod crypto;
#[cfg(feature = "crypto")]
pub mod disaster;
pub mod identity;
#[cfg(feature = "crypto")]
pub mod l2;
#[cfg(feature = "crypto")]
pub mod reaffirmation;
#[cfg(feature = "crypto")]
pub mod routing;
// `status_list` needs `std::io` via `flate2` (gzip-compressed
// bitstring per W3C BSL 2025 + ADMISSION.md §3.3). Gate by `std` to
// preserve the embedded `cargo check -p prudent-core
// --no-default-features --features crypto` build path (ADR-0008).
#[cfg(all(feature = "crypto", feature = "std"))]
pub mod status_list;

pub use identity::{
    KeySetBytes, PubkeyThumbprint, ThumbprintError, ED25519_PUBKEY_LEN, MLDSA44_PUBKEY_LEN,
    MLKEM768_PUBKEY_LEN, PUBKEY_THUMBPRINT_ALL_ZERO_STAND_INS, X25519_PUBKEY_LEN,
};

#[cfg(feature = "crypto")]
pub use identity::{derive_keyset_from_seed, KeySetTyped, SecretKeyBundle};

/// Content-bound private transparency primitives (ADR-0091).
#[cfg(feature = "crypto")]
pub mod transparency;
