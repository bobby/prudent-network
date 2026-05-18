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
//! | `codec::cbor` | dCBOR strict subset (L1–L3) | Phase 0 |
//! | `codec::cose` | COSE_Sign / COSE_Sign1 with hybrid envelope rejection (L4) | Phase 0 |
//! | `crypto::primitives` | Ed25519, ML-DSA, X25519, ML-KEM wrappers (L10) | Phase 0 |
//! | `crypto::hybrid` | Hybrid sign/verify, 5-case cross-verify (L6) | Phase 0 |
//! | `address` | RFC 4193 IID + ORCHIDv2 + CGA Sec | Phase 0 |
//! | `credentials` | VC, X-Site TC, RAC, Capability Delta, Federation Group wire types | Phase 1 |
//! | `status_list` | Bitstring Status List 2025 wire format + bucket math | Phase 1 |
//! | `capability` | ACE-OAuth scope grammar | Phase 1 |
//!
//! The non-`identity` modules are stubs awaiting Phase-0.E onward.
//!
//! # Feature flags
//!
//! - `crypto` (default on) — pulls in the four crypto crates
//!   (`ed25519-dalek`, `ml-dsa`, `x25519-dalek`, `ml-kem`) plus
//!   `rand_chacha`/`rand_core` for the deterministic four-keygen
//!   pipeline. Parser-only consumers and embedded targets can disable.
//!
//! The `--no-default-features` CI lane (L22) stays green: with the
//! `crypto` feature off, the [`identity`] module still exposes
//! `KeySetBytes` and `PubkeyThumbprint`, but the typed-key surface
//! (`KeySetTyped`, `derive_keyset_from_seed`) is unavailable.
//!
//! # `no_std` posture
//!
//! Today this crate is `std`. The `no_std + alloc` migration is a
//! Phase-0 follow-up captured in `ROADMAP §4.3` — the module structure
//! does not foreclose it. Embedded consumers (LoRa gateways via
//! MeshCore) are the primary motivator.

// no_std + alloc migration (Phase 0.I / ADR-0008). With the `std`
// feature off, the crate compiles for embedded targets (LoRa gateways
// via MeshCore per CLAUDE.md). With it on (default), behaviour is
// identical to pre-migration — std types are available, the
// std::error::Error impl on ThumbprintError is active, and dcbor/coset
// pull in their std features.
#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub mod codec;
#[cfg(feature = "crypto")]
pub mod crypto;
pub mod identity;

pub use identity::{
    KeySetBytes, PubkeyThumbprint, ThumbprintError, ED25519_PUBKEY_LEN, MLDSA44_PUBKEY_LEN,
    MLKEM768_PUBKEY_LEN, PUBKEY_THUMBPRINT_ALL_ZERO_STAND_INS, X25519_PUBKEY_LEN,
};

#[cfg(feature = "crypto")]
pub use identity::{derive_keyset_from_seed, KeySetTyped, SecretKeyBundle};
