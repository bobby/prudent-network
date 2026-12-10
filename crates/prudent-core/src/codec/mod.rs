//! Wire-format codec: strict-subset dCBOR + COSE_Sign envelope (ADR-0005).
//!
//! Two submodules:
//!
//! - [`cbor`] — thin disciplined wrapper around the `dcbor 0.25.2`
//!   workspace pin. `dcbor` is **strict-subset by design** — it rejects
//!   indefinite-length encoding, non-shortest integers, non-canonical
//!   map ordering, and the other dCBOR violations enumerated in
//!   `PROTOCOLS §2`/§6 — so this module's job is to add adversary-time
//!   size caps (L7), a uniform [`cbor::CodecError`] surface (L11), and
//!   `ByteString` re-exports (L3 reminder).
//! - [`cose`] — wraps `coset 0.4.2` with the COSE_Sign two-entry
//!   discipline (L4). The envelope types [`cose::HybridEnvelope44`] /
//!   [`cose::HybridEnvelope65`] carry the existing
//!   [`crate::crypto::hybrid::HybridSignature44`] /
//!   [`crate::crypto::hybrid::HybridSignature65`] payloads — the
//!   type-level L4 stripping defence from the crypto layer flows
//!   through unchanged into the envelope layer. Decode rejects on the
//!   four `PROTOCOLS §3.1` structural rules (outer-alg unknown,
//!   wrong sig count, inner-alg mismatch, wrong sig length) before
//!   any cryptographic verification runs.
//!
//! # Discipline summary
//!
//! | Lesson | Enforcement here |
//! |--------|------------------|
//! | **L1 — CDDL first** | `spec/cddl/core/{types,cose}.cddl` defines the wire contract; the Rust types implement it. |
//! | **L2 — Strict-subset parser** | `dcbor` is the canonicality oracle; non-canonical bytes are rejected at decode time. |
//! | **L3 — `ByteString` everywhere** | [`cbor::ByteString`] is re-exported; downstream wire types MUST use it (bare `Vec<u8>` encodes as `Array<uint>` under dCBOR — silent type confusion). |
//! | **L4 — Two-entry COSE_Sign** | [`cose::HybridEnvelope44`]/`65` are non-optional two-field shapes; single-entry construction is a compile error. Decode rejects 1-entry / 0-entry / 3-entry `signatures` arrays. |
//! | **L7 — Adversary resource caps** | [`cbor::decode_with_limit`] bounds bytes, nesting, container sizes, and total items before dependency decoding (ADR-0086); COSE protected headers are guarded separately. |
//! | **L11 — Visible failures** | [`cbor::CodecError`] discriminates parse / non-canonical / too-large / wrong-type / envelope-structural failures. |
//!
//! # `dcbor` vs `coset` canonicality
//!
//! `coset 0.4.2` uses `ciborium` under the hood; ciborium does not
//! guarantee dCBOR-canonical encoding for arbitrary inputs. For Phase
//! 0.F the codec validates **decoded** bytes through `dcbor` (rejecting
//! non-canonical encodings on the input side), and the conformance
//! harness (`prudent-conformance` in Phase 0.G) byte-compares emitted
//! envelopes against locked-canonical vectors. Encode-time strict
//! canonicalisation across all possible coset outputs is a Phase-0.G+
//! concern; for now the locked vectors are produced once via the
//! `dev/gen-cose-vectors.rs` generator and pinned verbatim.

pub mod cbor;
pub mod domain_separated;
pub use domain_separated::{domain_separated_digest, DOMAIN_SEP_LEN_PREFIX_BYTES};
// `codec::cose` wraps `crypto::hybrid::HybridSignature44/65`, so it's
// only meaningful when the `crypto` feature is on. Pure parser-only
// consumers (no_std + alloc + no crypto) still get `codec::cbor` for
// dCBOR decoding without dragging in the COSE envelope surface.
#[cfg(feature = "crypto")]
pub mod cose;
// `codec::cose_sign1` is the Ed25519-only single-signature variant used
// by short-validity artifacts (RAC, status bucket sigs, did.json.sig).
// Also requires `crypto` for the same reason as `codec::cose`.
#[cfg(feature = "crypto")]
pub mod cose_sign1;

pub use cbor::{ByteString, CodecError, MAX_DECODE_BYTES};
#[cfg(feature = "crypto")]
pub use cose::{
    HybridEnvelope44, HybridEnvelope65, COSE_ALG_ED25519, COSE_ALG_HYBRID_ED25519_MLDSA44,
    COSE_ALG_HYBRID_ED25519_MLDSA65, COSE_ALG_MLDSA44, COSE_ALG_MLDSA65,
};
