//! Strict bounded canonical CBOR and standard COSE (ADR-0086 / ADR-0090).
//!
//! [`cbor`] preflights byte, nesting, container and item budgets before dependency
//! decoding, then checks canonical encoding. COSE additionally requires the
//! exact protected header bytes in `spec/cddl/core/cose.cddl` and empty
//! unprotected maps. No permissive COSE parser handles received messages.
//!
//! [`cose_context`] supplies the operation-selected expected purpose and binding.
//! Hybrid signing authenticates two distinct RFC 9052 Sig_structures; both legs
//! must verify. Sign1 is reserved for the bounded-validity artifacts in PROTOCOLS.
//! Envelope decoding is structural, and does not authenticate or authorize.
//! The conformance suites enforce locked bytes and independent Rust/Go checks.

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
    HybridEnvelope44, HybridEnvelope65, COSE_ALG_ED25519, COSE_ALG_MLDSA44, COSE_ALG_MLDSA65,
};
pub mod cose_context;
pub use cose_context::{CoseContext, CosePurpose};
