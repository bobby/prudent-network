//! did:web resolver with `did.json.sig` validation + service-entry
//! lookup (ADR-0013, Phase 1A.3).
//!
//! Online resolution uses HTTPS and checks the requested Site identifier.
//! Verify a provisioned offline revision with a signature and the local
//! Site root pin through `Verifier::verify_cached_did_document`.

pub mod document;
pub mod fetch;
pub mod signature;

pub use document::{DidDocument, DidParseError, ServiceEntry, VerificationMethod};
pub use fetch::{DidResolver, ResolvedDocument, ResolverError};
pub use signature::{sign_did_document, verify_did_sig, DidSigError};
