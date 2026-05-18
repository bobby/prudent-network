//! did:web resolver with `did.json.sig` validation + service-entry
//! lookup (ADR-0013, Phase 1A.3).
//!
//! Verifies admission-layer DID Documents per `ADMISSION.md §9`. The
//! resolver:
//!
//! 1. Maps a `did:web:host` URI → `https://host/.well-known/did.json`
//!    (DID Core §10.1.2 well-known path).
//! 2. Fetches the document over HTTPS with size caps + timeout (L7).
//! 3. Optionally fetches the `did.json.sig` companion (CBOR
//!    `COSE_Sign1` over canonical-JSON of the document, signed by
//!    the Site root Ed25519 key) for offline / cached verification.
//! 4. Parses the JSON, providing typed accessors for the seven
//!    admission-layer service-entry types.
//! 5. Caches resolved documents in an LRU with 24h nominal TTL,
//!    30d under Disaster Mode (matches `ADMISSION.md §5.2` X-Site
//!    TC cache rules).
//!
//! # Scope (1A.3 minimum)
//!
//! - DID Document fetch + parse + service-entry lookup.
//! - `did.json.sig` validation against a **caller-provided**
//!   `VerifyingKey`. The caller (verifier, 1A.5) is responsible for
//!   knowing which key to verify with — typically the cached Site
//!   root from a prior trusted chain.
//!
//! # Out of 1A.3 scope (deferred to later)
//!
//! - Auto-extracting the verification key from `verificationMethod`
//!   on a fresh fetch (chicken-and-egg: the `verificationMethod` is
//!   only trustworthy after the sig validates, and the sig is
//!   verified using that key). TLS provides authenticity for the
//!   initial fetch per ADMISSION.md §9; the sig is for offline /
//!   cached re-verification with a previously-pinned root key.
//! - Multibase / hybrid-pubkey parsing for `verificationMethod`. The
//!   field is preserved as opaque JSON; consumers parse as needed.
//! - HTTP mock-server integration tests. The reqwest-based
//!   `DidResolver::resolve` is exercised by the verifier e2e tests
//!   in 1A.5 (when we wire wiremock or similar for end-to-end
//!   scenarios). 1A.3 ships the parser + signature primitives with
//!   synthetic-byte unit tests.

pub mod document;
pub mod fetch;
pub mod signature;

pub use document::{DidDocument, DidParseError, ServiceEntry, VerificationMethod};
pub use fetch::{DidResolver, ResolvedDocument, ResolverError};
pub use signature::{verify_did_sig, DidSigError};
