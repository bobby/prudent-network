//! Admission-layer issuer surface.
//!
//! Three issuance flows ship across Phase 1B:
//!
//! - [`rac`] — Re-Affirmation Credential challenge-response server
//!   (3-message flow per `ADMISSION.md §7`). **Phase 1B.1 / ADR-0018.**
//! - [`oid4vci`] — OID4VCI Pre-Authorized Code Flow issuance per
//!   `ADMISSION.md §6.1`. **Phase 1B.2 / ADR-0019.**
//! - [`offline_offer`] — QR-bound offline credential offer per
//!   `ADMISSION.md §6.2`. **Phase 1B.3 / ADR-0020.**

pub mod offline_offer;
pub mod oid4vci;
pub mod rac;
