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
//!
//! Phase 1D adds federation issuance:
//!
//! - [`x_site_tc`] — Cross-Site Trust Credential issuance per
//!   `ADMISSION.md §5.1`. **Phase 1D.1 / ADR-0031.**
//! - [`federation_group`] — Federation Group Credential issuance per
//!   `ADMISSION.md §5.2`. **Phase 1D.2 / ADR-0032.**

pub mod capability_delta;
pub mod federation_group;
pub mod offline_offer;
pub mod oid4vci;
pub mod rac;
pub mod x_site_tc;

pub mod status_mutation;
