//! Re-export of the workspace-wide [`Clock`] abstraction. The trait +
//! [`FixedClock`] + [`SystemClock`] live in
//! [`prudent_core::clock`] as of Phase 2B.1 (ADR-0042
//! §"Implementation notes") so the mesh-side runtime can consume the
//! same trait without depending on `prudent-admission` (admission is
//! control plane; mesh is data plane; data plane must not depend on
//! control plane).
//!
//! Existing call sites under `prudent_admission::agents::common::clock`
//! continue to resolve via this re-export — the move is a refactor,
//! not a breaking API change.

pub use prudent_core::clock::{Clock, FixedClock, SystemClock};
