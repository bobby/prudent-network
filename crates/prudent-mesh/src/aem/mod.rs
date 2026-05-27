//! Anti-entropy mesh (AEM) — reconciliation engine + DoS-resistance
//! per `MESH_ROUTING.md §6` (Phase 2D.0, ADR-0055).
//!
//! Phase 2D ships in seven sub-batches (per the 2D.0 plan):
//!
//! | Sub-batch | Scope | Status |
//! |-----------|-------|--------|
//! | **2D.0** | **Module scaffold + ADR-0055 architecture + reconciliation engine skeleton + transition wire types** | **Landed** |
//! | 2D.1 | PinSketch primary path via `minisketch-rs` | **Landed** |
//! | 2D.2 | `rbsr` crate scaffold + V1 codec + Storage trait + conformance vectors | **Landed** |
//! | **2D.3** | **Negentropy fallback integration + §6.2 transition handshake** | **Landed** |
//! | **2D.4** | **Schedule + backoff per §6.3** | **Landed** |
//! | **2D.5** | **Cuckoo-filter FPR demerit + DoS rate limits per §6.4** | **Landed** |
//! | **2D.6** | **1k-node madsim convergence + cuckoo-demerit gate + Phase 2D close-out (ADR-0056)** | **Landed** |
//!
//! # Module layout
//!
//! | Submodule | Role |
//! |-----------|------|
//! | [`cuckoo_filter`] | Reachability-advertisement cuckoo filter (§6.4) |
//! | [`engine`] | Pure `ReconciliationEngine` state machine |
//! | [`reconciler`] | `Reconciler` trait — the seam PinSketch + Negentropy fill |
//! | [`schedule`] | `PeerReconciliationState` + `SchedulePhase` |
//! | [`transition`] | Re-exports of `prudent_core::aem::pinsketch_failure` |
//! | [`error`] | `AemError` (wire-level) + `AemRejection` (protocol-level) |
//!
//! # Discipline
//!
//! - **L7** — `MAX_TRACKED_PEERS = 4096` engine-state cap;
//!   `MAX_RECENTLY_COMPLETED = 1024` LRU cap; per-wire-type
//!   `MAX_PINSKETCH_FAILURE_PAYLOAD` decode cap.
//! - **L11** — every silent-drop path is a discriminated variant
//!   ([`error::AemError`] for wire; [`error::AemRejection`] for
//!   protocol). Out-of-phase inputs are rejected, not absorbed.
//! - **L14** — [`reconciler::Reconciler`] trait + supporting types
//!   land day-one even though PinSketch (2D.1) + Negentropy (2D.3)
//!   impls follow. Trait shape stable across the phase.
//! - **L18** — pure state machine; deterministic given inputs.
//!   Tests under both tokio and madsim CI lanes.
//! - **L25** — [`transition::pinsketch_failure_signing_input`]
//!   uses the project-wide-pinned `prudent-mesh-aem-pinsketch-failure-v1`
//!   domain tag; pinned in
//!   `prudent_core::codec::domain_separated::tests::project_wide_tag_and_length_prefix_pin`.
//! - **L26** — engine takes `now_ms: u64` as explicit parameter;
//!   `jitter_ms` for expedited-cycle scheduling is caller-supplied.

pub mod cuckoo_filter;
pub mod engine;
pub mod error;
pub mod negentropy_reconciler;
pub mod pinsketch_reconciler;
pub mod reconciler;
pub mod schedule;
pub mod transition;
// `sim_runner` (the AemStubRunner test fixture) relocated to
// `prudent-mesh/tests/common/aem_stub_runner.rs` per ADR-0070
// Wave B.0 — removed from src/ to break the production-depends-on-sim
// layering inversion.

pub use cuckoo_filter::{CuckooFilter, CuckooInsertError, ENTRIES_PER_BUCKET, FINGERPRINT_BITS};
pub use engine::{
    AemInput, AemOutput, ReconciliationEngine, DEMERIT_ABSOLUTE_THRESHOLD, MAX_RECENTLY_COMPLETED,
    MAX_SIMULTANEOUS_SESSIONS, MAX_TRACKED_PEERS, SUSTAINED_DEMERIT_WINDOWS,
};
pub use error::{AemError, AemRejection, FrameKind, PhaseKind};
pub use negentropy_reconciler::{
    NegentropyFailureReason, NegentropyReconciler, MAX_INSERT_BATCH as MAX_NEGENTROPY_INSERT_BATCH,
};
pub use pinsketch_reconciler::{PinSketchReconciler, DEFAULT_PINSKETCH_BITS};
pub use reconciler::{Reconciler, ReconcilerStep};
pub use schedule::{
    PeerReconciliationState, SchedulePhase, BACKOFF_CASCADE_MS, BASELINE_INTERVAL_MS,
    BASELINE_JITTER_MAX_MS, MIN_RECONCILIATION_INTERVAL_MS,
};
pub use transition::{
    pinsketch_failure_signing_input, PinSketch, PinSketchDecodeError, PinSketchFailure,
    PinSketchFailureDecodeError, PinSketchFailureReason, MAX_PINSKETCH_BITS,
    MAX_PINSKETCH_FAILURE_PAYLOAD, MAX_PINSKETCH_PAYLOAD, MAX_PINSKETCH_SKETCH_BYTES,
    PINSKETCH_FAILURE_DOMAIN_TAG, PINSKETCH_FAILURE_PAYLOAD_LEN, PINSKETCH_FAILURE_TYPE_TAG,
    PINSKETCH_TYPE_TAG,
};
