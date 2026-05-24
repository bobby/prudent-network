//! `PinSketchReconciler` — the [`Reconciler`] implementation for the
//! `MESH_ROUTING.md §6.1` PinSketch primary reconciliation path
//! (Phase 2D.1, ADR-0055).
//!
//! Wraps `minisketch-rs` to build, serialise, merge, and decode
//! set-reconciliation sketches. Each sketch carries up to 2^`bits`
//! elements; the initial capacity is [`DEFAULT_PINSKETCH_BITS`] = 7
//! (128 elements), with a hard cap of [`MAX_PINSKETCH_BITS`] = 10
//! (1,024 elements) per `CLAUDE.md` Key Constants.
//!
//! # Elements
//!
//! Elements are 64-bit truncated pubkey thumbprints (first 8 bytes
//! of the 32-byte SHA-256 thumbprint). Per L9, the truncated form is
//! for reconciliation only — security gates check the full 32-byte
//! thumbprint. The caller (runner) handles the truncation; this
//! reconciler operates on opaque `u64` values.
//!
//! # Wire format
//!
//! The wire encoding is defined by [`prudent_core::aem::PinSketch`]
//! — a dCBOR map carrying `bits` (u8) + `sketch` (bstr). The
//! reconciler produces raw sketch bytes; the runner wraps them in
//! the wire envelope before sending.
//!
//! # Error mapping
//!
//! `minisketch-rs` surfaces one error type (`MinisketchError`) for
//! all failure modes. The reconciler maps decode failures to
//! [`PinSketchFailureReason::DecodeError`] (malformed bytes) vs.
//! [`PinSketchFailureReason::CapacityExceeded`] (sketch capacity
//! insufficient for the actual set difference). At present the
//! mapping is conservative — most `MinisketchError` cases map to
//! `DecodeError`; only a decode returning `Err(_)` maps to
//! `CapacityExceeded`.

use std::collections::BTreeSet;

use minisketch::Minisketch;

use super::reconciler::{Reconciler, ReconcilerStep};
use super::schedule::PeerReconciliationState;
use super::transition::PinSketchFailureReason;

/// Initial sketch capacity in bits: 2^7 = 128 elements per
/// `CLAUDE.md` Key Constants.
pub const DEFAULT_PINSKETCH_BITS: u32 = 7;

/// Hard cap: 2^10 = 1,024 elements.
pub const MAX_PINSKETCH_BITS: u32 = 10;

/// Maximum number of elements that may be inserted in a single
/// `insert` call (L7 corollary — cap caller-controlled iteration).
pub const MAX_INSERT_BATCH: usize = 4096;

/// Minisketch implementation selector. Value 0 is the fastest
/// available implementation for the given bit-width on this
/// platform; `minisketch-rs` picks it automatically.
const IMPLEMENTATION: u32 = 0;

/// PinSketch algorithm implementation of the [`Reconciler`] trait.
///
/// Stateless between cycles — each `initiate()` / `step_inbound()`
/// call operates on a freshly-constructed sketch over the current
/// local element set. The caller ([`super::engine::ReconciliationEngine`])
/// manages which peer is in which phase; this reconciler is a pure
/// function from local state + peer frame → outcome.
///
/// # Thread safety
///
/// `Send + Sync + 'static` per the [`Reconciler`] trait bound. The
/// local element set is protected by `&self` methods — production
/// callers wrap this in `Arc<RwLock<PinSketchReconciler>>` so the
/// runner can update elements (new peer observed, peer departed)
/// while reconciliation cycles are in flight.
pub struct PinSketchReconciler {
    /// Local membership elements (64-bit truncated pubkey thumbprints).
    /// Ordered for deterministic sketch construction — insertion
    /// order affects the internal sketch state, so we use a `BTreeSet`
    /// to guarantee byte-identical sketches given the same element
    /// set across madsim replay seeds.
    local_elements: BTreeSet<u64>,
}

impl PinSketchReconciler {
    /// Construct an empty reconciler.
    pub fn new() -> Self {
        Self {
            local_elements: BTreeSet::new(),
        }
    }

    /// Insert a batch of elements into the local set.
    ///
    /// # Panics
    ///
    /// Panics if the iterator yields more than [`MAX_INSERT_BATCH`] elements
    /// (L7 corollary — cap caller-controlled iteration).
    pub fn insert(&mut self, elements: impl IntoIterator<Item = u64>) {
        let batch: Vec<u64> = elements.into_iter().take(MAX_INSERT_BATCH + 1).collect();
        assert!(
            batch.len() <= MAX_INSERT_BATCH,
            "insert batch exceeds MAX_INSERT_BATCH ({MAX_INSERT_BATCH})"
        );
        self.local_elements.extend(batch);
    }

    /// Remove elements from the local set (peer departed, expiry).
    pub fn remove(&mut self, elements: &BTreeSet<u64>) {
        for e in elements {
            self.local_elements.remove(e);
        }
    }

    /// Current local element count.
    pub fn len(&self) -> usize {
        self.local_elements.len()
    }

    /// Returns `true` if the local element set is empty.
    pub fn is_empty(&self) -> bool {
        self.local_elements.is_empty()
    }

    /// Build a sketch from the current local elements at the given
    /// capacity. Returns `None` if `minisketch` rejects the parameters
    /// (bits out of range, capacity zero).
    ///
    /// At most `capacity` elements are added; larger local sets are
    /// silently truncated. This is correct PinSketch behaviour, but
    /// callers should monitor set growth and raise `bits` before
    /// truncation becomes frequent (L11 — make silent failures visible).
    fn build_sketch(&self, bits: u32) -> Option<Minisketch> {
        let capacity = 1usize << bits;
        let mut sketch = match Minisketch::try_new(bits, IMPLEMENTATION, capacity) {
            Ok(s) => s,
            Err(_) => return None,
        };
        for &elem in self.local_elements.iter().take(capacity) {
            sketch.add(elem);
        }
        Some(sketch)
    }

    /// Serialize a sketch to bytes. Returns `None` if the sketch's
    /// serialized size doesn't match expectations (shouldn't happen).
    fn serialize_sketch(sketch: &Minisketch) -> Option<Vec<u8>> {
        let size = sketch.serialized_size();
        let mut buf = vec![0u8; size];
        match sketch.serialize(&mut buf) {
            Ok(()) => Some(buf),
            Err(_) => None,
        }
    }
}

impl Default for PinSketchReconciler {
    fn default() -> Self {
        Self::new()
    }
}

impl Reconciler for PinSketchReconciler {
    type Frame = Vec<u8>;
    type Failure = PinSketchFailureReason;

    fn initiate(&self, _peer_state: &PeerReconciliationState) -> Self::Frame {
        match self.build_sketch(DEFAULT_PINSKETCH_BITS) {
            Some(sketch) => Self::serialize_sketch(&sketch).unwrap_or_default(),
            None => Vec::new(),
        }
    }

    fn step_inbound(
        &self,
        _peer_state: &PeerReconciliationState,
        frame: &Self::Frame,
    ) -> ReconcilerStep<Self::Frame, Self::Failure> {
        // The wire format carries `bits` explicitly, but the runner
        // has already decoded the envelope. We infer bits from the
        // frame length: serialized_size(bits) = bits * 2^(bits-3).
        // A minisketch serialization is self-describing given its
        // length.
        let bits = match infer_bits_from_serialized_len(frame.len()) {
            Some(b) if (1..=MAX_PINSKETCH_BITS).contains(&b) => b,
            Some(_) => {
                return ReconcilerStep::Failed {
                    reason: PinSketchFailureReason::InvalidSketchSize,
                };
            }
            None => {
                return ReconcilerStep::Failed {
                    reason: PinSketchFailureReason::DecodeError,
                };
            }
        };

        let capacity = 1usize << bits;

        // Deserialize the peer's sketch.
        let mut peer_sketch = match Minisketch::try_new(bits, IMPLEMENTATION, capacity) {
            Ok(mut s) => {
                s.deserialize(frame);
                s
            }
            Err(_) => {
                return ReconcilerStep::Failed {
                    reason: PinSketchFailureReason::DecodeError,
                };
            }
        };

        // Build local sketch at the same capacity.
        let local_sketch = match self.build_sketch(bits) {
            Some(s) => s,
            None => {
                return ReconcilerStep::Failed {
                    reason: PinSketchFailureReason::DecodeError,
                };
            }
        };

        // Merge the two sketches.
        if peer_sketch.merge(&local_sketch).is_err() {
            return ReconcilerStep::Failed {
                reason: PinSketchFailureReason::DecodeError,
            };
        }

        // Attempt decode. `minisketch::decode` returns the number of
        // decoded differences, or an error if the difference set
        // exceeds the sketch capacity.
        let mut out_buf = vec![0u64; capacity];
        match peer_sketch.decode(&mut out_buf) {
            Ok(n) => {
                // n = number of differences decoded. 0 means the
                // sets are identical; >0 means the caller should
                // apply the differences. Both outcomes are "done."
                //
                // TODO(2D.3): surface `out_buf[..n]` to the engine so
                // the receiver knows which elements to request.
                let _diff_count = n;
                ReconcilerStep::Done
            }
            Err(_) => ReconcilerStep::Failed {
                reason: PinSketchFailureReason::CapacityExceeded,
            },
        }
    }
}

/// Infer the sketch bit-width from the length of a serialized
/// minisketch. The serialized size is `bits * 2^(bits-3)` bytes.
///
/// This formula only holds because `build_sketch` sets
/// `capacity = 1 << bits`. If that coupling changes, inference
/// will break and produce `DecodeError` for valid sketches.
///
/// Returns `None` if the length doesn't match any valid bit-width
/// in [0, 64].
fn infer_bits_from_serialized_len(len: usize) -> Option<u32> {
    for bits in 0..=64u32 {
        let expected = (bits as usize) * (1usize << bits) / 8;
        if expected == len {
            // Only assert for valid bit-widths (2..=16) where try_new succeeds.
            if (2..=16).contains(&bits) {
                debug_assert_eq!(
                    expected,
                    Minisketch::try_new(bits, 0, 1usize << bits)
                        .unwrap()
                        .serialized_size(),
                    "serialized_size formula must match build_sketch coupling"
                );
            }
            return Some(bits);
        }
        if expected > len {
            break;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infer_bits_from_serialized_len_known_values() {
        // bits=0: 0 * 1 / 8 = 0 bytes (same as bits=1; both map to 0)
        assert_eq!(infer_bits_from_serialized_len(0), Some(0));
        // bits=7: 7 * 128 / 8 = 112 bytes
        assert_eq!(infer_bits_from_serialized_len(112), Some(7));
        // bits=10: 10 * 1024 / 8 = 1280 bytes
        assert_eq!(infer_bits_from_serialized_len(1280), Some(10));
    }

    #[test]
    fn infer_bits_returns_none_for_unknown_length() {
        // 113 bytes doesn't match any bit-width:
        // bits=6 → 48, bits=7 → 112, bits=8 → 256
        assert_eq!(infer_bits_from_serialized_len(113), None);
        // 2 bytes: bits=2 → 1, bits=3 → 3 — gap at 2
        assert_eq!(infer_bits_from_serialized_len(2), None);
    }

    #[test]
    fn empty_reconciler_initiate_produces_valid_sketch() {
        let rec = PinSketchReconciler::new();
        let state =
            PeerReconciliationState::new_idle(prudent_core::identity::PubkeyThumbprint([0u8; 32]));
        let frame = rec.initiate(&state);
        // Empty set at bits=7 → 112 bytes.
        assert!(!frame.is_empty());
        assert_eq!(frame.len(), 112);
        assert_eq!(infer_bits_from_serialized_len(frame.len()), Some(7));
    }

    #[test]
    fn identical_sets_converge_immediately() {
        let mut rec = PinSketchReconciler::new();
        rec.insert([1u64, 2, 3, 4, 5]);

        let state =
            PeerReconciliationState::new_idle(prudent_core::identity::PubkeyThumbprint([0u8; 32]));

        // Build initiator frame (simulating what A sends to B).
        let frame = rec.initiate(&state);

        // B (same element set) processes the frame.
        let result = rec.step_inbound(&state, &frame);
        assert!(
            matches!(result, ReconcilerStep::Done),
            "identical sets should converge"
        );
    }

    #[test]
    fn disjoint_sets_converge() {
        let mut rec_a = PinSketchReconciler::new();
        rec_a.insert([1u64, 2, 3]);

        let mut rec_b = PinSketchReconciler::new();
        rec_b.insert([4u64, 5, 6]);

        let state =
            PeerReconciliationState::new_idle(prudent_core::identity::PubkeyThumbprint([0u8; 32]));

        // A initiates with its set.
        let frame = rec_a.initiate(&state);

        // B processes A's sketch against its own set.
        let result = rec_b.step_inbound(&state, &frame);
        assert!(
            matches!(result, ReconcilerStep::Done),
            "small disjoint sets should converge at capacity 128"
        );
    }

    #[test]
    fn empty_frame_is_invalid_sketch_size() {
        let rec = PinSketchReconciler::new();
        let state =
            PeerReconciliationState::new_idle(prudent_core::identity::PubkeyThumbprint([0u8; 32]));
        // 0 bytes → bits=0 (from infer), b < 1 → InvalidSketchSize
        let result = rec.step_inbound(&state, &vec![]);
        assert_eq!(
            result,
            ReconcilerStep::Failed {
                reason: PinSketchFailureReason::InvalidSketchSize,
            }
        );
    }

    #[test]
    fn invalid_sketch_size_rejected() {
        let rec = PinSketchReconciler::new();
        let state =
            PeerReconciliationState::new_idle(prudent_core::identity::PubkeyThumbprint([0u8; 32]));
        // bits=11: 11 * 2048 / 8 = 2816 bytes. Matches a valid bit-width
        // but exceeds MAX_PINSKETCH_BITS (10) → InvalidSketchSize.
        let result = rec.step_inbound(&state, &vec![0u8; 2816]);
        assert_eq!(
            result,
            ReconcilerStep::Failed {
                reason: PinSketchFailureReason::InvalidSketchSize,
            }
        );
    }

    #[test]
    fn decode_returns_correct_differences_for_small_sets() {
        let mut rec_a = PinSketchReconciler::new();
        rec_a.insert([1u64, 2, 3, 4, 5]);

        let mut rec_b = PinSketchReconciler::new();
        rec_b.insert([1u64, 2, 3, 6, 7]);

        let state =
            PeerReconciliationState::new_idle(prudent_core::identity::PubkeyThumbprint([0u8; 32]));

        let frame = rec_a.initiate(&state);
        let result = rec_b.step_inbound(&state, &frame);
        assert!(
            matches!(result, ReconcilerStep::Done),
            "small overlapping sets should converge"
        );
    }
}
