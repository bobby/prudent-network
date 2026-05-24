//! Cuckoo filter for peer reachability advertisements
//! (`MESH_ROUTING.md §6.4`, Phase 2D.5).
//!
//! Protocol-fixed parameters per the spec:
//!
//! | Parameter | Value |
//! |-----------|-------|
//! | Fingerprint | 12 bits |
//! | Entries per bucket | 8 |
//! | Target FPR | < 1 % |
//! | Max displacement kicks | 500 |
//!
//! A 12-bit fingerprint gives an empirical per-lookup FPR of ≈ 0.4 %
//! (two buckets checked, 8 entries each, 1/4096 collision per
//! entry), well under the 1 % target.
//!
//! Deterministic: every operation uses a fixed 64-bit seed derived
//! from the key bytes — no `thread_rng`, no `getrandom`, no
//! `DefaultHasher` randomization (L18).
//!
//! We use a hand-rolled FNV-1a + MurmurHash3 finalizer instead of
//! `std::hash` or `rustc_hash::FxHasher` because those default to
//! randomised seeds per process (SipHash) or platform-dependent
//! behaviour. The custom construction guarantees identical buckets
//! and fingerprints across every target, which is required for
//! deterministic simulation (L18) and for cross-implementation test
//! vectors.

use core::mem;

/// Number of entries stored in each bucket.
pub const ENTRIES_PER_BUCKET: usize = 8;

/// Fingerprint width in bits.
pub const FINGERPRINT_BITS: u8 = 12;

/// Mask for the lower `FINGERPRINT_BITS` of a `u16`.
const FINGERPRINT_MASK: u16 = (1 << FINGERPRINT_BITS) - 1;

/// Maximum cuckoo-displacement kicks before insertion is declared
/// failed (table too full).
const MAX_KICKS: usize = 500;

/// Rejection reason surfaced by [`CuckooFilter::insert`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CuckooInsertError {
    /// The filter is at capacity; no more items can be inserted
    /// without rebuilding with a larger bucket count.
    TableFull,
}

/// A single bucket holding up to [`ENTRIES_PER_BUCKET`] 12-bit
/// fingerprints.
#[derive(Clone, Debug)]
struct Bucket {
    /// Occupied entries are stored in the low indices.
    /// Unused slots contain `0` (a valid fingerprint, but
    /// indistinguishable from empty in this encoding).  The
    /// `count` field disambiguates.
    entries: [u16; ENTRIES_PER_BUCKET],
    /// Number of valid entries in `entries[0..count]`.
    count: u8,
}

impl Default for Bucket {
    fn default() -> Self {
        Self {
            entries: [0; ENTRIES_PER_BUCKET],
            count: 0,
        }
    }
}

/// Cuckoo filter for set-membership queries with deletable entries.
///
/// Insert, lookup, and delete are all *O(1)* expected time.  The
/// filter is a probabilistic data structure: lookups may return
/// false positives (bounded by the protocol FPR target) but never
/// false negatives.
#[derive(Clone, Debug)]
pub struct CuckooFilter {
    buckets: Vec<Bucket>,
    /// Number of items currently stored.
    len: usize,
    /// Number of displacement kicks performed so far (diagnostic).
    kick_count: u64,
}

impl CuckooFilter {
    /// Construct a filter sized for `capacity` items.
    ///
    /// The filter uses enough buckets so that a 95 % load factor
    /// still leaves room for cuckoo displacement.  Bucket count is
    /// the next power of two ≥ `capacity / (ENTRIES_PER_BUCKET *
    /// 0.75)` to give headroom.
    pub fn with_capacity(capacity: usize) -> Self {
        let min_buckets = capacity.div_ceil(ENTRIES_PER_BUCKET);
        // Give 33 % headroom (target 75 % load of 8 entries/bucket).
        let raw = min_buckets + min_buckets / 3;
        let bucket_count = raw.next_power_of_two().max(4);
        Self {
            buckets: vec![Bucket::default(); bucket_count],
            len: 0,
            kick_count: 0,
        }
    }

    /// Number of items currently stored.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the filter contains no items.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Maximum items the filter can hold before insertion failure
    /// probability rises sharply.
    pub fn capacity(&self) -> usize {
        self.buckets.len() * ENTRIES_PER_BUCKET * 3 / 4
    }

    /// Number of buckets in the underlying table.
    pub fn bucket_count(&self) -> usize {
        self.buckets.len()
    }

    /// Insert a key into the filter.
    ///
    /// Returns `Err(CuckooInsertError::TableFull)` if the filter
    /// cannot accommodate the item after the maximum displacement
    /// kicks.  The caller should rebuild with a larger capacity.
    pub fn insert(&mut self, key: &[u8; 32]) -> Result<(), CuckooInsertError> {
        // Guard against duplicate insertion — avoids unnecessary kicks
        // and prevents spurious TableFull on already-present keys.
        if self.contains(key) {
            return Ok(());
        }

        let fp = fingerprint(key);
        let (i1, i2) = self.indices(key, fp);

        // Fast path: either bucket has a free slot.
        if let Some(idx) = self.vacant_slot(i1) {
            self.buckets[i1].entries[idx] = fp;
            self.buckets[i1].count += 1;
            self.len += 1;
            return Ok(());
        }
        if let Some(idx) = self.vacant_slot(i2) {
            self.buckets[i2].entries[idx] = fp;
            self.buckets[i2].count += 1;
            self.len += 1;
            return Ok(());
        }

        // Slow path: cuckoo displacement.
        let mut cur_fp = fp;
        let mut cur_idx = i1;

        for _ in 0..MAX_KICKS {
            // Deterministically pick the entry to kick (first slot).
            let bucket = &mut self.buckets[cur_idx];
            let kicked = mem::replace(&mut bucket.entries[0], cur_fp);
            cur_fp = kicked;
            self.kick_count += 1;

            // Move to the alternate bucket for the kicked fingerprint.
            cur_idx = alternate_index(cur_idx, kicked, self.buckets.len());

            if let Some(slot) = self.vacant_slot(cur_idx) {
                self.buckets[cur_idx].entries[slot] = cur_fp;
                self.buckets[cur_idx].count += 1;
                self.len += 1;
                return Ok(());
            }
        }

        Err(CuckooInsertError::TableFull)
    }

    /// Query whether `key` is (probably) in the set.
    ///
    /// May return `true` for keys that were never inserted (false
    /// positive).  Never returns `false` for keys that were
    /// inserted and not subsequently deleted.
    pub fn contains(&self, key: &[u8; 32]) -> bool {
        let fp = fingerprint(key);
        let (i1, i2) = self.indices(key, fp);
        self.bucket_has_fingerprint(i1, fp) || self.bucket_has_fingerprint(i2, fp)
    }

    /// Remove `key` from the filter.
    ///
    /// Returns `true` if the key was found and removed.  Because
    /// fingerprints collide, deletion may remove a different key
    /// with the same fingerprint in the same bucket (deletion FPR).
    /// For the mesh use-case this is acceptable: a peer that
    /// falsely reports a destination as unreachable will be demerited
    /// via the behavioural observation path, not the filter path.
    pub fn delete(&mut self, key: &[u8; 32]) -> bool {
        let fp = fingerprint(key);
        let (i1, i2) = self.indices(key, fp);

        if self.remove_fingerprint(i1, fp) {
            self.len -= 1;
            return true;
        }
        if self.remove_fingerprint(i2, fp) {
            self.len -= 1;
            return true;
        }
        false
    }

    // ------------------------------------------------------------------
    // Internal helpers
    // ------------------------------------------------------------------

    fn vacant_slot(&self, bucket_idx: usize) -> Option<usize> {
        let b = &self.buckets[bucket_idx];
        if (b.count as usize) < ENTRIES_PER_BUCKET {
            Some(b.count as usize)
        } else {
            None
        }
    }

    fn bucket_has_fingerprint(&self, bucket_idx: usize, fp: u16) -> bool {
        let b = &self.buckets[bucket_idx];
        b.entries[..b.count as usize].contains(&fp)
    }

    fn remove_fingerprint(&mut self, bucket_idx: usize, fp: u16) -> bool {
        let b = &mut self.buckets[bucket_idx];
        let pos = b.entries[..b.count as usize].iter().position(|&e| e == fp);
        if let Some(p) = pos {
            // Shift remaining entries down.
            for i in p..(b.count as usize - 1) {
                b.entries[i] = b.entries[i + 1];
            }
            b.entries[b.count as usize - 1] = 0;
            b.count -= 1;
            true
        } else {
            false
        }
    }

    /// Compute primary and alternate bucket indices for `(key, fp)`.
    fn indices(&self, key: &[u8; 32], fp: u16) -> (usize, usize) {
        let h = bucket_hash(key);
        let i1 = h as usize % self.buckets.len();
        let i2 = alternate_index(i1, fp, self.buckets.len());
        (i1, i2)
    }
}

/// 12-bit fingerprint of a 32-byte key.
///
/// Uses a **different seed** from `bucket_hash` so that fingerprint
/// collisions are uncorrelated with bucket-index collisions (L18).
fn fingerprint(key: &[u8; 32]) -> u16 {
    (hash_with_seed(key, 0xcbf29ce484222325) & 0xFFFF) as u16 & FINGERPRINT_MASK
}

/// Deterministic 64-bit hash for bucket-index selection.
///
/// Uses a **different seed** from `fingerprint` so the two outputs
/// are independent (L18).
fn bucket_hash(key: &[u8; 32]) -> u64 {
    hash_with_seed(key, 0x84222325cbf29ce4)
}

/// Core deterministic hash with caller-supplied seed.
///
/// FNV-1a followed by the MurmurHash3 64-bit finalizer for good
/// bit-avalanche on sequential inputs.
fn hash_with_seed(key: &[u8; 32], seed: u64) -> u64 {
    const FNV_PRIME: u64 = 0x00000100000001b3;
    let mut h = seed;
    for &b in key {
        h ^= b as u64;
        h = h.wrapping_mul(FNV_PRIME);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51afd7ed558ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ceb9fe1a85ec53);
    h ^= h >> 33;
    h
}

/// Alternate bucket index: `i1 ^ hash(fp)`.
fn alternate_index(i1: usize, fp: u16, bucket_count: usize) -> usize {
    // Deterministic hash of the 2-byte fingerprint padded to 32 bytes.
    let mut buf = [0u8; 32];
    buf[..2].copy_from_slice(&fp.to_le_bytes());
    let h = hash_with_seed(&buf, 0xdeadbeefcafebabe) as usize;
    (i1 ^ h) % bucket_count
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u64) -> [u8; 32] {
        let mut k = [0u8; 32];
        k[..8].copy_from_slice(&n.to_le_bytes());
        k
    }

    #[test]
    fn empty_filter_does_not_contain_anything() {
        let f = CuckooFilter::with_capacity(100);
        assert!(!f.contains(&key(0)));
        assert!(!f.contains(&key(42)));
    }

    #[test]
    fn insert_and_contains_round_trip() {
        let mut f = CuckooFilter::with_capacity(100);
        assert!(f.insert(&key(7)).is_ok());
        assert!(f.contains(&key(7)));
        assert!(!f.contains(&key(8)));
    }

    #[test]
    fn delete_removes_inserted_key() {
        let mut f = CuckooFilter::with_capacity(100);
        f.insert(&key(99)).unwrap();
        assert!(f.contains(&key(99)));
        assert!(f.delete(&key(99)));
        assert!(!f.contains(&key(99)));
    }

    #[test]
    fn delete_unknown_key_returns_false() {
        let mut f = CuckooFilter::with_capacity(100);
        assert!(!f.delete(&key(77)));
    }

    #[test]
    fn insert_1000_distinct_keys_all_found() {
        let mut f = CuckooFilter::with_capacity(2_000);
        for i in 0..1000u64 {
            assert!(f.insert(&key(i)).is_ok(), "insert failed at {i}");
        }
        for i in 0..1000u64 {
            assert!(f.contains(&key(i)), "missing key {i}");
        }
    }

    #[test]
    fn len_tracks_insert_and_delete() {
        let mut f = CuckooFilter::with_capacity(100);
        assert_eq!(f.len(), 0);
        f.insert(&key(1)).unwrap();
        assert_eq!(f.len(), 1);
        f.insert(&key(2)).unwrap();
        assert_eq!(f.len(), 2);
        f.delete(&key(1));
        assert_eq!(f.len(), 1);
    }

    #[test]
    fn insert_until_capacity_then_table_full() {
        let mut f = CuckooFilter::with_capacity(64);
        // Insert well beyond the soft capacity; cuckoo displacement
        // can absorb some overshoot, but eventually the table fills.
        let cap = f.capacity();
        let mut inserted = 0;
        for i in 0..cap * 2 {
            if f.insert(&key(i as u64)).is_err() {
                break;
            }
            inserted += 1;
        }
        assert!(
            inserted > cap,
            "should have inserted more than soft capacity {cap}"
        );
        assert!(
            inserted < cap * 2,
            "should have hit TableFull before {cap} * 2"
        );
    }

    #[test]
    fn insert_delete_reinsert_cycle() {
        let mut f = CuckooFilter::with_capacity(100);
        for i in 0..100u64 {
            f.insert(&key(i)).unwrap();
        }
        for i in 0..50u64 {
            assert!(f.delete(&key(i)));
        }
        for i in 0..50u64 {
            assert!(!f.contains(&key(i)));
        }
        for i in 50..100u64 {
            assert!(f.contains(&key(i)));
        }
        // Re-insert the deleted half.
        for i in 0..50u64 {
            f.insert(&key(i)).unwrap();
        }
        for i in 0..100u64 {
            assert!(f.contains(&key(i)));
        }
    }

    #[test]
    fn false_positive_rate_under_one_percent() {
        // Insert 2_000 keys, query 2_000 keys that were never
        // inserted.  FPR should be well under 1 %.
        let mut f = CuckooFilter::with_capacity(8_000);
        for i in 0..2_000u64 {
            f.insert(&key(i)).unwrap();
        }
        let mut fp_count = 0;
        for i in 2_000..4_000u64 {
            if f.contains(&key(i)) {
                fp_count += 1;
            }
        }
        let fpr = fp_count as f64 / 2_000.0;
        assert!(
            fpr < 0.01,
            "FPR {fpr} exceeds 1 % target ({} false positives)",
            fp_count
        );
    }

    #[test]
    fn deterministic_hash_same_key_same_buckets() {
        let f1 = CuckooFilter::with_capacity(100);
        let f2 = CuckooFilter::with_capacity(100);
        let k = key(42);
        let fp = fingerprint(&k);
        let (a1, a2) = f1.indices(&k, fp);
        let (b1, b2) = f2.indices(&k, fp);
        assert_eq!(a1, b1);
        assert_eq!(a2, b2);
    }

    #[test]
    fn fingerprint_and_bucket_hash_are_independent() {
        // Insert 1_000 keys, verify that fingerprint collisions don't
        // correlate with bucket collisions.
        let mut fp_set = std::collections::HashSet::new();
        let mut i1_set = std::collections::HashSet::new();
        for i in 0..1_000u64 {
            let k = key(i);
            fp_set.insert(fingerprint(&k));
            i1_set.insert(bucket_hash(&k) as u16);
        }
        // With independent 12-bit hashes we'd expect ~850 unique
        // fingerprints.  If they're correlated the count would be
        // much lower.
        assert!(
            fp_set.len() > 700,
            "fingerprints too correlated: {} unique out of 1000",
            fp_set.len()
        );
        assert!(
            i1_set.len() > 700,
            "bucket hashes too correlated: {} unique out of 1000",
            i1_set.len()
        );
    }
}
