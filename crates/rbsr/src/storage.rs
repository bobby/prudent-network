use crate::{Bound, Error, Fingerprint, Item};

/// Storage backend for the reconciler.
///
/// Implementors guarantee sorted iteration by `(timestamp, id)`.
pub trait Storage {
    /// Number of items in storage.
    fn size(&self) -> usize;

    /// Get the item at index `idx` (0-based, sorted order).
    fn get_item(&self, idx: usize) -> Item;

    /// Iterate items in `[begin, end)`.
    ///
    /// The callback receives each item and its index; returning `false`
    /// stops iteration early.
    fn iterate(&self, begin: usize, end: usize, cb: &mut dyn FnMut(Item, usize) -> bool);

    /// Find the first index ≥ `bound` in `[begin, end)`.
    fn find_lower_bound(&self, begin: usize, end: usize, bound: &Bound) -> usize;

    /// Compute the fingerprint of items in `[begin, end)`.
    fn fingerprint(&self, begin: usize, end: usize) -> Fingerprint;
}

/// In-memory [`Storage`] backed by a `Vec<Item>`.
///
/// Items are collected unsorted via [`VecStorage::insert`], then
/// [`VecStorage::seal`] sorts and deduplicates them before use.
#[derive(Clone, Debug, Default)]
pub struct VecStorage {
    items: alloc::vec::Vec<Item>,
    sealed: bool,
}

impl VecStorage {
    /// Create an empty storage.
    pub fn new() -> Self {
        Self {
            items: alloc::vec::Vec::new(),
            sealed: false,
        }
    }

    /// Insert an item.
    ///
    /// # Panics
    ///
    /// Panics if called after [`seal`](Self::seal).
    pub fn insert(&mut self, item: Item) -> Result<(), Error> {
        assert!(!self.sealed, "cannot insert after seal");
        self.items.push(item);
        Ok(())
    }

    /// Sort and deduplicate items.
    ///
    /// Must be called before the storage is used by a [`Reconciler`](crate::Reconciler).
    pub fn seal(&mut self) {
        self.items
            .sort_unstable_by(|a, b| a.timestamp.cmp(&b.timestamp).then_with(|| a.id.cmp(&b.id)));
        self.items
            .dedup_by(|a, b| a.timestamp == b.timestamp && a.id == b.id);
        self.sealed = true;
    }
}

impl Storage for VecStorage {
    fn size(&self) -> usize {
        self.items.len()
    }

    fn get_item(&self, idx: usize) -> Item {
        self.items[idx]
    }

    fn iterate(&self, begin: usize, end: usize, cb: &mut dyn FnMut(Item, usize) -> bool) {
        for (i, item) in self.items[begin..end].iter().enumerate() {
            if !cb(*item, begin + i) {
                break;
            }
        }
    }

    fn find_lower_bound(&self, begin: usize, end: usize, bound: &Bound) -> usize {
        let mut left = begin;
        let mut right = end;
        while left < right {
            let mid = (left + right) / 2;
            let item = self.items[mid];
            if item.timestamp < bound.timestamp
                || (item.timestamp == bound.timestamp
                    && item.id.as_slice() < bound.id_prefix.as_slice())
            {
                left = mid + 1;
            } else {
                right = mid;
            }
        }
        left
    }

    fn fingerprint(&self, begin: usize, end: usize) -> Fingerprint {
        Fingerprint::of_items(&self.items[begin..end])
    }
}
