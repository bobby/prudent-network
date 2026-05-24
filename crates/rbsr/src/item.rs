/// 32-byte record identifier.
pub type Id = [u8; 32];

/// A record: ordering key plus identifier.
///
/// Items are ordered primarily by `timestamp`, secondarily by `id`.
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct Item {
    /// Monotonic ordering key (typically a UNIX timestamp).
    pub timestamp: u64,
    /// Unique 32-byte identifier.
    pub id: Id,
}

impl Item {
    /// Construct a new item.
    pub fn new(timestamp: u64, id: Id) -> Self {
        Self { timestamp, id }
    }
}
