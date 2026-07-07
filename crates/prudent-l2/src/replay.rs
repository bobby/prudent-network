//! Per-(sender, epoch) anti-replay sliding window (`PROTOCOLS.md §9.4`).
//!
//! A 1024-frame sliding bitmap over the 64-bit frame counter —
//! standard AEAD-over-lossy-transport practice, widened from §3.4's
//! 64-frame window because prudent-l2 rides a reordering multi-hop RF
//! multicast substrate (documented deviation, `PROTOCOLS.md §9.4`). A
//! replayed or too-old counter is rejected; the caller counts the drop
//! (L11/L28).

/// Window width in frames.
pub const REPLAY_WINDOW: u64 = 1024;

const WORDS: usize = (REPLAY_WINDOW / 64) as usize;

/// A sliding-window replay filter for one (sender, epoch) stream.
#[derive(Clone, Debug)]
pub struct ReplayWindow {
    /// Highest counter accepted so far (the right edge of the window).
    highest: u64,
    /// Bitmap of the last [`REPLAY_WINDOW`] counters; bit `i` set means
    /// `highest - i` has been seen.
    bitmap: [u64; WORDS],
    /// Whether any frame has been accepted yet.
    seen_any: bool,
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow {
    pub fn new() -> Self {
        Self {
            highest: 0,
            bitmap: [0; WORDS],
            seen_any: false,
        }
    }

    /// Check + record `counter`. Returns `true` if the frame is fresh
    /// (accept), `false` if it is a replay or falls before the window
    /// (drop). Idempotent for a given `counter` within one window: the
    /// first sighting returns `true`, subsequent sightings `false`.
    ///
    /// **Ordering (load-bearing):** call this only *after* the frame has
    /// AEAD-authenticated. This method mutates the window (marks the
    /// counter seen), so invoking it on an unauthenticated frame lets a
    /// forgery burn a counter slot and drop the genuine frame that
    /// follows. Use [`crate::recv::open_and_accept`], which enforces the
    /// authenticate-then-record order.
    pub fn check_and_set(&mut self, counter: u64) -> bool {
        if !self.seen_any {
            self.seen_any = true;
            self.highest = counter;
            self.set_bit(0);
            return true;
        }
        if counter > self.highest {
            // Advance the window; shift the bitmap right by the delta.
            let shift = counter - self.highest;
            self.shift(shift);
            self.highest = counter;
            self.set_bit(0);
            return true;
        }
        let back = self.highest - counter;
        if back >= REPLAY_WINDOW {
            return false; // too old — before the window
        }
        if self.get_bit(back) {
            return false; // replay
        }
        self.set_bit(back);
        true
    }

    fn shift(&mut self, by: u64) {
        if by >= REPLAY_WINDOW {
            self.bitmap = [0; WORDS];
            return;
        }
        let word_shift = (by / 64) as usize;
        let bit_shift = (by % 64) as u32;
        let mut new = [0u64; WORDS];
        for i in (0..WORDS).rev() {
            // bit position p in old maps to p + by in new.
            let src = i;
            let dst = i + word_shift;
            if dst >= WORDS {
                continue;
            }
            new[dst] |= self.bitmap[src] << bit_shift;
            if bit_shift > 0 && dst + 1 < WORDS {
                new[dst + 1] |= self.bitmap[src] >> (64 - bit_shift);
            }
        }
        self.bitmap = new;
    }

    fn set_bit(&mut self, back: u64) {
        let w = (back / 64) as usize;
        let b = (back % 64) as u32;
        self.bitmap[w] |= 1u64 << b;
    }

    fn get_bit(&self, back: u64) -> bool {
        let w = (back / 64) as usize;
        let b = (back % 64) as u32;
        self.bitmap[w] & (1u64 << b) != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_counters_accepted_once() {
        let mut w = ReplayWindow::new();
        assert!(w.check_and_set(5));
        assert!(!w.check_and_set(5), "replay of same counter dropped");
        assert!(w.check_and_set(6));
        assert!(w.check_and_set(4), "in-window earlier counter still fresh");
        assert!(!w.check_and_set(4), "its replay dropped");
    }

    #[test]
    fn out_of_order_within_window() {
        let mut w = ReplayWindow::new();
        assert!(w.check_and_set(100));
        // Deliver 90..99 out of order — all fresh, all within the window.
        for c in 90..100 {
            assert!(w.check_and_set(c), "counter {c} within window");
        }
        for c in 90..=100 {
            assert!(!w.check_and_set(c), "replay of {c} dropped");
        }
    }

    #[test]
    fn too_old_rejected() {
        let mut w = ReplayWindow::new();
        assert!(w.check_and_set(2000));
        // 2000 - 1024 = 976; anything <= 976 is before the window.
        assert!(!w.check_and_set(976), "before the window → dropped");
        assert!(w.check_and_set(977), "exactly at the window edge → fresh");
    }

    #[test]
    fn large_jump_forward_resets_cleanly() {
        let mut w = ReplayWindow::new();
        assert!(w.check_and_set(10));
        assert!(w.check_and_set(10_000), "big jump forward accepted");
        assert!(!w.check_and_set(10), "old counter now far before window");
        assert!(!w.check_and_set(10_000), "replay of the jump dropped");
    }

    #[test]
    fn window_boundary_shift_preserves_marks() {
        let mut w = ReplayWindow::new();
        assert!(w.check_and_set(500));
        assert!(w.check_and_set(300));
        // Advance by less than the window; 300 must still read as seen.
        assert!(w.check_and_set(700));
        assert!(!w.check_and_set(300), "300 still marked after a shift");
        assert!(!w.check_and_set(500), "500 still marked after a shift");
    }
}
