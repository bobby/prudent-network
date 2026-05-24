/// BitWriter — matches C++ minisketch's bit-packing exactly.
///
/// Bits are packed LSB-first within bytes. Each syndrome's value is
/// written as its low `bits` bits, also LSB-first.
///
/// # Safety
///
/// The caller must ensure the backing buffer is at least
/// `serialized_size()` bytes long. `Sketch::serialize` enforces this
/// with an explicit assertion before constructing `BitWriter`.
pub struct BitWriter {
    state: u8,
    offset: usize,
    out: *mut u8,
}

impl BitWriter {
    pub fn new(output: *mut u8) -> Self {
        BitWriter {
            state: 0,
            offset: 0,
            out: output,
        }
    }

    pub fn write(&mut self, bits: usize, val: u64) {
        let mut bits = bits;
        let mut val = val;
        if bits + self.offset >= 8 {
            let take = 8 - self.offset;
            self.state |= ((val & ((1 << take) - 1)) as u8) << self.offset;
            // SAFETY: `Sketch::serialize` asserts `buf.len() >= serialized_size()`
            // before calling this method, so `self.out` always points inside
            // the valid allocation.
            unsafe {
                *self.out = self.state;
                self.out = self.out.add(1);
            }
            val >>= take;
            bits -= take;
            self.offset = 0;
            self.state = 0;
        }
        while bits >= 8 {
            // SAFETY: same invariant as above — buffer length is checked upfront.
            unsafe {
                *self.out = (val & 0xFF) as u8;
                self.out = self.out.add(1);
            }
            val >>= 8;
            bits -= 8;
        }
        self.state |= ((val & ((1 << bits) - 1)) as u8) << self.offset;
        self.offset += bits;
    }

    pub fn flush(&mut self) {
        if self.offset > 0 {
            // SAFETY: same invariant — buffer length is checked upfront.
            unsafe {
                *self.out = self.state;
                self.out = self.out.add(1);
            }
            self.state = 0;
            self.offset = 0;
        }
    }
}

/// BitReader — matches C++ minisketch's bit-unpacking exactly.
///
/// # Safety
///
/// The caller must ensure the backing buffer is at least
/// `serialized_size()` bytes long. `Sketch::deserialize` enforces this
/// with an explicit assertion before constructing `BitReader`.
pub struct BitReader {
    state: u8,
    offset: usize,
    inp: *const u8,
}

impl BitReader {
    pub fn new(input: *const u8) -> Self {
        BitReader {
            state: 0,
            offset: 0,
            inp: input,
        }
    }

    pub fn read(&mut self, bits: usize) -> u64 {
        if self.offset >= bits {
            let ret = (self.state & ((1 << bits) - 1) as u8) as u64;
            self.state >>= bits as u8;
            self.offset -= bits;
            return ret;
        }
        let mut val = self.state as u64;
        let mut out = self.offset;
        while out + 8 <= bits {
            // SAFETY: `Sketch::deserialize` asserts `buf.len() >= serialized_size()`
            // before calling this method, so `self.inp` always points inside
            // the valid allocation.
            val |= unsafe {
                let c = *self.inp;
                self.inp = self.inp.add(1);
                (c as u64) << out
            };
            out += 8;
        }
        if out < bits {
            // SAFETY: same invariant as above.
            let c = unsafe {
                let c = *self.inp;
                self.inp = self.inp.add(1);
                c
            };
            let remaining = bits - out;
            val |= ((c & ((1 << remaining) - 1) as u8) as u64) << out;
            self.state = c >> remaining;
            self.offset = 8 - remaining;
        } else {
            self.state = 0;
            self.offset = 0;
        }
        val
    }
}
