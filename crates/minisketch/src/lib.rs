//! Pure-Rust, `no_std` implementation of the PinSketch/minisketch algorithm.
//!
//! Ported from Pieter Wuille's C++ minisketch library for the Prudent
//! project.  Supports bit-widths 2–16 (extendable to 64).
//!
//! # Example
//!
//! ```
//! use minisketch::Minisketch;
//!
//! let mut sketch = Minisketch::try_new(7, 0, 128).unwrap();
//! sketch.add(42);
//! sketch.add(123);
//!
//! let mut buf = vec![0u8; sketch.serialized_size()];
//! sketch.serialize(&mut buf).unwrap();
//! ```

extern crate alloc;

mod bitwise;
mod decode;
mod error;
mod field;
mod hash;
mod modulus;
mod polynomial;
mod sketch;
mod tables;

pub use error::Error;

/// A minisketch set-reconciliation sketch.
///
/// `bits` controls the field size (GF(2^bits)).  `capacity` is the
/// maximum number of differences the sketch can decode.
pub struct Minisketch {
    inner: sketch::Sketch,
}

impl Minisketch {
    /// Create a new sketch.
    ///
    /// - `bits`: field degree GF(2^bits), 2–16 supported.
    /// - `implementation`: must be 0 (generic backend).
    /// - `capacity`: maximum number of differences to decode.
    pub fn try_new(bits: u32, implementation: u32, capacity: usize) -> Result<Self, Error> {
        if implementation != 0 {
            return Err(Error::unsupported_params());
        }
        if !(2..=16).contains(&bits) {
            return Err(Error::unsupported_params());
        }
        if capacity == 0 {
            return Err(Error::unsupported_params());
        }
        let mut inner = sketch::Sketch::new(bits as u8, capacity, u64::MAX)
            .ok_or_else(Error::unsupported_params)?;
        inner.init(capacity);
        Ok(Self { inner })
    }

    /// Add a 64-bit element to the sketch.
    pub fn add(&mut self, element: u64) {
        self.inner.add(element);
    }

    /// Serialized size in bytes.
    pub fn serialized_size(&self) -> usize {
        self.inner.serialized_size()
    }

    /// Serialize into `buf`.
    ///
    /// `buf` must be at least `serialized_size()` bytes long.
    pub fn serialize(&self, buf: &mut [u8]) -> Result<(), Error> {
        if buf.len() < self.serialized_size() {
            return Err(Error::buffer_too_small());
        }
        self.inner.serialize(buf);
        Ok(())
    }

    /// Deserialize from `buf`.
    pub fn deserialize(&mut self, buf: &[u8]) {
        self.inner.deserialize(buf);
    }

    /// Merge another sketch into this one.
    ///
    /// Both sketches must have the same `bits` and `capacity`.
    pub fn merge(&mut self, other: &Self) -> Result<usize, Error> {
        self.inner.merge(&other.inner)
    }

    /// Decode up to `capacity` differences.
    ///
    /// On success, returns the number of differences decoded and writes
    /// them into `elements`.  On failure (capacity exceeded or
    /// non-fully-factorizable polynomial), returns `Err`.
    pub fn decode(&self, elements: &mut [u64]) -> Result<usize, Error> {
        let roots = decode::full_decode(
            &self.inner.syndromes,
            self.inner.basis,
            elements.len(),
            &self.inner.field,
        )
        .ok_or_else(Error::decode_failed)?;

        if roots.len() > elements.len() {
            return Err(Error::decode_failed());
        }

        for (i, root) in roots.iter().enumerate() {
            elements[i] = self.inner.field.mask(*root);
        }
        Ok(roots.len())
    }
}
