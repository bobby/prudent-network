use alloc::vec::Vec;

use crate::bitwise::{BitReader, BitWriter};
use crate::field::Gf2Field;

/// Internal sketch implementation.
pub struct Sketch {
    pub field: Gf2Field,
    pub syndromes: Vec<u64>,
    pub basis: u64,
}

impl Sketch {
    pub fn new(bits: u8, capacity: usize, seed: u64) -> Option<Self> {
        let field = Gf2Field::new(bits)?;
        let basis = if seed == u64::MAX {
            1
        } else {
            field.gen_from_seed(seed)
        };
        Some(Self {
            field,
            syndromes: Vec::with_capacity(capacity),
            basis,
        })
    }

    pub fn init(&mut self, count: usize) {
        self.syndromes.resize(count, 0);
        for s in &mut self.syndromes {
            *s = 0;
        }
    }

    pub fn add(&mut self, val: u64) {
        let elem = self.field.mask(val);
        let mut data = elem;
        let sqr = self.field.sqr(data);
        for osyndrome in &mut self.syndromes {
            *osyndrome ^= data;
            data = self.field.mul(data, sqr);
        }
    }

    pub fn serialized_size(&self) -> usize {
        (self.syndromes.len() * self.field.bits as usize).div_ceil(8)
    }

    pub fn serialize(&self, buf: &mut [u8]) {
        assert!(
            buf.len() >= self.serialized_size(),
            "serialize buffer too small"
        );
        let mut writer = BitWriter::new(buf.as_mut_ptr());
        for &val in &self.syndromes {
            writer.write(self.field.bits as usize, val);
        }
        writer.flush();
    }

    pub fn deserialize(&mut self, buf: &[u8]) {
        assert!(
            buf.len() >= self.serialized_size(),
            "deserialize buffer too small"
        );
        let mut reader = BitReader::new(buf.as_ptr());
        for val in &mut self.syndromes {
            *val = reader.read(self.field.bits as usize);
        }
    }

    pub fn merge(&mut self, other: &Self) -> Result<usize, crate::Error> {
        if self.field.bits != other.field.bits {
            return Err(crate::Error::merge_failed());
        }
        let new_len = self.syndromes.len().min(other.syndromes.len());
        self.syndromes.resize(new_len, 0);
        for i in 0..new_len {
            self.syndromes[i] ^= other.syndromes[i];
        }
        Ok(new_len)
    }
}
