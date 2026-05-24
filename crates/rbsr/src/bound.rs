use crate::{varint, Error};

/// A bound delimiting a range in the sorted item space.
///
/// Encoded as a delta-varint timestamp plus a variable-length ID prefix.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Bound {
    /// Absolute timestamp.
    pub timestamp: u64,
    /// Shortest disambiguating ID prefix (0–32 bytes).
    pub id_prefix: alloc::vec::Vec<u8>,
}

impl Bound {
    /// Create a new bound from a timestamp and optional ID prefix.
    pub fn new(timestamp: u64, id_prefix: &[u8]) -> Self {
        Self {
            timestamp,
            id_prefix: id_prefix.into(),
        }
    }

    /// Encode this bound into `buf` using delta-varint relative to
    /// `prev_timestamp`.
    ///
    /// The first bound in a frame uses `prev_timestamp = 0`.
    pub fn encode(&self, buf: &mut alloc::vec::Vec<u8>, prev_timestamp: u64) {
        let delta = self.timestamp - prev_timestamp;
        buf.extend_from_slice(&varint::encode_varint(delta));
        buf.push(self.id_prefix.len() as u8);
        buf.extend_from_slice(&self.id_prefix);
    }

    /// Decode a bound from `buf` using delta-varint relative to
    /// `prev_timestamp`.
    ///
    /// Returns `(bound, bytes_consumed)`.
    pub fn decode(buf: &[u8], prev_timestamp: u64) -> Result<(Self, usize), Error> {
        let (delta, consumed_delta) = varint::decode_varint(buf)?;
        let timestamp = prev_timestamp + delta;

        let offset = consumed_delta;
        if offset >= buf.len() {
            return Err(Error::Truncated);
        }
        let prefix_len = buf[offset] as usize;
        if prefix_len > 32 {
            return Err(Error::OversizedPrefix);
        }

        let offset = offset + 1;
        if offset + prefix_len > buf.len() {
            return Err(Error::Truncated);
        }
        let id_prefix = buf[offset..offset + prefix_len].into();

        Ok((
            Self {
                timestamp,
                id_prefix,
            },
            offset + prefix_len,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let bound = Bound::new(12345, &[0xab, 0xcd]);
        let mut buf = alloc::vec::Vec::new();
        bound.encode(&mut buf, 0);
        let (decoded, consumed) = Bound::decode(&buf, 0).unwrap();
        assert_eq!(decoded, bound);
        assert_eq!(consumed, buf.len());
    }

    #[test]
    fn delta_encoding() {
        let bound1 = Bound::new(100, &[]);
        let bound2 = Bound::new(250, &[0x01]);

        let mut buf = alloc::vec::Vec::new();
        bound1.encode(&mut buf, 0);
        bound2.encode(&mut buf, bound1.timestamp);

        let (d1, c1) = Bound::decode(&buf, 0).unwrap();
        assert_eq!(d1, bound1);
        let (d2, c2) = Bound::decode(&buf[c1..], d1.timestamp).unwrap();
        assert_eq!(d2, bound2);
        assert_eq!(c1 + c2, buf.len());
    }

    #[test]
    fn oversized_prefix_rejected() {
        let mut buf = alloc::vec::Vec::new();
        buf.extend_from_slice(&varint::encode_varint(1));
        buf.push(33); // prefix length > 32
        assert_eq!(Bound::decode(&buf, 0), Err(Error::OversizedPrefix));
    }
}
