use crate::{varint, Bound, Error, Fingerprint, Id};

/// Version byte for Negentropy V1.
pub const VERSION_V1: u8 = 0x61;

/// Content mode indicators.
mod mode {
    pub const SKIP: u8 = 0x00;
    pub const ID_LIST: u8 = 0x01;
    pub const FINGERPRINT: u8 = 0x02;
}

/// A single content element within a range.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Frame {
    /// Both peers agree — no items in this range.
    Skip,
    /// Small range — send the full IDs verbatim.
    IdList {
        /// The IDs in this range.
        ids: alloc::vec::Vec<Id>,
    },
    /// Large range — send a truncated SHA-256 digest.
    Fingerprint(Fingerprint),
}

impl Frame {
    /// Encode this frame content into `buf`.
    pub fn encode(&self, buf: &mut alloc::vec::Vec<u8>) {
        match self {
            Frame::Skip => {
                buf.push(mode::SKIP);
            }
            Frame::IdList { ids } => {
                buf.push(mode::ID_LIST);
                buf.extend_from_slice(&varint::encode_varint(ids.len() as u64));
                for id in ids {
                    buf.extend_from_slice(id);
                }
            }
            Frame::Fingerprint(fp) => {
                buf.push(mode::FINGERPRINT);
                buf.extend_from_slice(&fp.0);
            }
        }
    }

    /// Decode a frame content from `buf`.
    ///
    /// Returns `(frame, bytes_consumed)`.
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), Error> {
        if buf.is_empty() {
            return Err(Error::Truncated);
        }
        let mode = buf[0];
        let mut offset = 1;

        match mode {
            mode::SKIP => Ok((Frame::Skip, offset)),

            mode::ID_LIST => {
                let (count, consumed) = varint::decode_varint(&buf[offset..])?;
                offset += consumed;
                let count = count as usize;
                if count > 1000 {
                    return Err(Error::OversizedIdList { len: count });
                }
                let mut ids = alloc::vec::Vec::with_capacity(count);
                for _ in 0..count {
                    if offset + 32 > buf.len() {
                        return Err(Error::Truncated);
                    }
                    let mut id = [0u8; 32];
                    id.copy_from_slice(&buf[offset..offset + 32]);
                    ids.push(id);
                    offset += 32;
                }
                Ok((Frame::IdList { ids }, offset))
            }

            mode::FINGERPRINT => {
                if offset + 16 > buf.len() {
                    return Err(Error::Truncated);
                }
                let mut fp = [0u8; 16];
                fp.copy_from_slice(&buf[offset..offset + 16]);
                offset += 16;
                Ok((Frame::Fingerprint(Fingerprint(fp)), offset))
            }

            _ => Err(Error::UnsupportedVersion {
                highest_local: VERSION_V1,
                remote: mode,
            }),
        }
    }
}

/// A complete Negentropy V1 message: version byte + sequence of ranges.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Message {
    /// Ranges in the message, each with an upper bound and content.
    pub ranges: alloc::vec::Vec<(Bound, Frame)>,
}

impl Message {
    /// Encode the full message into a byte buffer.
    pub fn encode(&self) -> alloc::vec::Vec<u8> {
        let mut buf = alloc::vec::Vec::new();
        buf.push(VERSION_V1);
        let mut prev_timestamp: u64 = 0;
        for (bound, frame) in &self.ranges {
            bound.encode(&mut buf, prev_timestamp);
            frame.encode(&mut buf);
            prev_timestamp = bound.timestamp;
        }
        buf
    }

    /// Decode a message from a byte slice.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        if buf.is_empty() {
            return Err(Error::Truncated);
        }
        if buf[0] != VERSION_V1 {
            return Err(Error::UnsupportedVersion {
                highest_local: VERSION_V1,
                remote: buf[0],
            });
        }

        let mut ranges = alloc::vec::Vec::new();
        let mut offset = 1;
        let mut prev_timestamp: u64 = 0;

        while offset < buf.len() {
            let (bound, consumed_bound) = Bound::decode(&buf[offset..], prev_timestamp)?;
            offset += consumed_bound;

            if offset >= buf.len() {
                return Err(Error::Truncated);
            }
            let (frame, consumed_frame) = Frame::decode(&buf[offset..])?;
            offset += consumed_frame;

            ranges.push((bound, frame));
            // Update prev_timestamp using the *absolute* timestamp from the bound
            if let Some(last) = ranges.last() {
                prev_timestamp = last.0.timestamp;
            }
        }

        Ok(Self { ranges })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_skip() {
        let msg = Message {
            ranges: alloc::vec::Vec::from([
                (Bound::new(100, &[]), Frame::Skip),
                (Bound::new(200, &[]), Frame::Skip),
            ]),
        };
        let encoded = msg.encode();
        let decoded = Message::decode(&encoded).unwrap();
        assert_eq!(decoded, msg);
    }

    #[test]
    fn round_trip_id_list() {
        let msg = Message {
            ranges: alloc::vec::Vec::from([(
                Bound::new(50, &[]),
                Frame::IdList {
                    ids: alloc::vec::Vec::from([[0x01u8; 32], [0x02u8; 32]]),
                },
            )]),
        };
        let encoded = msg.encode();
        let decoded = Message::decode(&encoded).unwrap();
        assert_eq!(decoded, msg);
    }

    #[test]
    fn round_trip_fingerprint() {
        let msg = Message {
            ranges: alloc::vec::Vec::from([(
                Bound::new(999, &[0xab]),
                Frame::Fingerprint(Fingerprint([0xcd; 16])),
            )]),
        };
        let encoded = msg.encode();
        let decoded = Message::decode(&encoded).unwrap();
        assert_eq!(decoded, msg);
    }

    #[test]
    fn wrong_version_rejected() {
        assert_eq!(
            Message::decode(&[0x60]),
            Err(Error::UnsupportedVersion {
                highest_local: VERSION_V1,
                remote: 0x60,
            })
        );
    }

    #[test]
    fn truncated_mid_bound() {
        let buf = [VERSION_V1, 0x80]; // incomplete varint
        assert_eq!(Message::decode(&buf), Err(Error::Truncated));
    }
}
