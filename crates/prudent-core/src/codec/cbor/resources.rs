//! Allocation-free structural budget check before dependency decoding (ADR-0086).

use super::CodecError;

/// Maximum number of nested arrays, maps, or tags, counting the root container.
pub const MAX_CBOR_DEPTH: usize = 32;
/// Maximum total items, including containers/tags and both map keys and values.
pub const MAX_CBOR_ITEMS: usize = 65_536;
/// Maximum elements in an array or key/value pairs in a map.
pub const MAX_CBOR_CONTAINER_ENTRIES: usize = 16_384;
/// Maximum bytes in one embedded COSE protected-header encoding.
pub const MAX_COSE_PROTECTED_HEADER_BYTES: usize = 1024;

/// Check one complete, definite-length CBOR item without allocating or recursing.
///
/// Semantic/canonical validation remains the dependency decoder's responsibility.
/// `max_bytes` is the artifact-specific transport cap; structural budgets cannot
/// be relaxed by supplying a larger byte limit. Byte-string contents are opaque.
pub fn validate_resources(bytes: &[u8], max_bytes: usize) -> Result<(), CodecError> {
    if bytes.len() > max_bytes {
        return Err(CodecError::TooLarge {
            actual: bytes.len(),
            limit: max_bytes,
        });
    }

    // Each slot counts unfinished siblings at one depth. Slot zero is the
    // synthetic root containing exactly one item. No adversary-sized stack.
    let mut remaining = [0usize; MAX_CBOR_DEPTH + 1];
    remaining[0] = 1;
    let mut depth = 0;
    let mut offset = 0;
    let mut items = 0;

    loop {
        if remaining[depth] == 0 {
            if depth == 0 {
                break;
            }
            depth -= 1;
            continue;
        }
        if items == MAX_CBOR_ITEMS {
            return Err(CodecError::TooManyItems {
                limit: MAX_CBOR_ITEMS,
            });
        }
        items += 1;
        remaining[depth] -= 1;

        let header = *bytes.get(offset).ok_or_else(malformed)?;
        offset += 1;
        let major = header >> 5;
        let argument = read_argument(bytes, &mut offset, header & 31)?;
        let children = match major {
            2 | 3 => {
                let length = usize::try_from(argument).map_err(|_| malformed())?;
                let end = offset.checked_add(length).ok_or_else(malformed)?;
                if end > bytes.len() {
                    return Err(malformed());
                }
                offset = end;
                0
            }
            4 | 5 => {
                if argument > MAX_CBOR_CONTAINER_ENTRIES as u64 {
                    return Err(CodecError::ContainerTooLarge {
                        actual: argument,
                        limit: MAX_CBOR_CONTAINER_ENTRIES,
                    });
                }
                let entries = argument as usize; // bounded above before casting
                if major == 5 {
                    entries.checked_mul(2).ok_or_else(malformed)?
                } else {
                    entries
                }
            }
            6 => 1,
            _ => 0,
        };

        // Empty containers count toward depth too, although no frame is pushed.
        if (4..=6).contains(&major) && depth == MAX_CBOR_DEPTH {
            return Err(CodecError::NestingTooDeep {
                limit: MAX_CBOR_DEPTH,
            });
        }
        if children != 0 {
            depth += 1;
            remaining[depth] = children;
        }
    }

    if offset != bytes.len() {
        return Err(malformed());
    }
    Ok(())
}

fn read_argument(bytes: &[u8], offset: &mut usize, additional: u8) -> Result<u64, CodecError> {
    let width = match additional {
        0..=23 => return Ok(additional as u64),
        24 => 1,
        25 => 2,
        26 => 4,
        27 => 8,
        // Reserved additional-info values, indefinite lengths, and break.
        _ => return Err(malformed()),
    };
    let end = offset.checked_add(width).ok_or_else(malformed)?;
    let encoded = bytes.get(*offset..end).ok_or_else(malformed)?;
    let mut argument = 0u64;
    for &byte in encoded {
        argument = (argument << 8) | u64::from(byte);
    }
    *offset = end;
    Ok(argument)
}

fn malformed() -> CodecError {
    CodecError::MalformedStructure
}
