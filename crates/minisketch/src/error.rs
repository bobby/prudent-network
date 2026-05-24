/// Error type for minisketch operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ErrorKind {
    UnsupportedParams,
    MergeFailed,
    DecodeFailed,
    BufferTooSmall,
}

impl Error {
    pub(crate) fn unsupported_params() -> Self {
        Self {
            kind: ErrorKind::UnsupportedParams,
        }
    }

    pub(crate) fn merge_failed() -> Self {
        Self {
            kind: ErrorKind::MergeFailed,
        }
    }

    pub(crate) fn decode_failed() -> Self {
        Self {
            kind: ErrorKind::DecodeFailed,
        }
    }

    pub(crate) fn buffer_too_small() -> Self {
        Self {
            kind: ErrorKind::BufferTooSmall,
        }
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.kind {
            ErrorKind::UnsupportedParams => write!(f, "unsupported parameters"),
            ErrorKind::MergeFailed => write!(f, "merge failed (mismatched bits or implementation)"),
            ErrorKind::DecodeFailed => write!(f, "decode failed (capacity exceeded)"),
            ErrorKind::BufferTooSmall => write!(f, "buffer too small for serialization"),
        }
    }
}
