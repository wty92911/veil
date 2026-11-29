//! Error types and wire-level error codes.

use thiserror::Error;

/// Failure to decode a frame or control message from bytes.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// Input ended before the structure was complete.
    #[error("truncated input: needed {needed} more bytes")]
    Truncated {
        /// Number of additional bytes that were required.
        needed: usize,
    },
    /// A declared length exceeds the permitted maximum.
    #[error("length {len} exceeds maximum {max}")]
    TooLong {
        /// Declared length.
        len: usize,
        /// Permitted maximum.
        max: usize,
    },
    /// The type tag is not known to this implementation.
    #[error("unknown type tag 0x{0:02x}")]
    UnknownType(u8),
    /// A string field was not valid UTF-8.
    #[error("invalid utf-8 in string field")]
    InvalidUtf8,
    /// A field held a semantically invalid value.
    #[error("invalid field `{0}`")]
    InvalidField(&'static str),
    /// Bytes were left over after decoding a complete message.
    #[error("{0} trailing bytes after message")]
    TrailingBytes(usize),
}

/// Reason a server rejects a handshake. Sent on the wire as `u16`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RejectCode {
    /// Client speaks a protocol version the server does not support.
    UnsupportedVersion,
    /// `device_id` in the handshake does not match the TLS certificate identity.
    IdentityMismatch,
    /// The device is not present in the server's peer table.
    UnknownDevice,
    /// The requested MTU cannot be satisfied.
    MtuUnsupported,
    /// The device already has an active session.
    AlreadyConnected,
    /// Malformed or unexpected message.
    ProtocolViolation,
    /// Any code this implementation does not know (forward compatibility).
    Other(u16),
}

impl RejectCode {
    /// Wire representation.
    #[must_use]
    pub fn to_u16(self) -> u16 {
        match self {
            Self::UnsupportedVersion => 1,
            Self::IdentityMismatch => 2,
            Self::UnknownDevice => 3,
            Self::MtuUnsupported => 4,
            Self::AlreadyConnected => 5,
            Self::ProtocolViolation => 6,
            Self::Other(v) => v,
        }
    }

    /// Parses a wire value; unknown values map to [`RejectCode::Other`].
    #[must_use]
    pub fn from_u16(v: u16) -> Self {
        match v {
            1 => Self::UnsupportedVersion,
            2 => Self::IdentityMismatch,
            3 => Self::UnknownDevice,
            4 => Self::MtuUnsupported,
            5 => Self::AlreadyConnected,
            6 => Self::ProtocolViolation,
            other => Self::Other(other),
        }
    }
}

impl std::fmt::Display for RejectCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedVersion => f.write_str("unsupported protocol version"),
            Self::IdentityMismatch => f.write_str("device id does not match certificate"),
            Self::UnknownDevice => f.write_str("unknown device"),
            Self::MtuUnsupported => f.write_str("mtu unsupported"),
            Self::AlreadyConnected => f.write_str("device already connected"),
            Self::ProtocolViolation => f.write_str("protocol violation"),
            Self::Other(v) => write!(f, "error code {v}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::RejectCode;

    #[test]
    fn reject_code_roundtrip() {
        for v in 0..=10u16 {
            assert_eq!(RejectCode::from_u16(v).to_u16(), v);
        }
        assert_eq!(RejectCode::from_u16(999), RejectCode::Other(999));
    }
}
