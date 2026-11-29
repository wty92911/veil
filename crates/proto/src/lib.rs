//! Pure data definitions for veil: data-plane frames, control-plane messages,
//! error codes and the configuration schema.
//!
//! This crate performs no IO and must never depend on an async runtime or a
//! network library (see `AGENTS.md` §1).

mod codec;
pub mod config;
pub mod control;
pub mod error;
pub mod frame;

pub use control::{ControlMessage, HandshakeReject, HandshakeReq, HandshakeResp};
pub use error::{DecodeError, RejectCode};
pub use frame::{DataFrame, FrameType};

/// Current protocol version spoken on the control stream.
pub const PROTOCOL_VERSION: u16 = 1;

/// ALPN identifier negotiated during the TLS handshake.
pub const ALPN: &[u8] = b"veil/1";

/// Default inner (tunnel) MTU. 1280 is the IPv6 minimum and leaves room for the
/// outer QUIC/UDP/IP headers on common 1500-byte paths.
pub const DEFAULT_TUN_MTU: u16 = 1280;

/// Smallest inner MTU we accept (IPv6 minimum).
pub const MIN_TUN_MTU: u16 = 1280;

/// Largest inner MTU we accept.
pub const MAX_TUN_MTU: u16 = 9000;

/// Maximum length of a device identifier in bytes.
pub const MAX_DEVICE_ID_LEN: usize = 64;

/// Upper bound for a single encoded control message body.
pub const MAX_CONTROL_MESSAGE_LEN: usize = 4096;

/// Returns `true` if `id` is a valid device identifier: 1..=64 bytes of
/// `[A-Za-z0-9._-]`, which is also a valid DNS SAN label set.
#[must_use]
pub fn is_valid_device_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_DEVICE_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
}

#[cfg(test)]
mod tests {
    use super::is_valid_device_id;

    #[test]
    fn device_id_validation() {
        assert!(is_valid_device_id("laptop-01"));
        assert!(is_valid_device_id("a.b_c"));
        assert!(!is_valid_device_id(""));
        assert!(!is_valid_device_id("has space"));
        assert!(!is_valid_device_id("ünïcode"));
        assert!(!is_valid_device_id(&"x".repeat(65)));
    }
}
