//! Data-plane frames carried in QUIC datagrams.
//!
//! Layout: `[1 byte FrameType][payload]`. For [`FrameType::IpPacket`] the
//! payload is a raw IPv4/IPv6 packet with no platform-specific header.

use bytes::{BufMut, Bytes, BytesMut};

use crate::error::DecodeError;

/// Data-plane frame type tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    /// Raw IP packet.
    IpPacket = 0x01,
}

impl FrameType {
    /// Parses a type tag.
    ///
    /// # Errors
    /// Returns [`DecodeError::UnknownType`] for unknown tags.
    pub fn from_u8(v: u8) -> Result<Self, DecodeError> {
        match v {
            0x01 => Ok(Self::IpPacket),
            other => Err(DecodeError::UnknownType(other)),
        }
    }
}

/// A decoded data-plane frame. Payloads are zero-copy slices of the datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataFrame {
    /// Raw IP packet.
    IpPacket(Bytes),
}

/// Encoded overhead added by [`DataFrame::encode_ip`].
pub const FRAME_HEADER_LEN: usize = 1;

impl DataFrame {
    /// Encodes an IP packet frame.
    #[must_use]
    pub fn encode_ip(packet: &[u8]) -> Bytes {
        let mut out = BytesMut::with_capacity(FRAME_HEADER_LEN + packet.len());
        out.put_u8(FrameType::IpPacket as u8);
        out.put_slice(packet);
        out.freeze()
    }

    /// Decodes a datagram into a frame without copying the payload.
    ///
    /// # Errors
    /// Fails on empty input, unknown type tags, or an empty IP payload.
    pub fn decode(datagram: &Bytes) -> Result<Self, DecodeError> {
        let tag = *datagram
            .first()
            .ok_or(DecodeError::Truncated { needed: 1 })?;
        match FrameType::from_u8(tag)? {
            FrameType::IpPacket => {
                let payload = datagram.slice(FRAME_HEADER_LEN..);
                if payload.is_empty() {
                    return Err(DecodeError::Truncated { needed: 1 });
                }
                Ok(Self::IpPacket(payload))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use super::{DataFrame, FRAME_HEADER_LEN};
    use crate::error::DecodeError;

    #[test]
    fn ip_frame_roundtrip() {
        let pkt = [0x45u8, 0, 0, 20, 1, 2, 3, 4];
        let enc = DataFrame::encode_ip(&pkt);
        assert_eq!(enc.len(), pkt.len() + FRAME_HEADER_LEN);
        assert_eq!(enc[0], 0x01);
        let DataFrame::IpPacket(p) = DataFrame::decode(&enc).unwrap();
        assert_eq!(&p[..], &pkt);
    }

    #[test]
    fn empty_datagram_is_truncated() {
        assert_eq!(
            DataFrame::decode(&Bytes::new()),
            Err(DecodeError::Truncated { needed: 1 })
        );
    }

    #[test]
    fn empty_ip_payload_rejected() {
        assert!(DataFrame::decode(&Bytes::from_static(&[0x01])).is_err());
    }

    #[test]
    fn unknown_type_rejected() {
        assert_eq!(
            DataFrame::decode(&Bytes::from_static(&[0x7f, 1, 2])),
            Err(DecodeError::UnknownType(0x7f))
        );
    }
}
