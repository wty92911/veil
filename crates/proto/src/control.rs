//! Control-plane messages exchanged on the QUIC bidirectional control stream.
//!
//! Framing: `[u32 BE body length][body]`, body = `[u8 tag][fields...]`.

use std::net::Ipv4Addr;

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::codec::{Reader, put_long_str, put_short_str};
use crate::error::{DecodeError, RejectCode};
use crate::{MAX_CONTROL_MESSAGE_LEN, MAX_DEVICE_ID_LEN, is_valid_device_id};

/// Length of the control frame length prefix.
pub const LEN_PREFIX: usize = 4;

/// Maximum length of a human-readable reject reason.
pub const MAX_REASON_LEN: usize = 512;

/// Maximum length of [`HandshakeReq::client_info`].
pub const MAX_CLIENT_INFO_LEN: usize = 64;

const TAG_HANDSHAKE_REQ: u8 = 0x01;
const TAG_HANDSHAKE_RESP: u8 = 0x02;
const TAG_HANDSHAKE_REJECT: u8 = 0x03;
const TAG_PING: u8 = 0x10;
const TAG_PONG: u8 = 0x11;

/// Client → server: first message on the control stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeReq {
    /// Protocol version spoken by the client.
    pub version: u16,
    /// Device identity; must equal the identity in the client certificate.
    pub device_id: String,
    /// Inner MTU the client would like to use.
    pub requested_mtu: u16,
    /// Free-form platform description (e.g. `macos/aarch64 veil 0.1.0`),
    /// shown on the server dashboard. Optional trailing field: empty means
    /// "not sent", which keeps the encoding identical to older clients.
    pub client_info: String,
}

/// Server → client: successful handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeResp {
    /// Tunnel address assigned to the client.
    pub assigned_ip: Ipv4Addr,
    /// Prefix length of the tunnel subnet.
    pub prefix_len: u8,
    /// Server's own tunnel address (gateway).
    pub server_ip: Ipv4Addr,
    /// Inner MTU both sides must use.
    pub effective_mtu: u16,
    /// Interval between control-stream keepalive pings.
    pub keepalive_secs: u16,
}

/// Server → client: handshake refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeReject {
    /// Machine-readable reason.
    pub code: RejectCode,
    /// Human-readable detail.
    pub reason: String,
}

/// All control-stream messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlMessage {
    /// See [`HandshakeReq`].
    HandshakeReq(HandshakeReq),
    /// See [`HandshakeResp`].
    HandshakeResp(HandshakeResp),
    /// See [`HandshakeReject`].
    HandshakeReject(HandshakeReject),
    /// Keepalive probe carrying a sequence number.
    Ping(u64),
    /// Keepalive answer echoing the probe's sequence number.
    Pong(u64),
}

impl ControlMessage {
    /// Encodes the message including its length prefix.
    #[must_use]
    pub fn encode(&self) -> Bytes {
        let mut body = BytesMut::with_capacity(64);
        self.encode_body(&mut body);
        let len = u32::try_from(body.len()).unwrap_or(u32::MAX);
        let mut out = BytesMut::with_capacity(LEN_PREFIX + body.len());
        out.put_u32(len);
        out.put_slice(&body);
        out.freeze()
    }

    fn encode_body(&self, out: &mut BytesMut) {
        match self {
            Self::HandshakeReq(m) => {
                out.put_u8(TAG_HANDSHAKE_REQ);
                out.put_u16(m.version);
                put_short_str(out, &m.device_id);
                out.put_u16(m.requested_mtu);
                if !m.client_info.is_empty() {
                    put_short_str(out, &m.client_info);
                }
            }
            Self::HandshakeResp(m) => {
                out.put_u8(TAG_HANDSHAKE_RESP);
                out.put_slice(&m.assigned_ip.octets());
                out.put_u8(m.prefix_len);
                out.put_slice(&m.server_ip.octets());
                out.put_u16(m.effective_mtu);
                out.put_u16(m.keepalive_secs);
            }
            Self::HandshakeReject(m) => {
                out.put_u8(TAG_HANDSHAKE_REJECT);
                out.put_u16(m.code.to_u16());
                put_long_str(out, &m.reason);
            }
            Self::Ping(seq) => {
                out.put_u8(TAG_PING);
                out.put_u64(*seq);
            }
            Self::Pong(seq) => {
                out.put_u8(TAG_PONG);
                out.put_u64(*seq);
            }
        }
    }

    /// Validates a length prefix and returns the body length it announces.
    ///
    /// # Errors
    /// Fails if the length is zero or exceeds [`MAX_CONTROL_MESSAGE_LEN`].
    pub fn body_len(prefix: [u8; LEN_PREFIX]) -> Result<usize, DecodeError> {
        let len = usize::try_from(u32::from_be_bytes(prefix)).unwrap_or(usize::MAX);
        if len == 0 {
            return Err(DecodeError::Truncated { needed: 1 });
        }
        if len > MAX_CONTROL_MESSAGE_LEN {
            return Err(DecodeError::TooLong {
                len,
                max: MAX_CONTROL_MESSAGE_LEN,
            });
        }
        Ok(len)
    }

    /// Decodes a message body (without length prefix).
    ///
    /// # Errors
    /// Fails on truncation, unknown tags, invalid fields or trailing bytes.
    pub fn decode_body(body: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(body);
        let msg = match r.u8()? {
            TAG_HANDSHAKE_REQ => Self::HandshakeReq(decode_req(&mut r)?),
            TAG_HANDSHAKE_RESP => Self::HandshakeResp(decode_resp(&mut r)?),
            TAG_HANDSHAKE_REJECT => Self::HandshakeReject(HandshakeReject {
                code: RejectCode::from_u16(r.u16()?),
                reason: r.long_str(MAX_REASON_LEN)?,
            }),
            TAG_PING => Self::Ping(r.u64()?),
            TAG_PONG => Self::Pong(r.u64()?),
            other => return Err(DecodeError::UnknownType(other)),
        };
        r.finish()?;
        Ok(msg)
    }

    /// Attempts to decode one complete length-prefixed message from the front
    /// of `buf`, consuming it. Returns `Ok(None)` if more bytes are needed.
    ///
    /// # Errors
    /// Fails if the buffered data is not a valid message.
    pub fn try_decode(buf: &mut BytesMut) -> Result<Option<Self>, DecodeError> {
        let Some(prefix) = buf.get(..LEN_PREFIX) else {
            return Ok(None);
        };
        let mut p = [0u8; LEN_PREFIX];
        p.copy_from_slice(prefix);
        let len = Self::body_len(p)?;
        if buf.len() < LEN_PREFIX + len {
            return Ok(None);
        }
        buf.advance(LEN_PREFIX);
        let body = buf.split_to(len);
        Self::decode_body(&body).map(Some)
    }
}

fn decode_req(r: &mut Reader<'_>) -> Result<HandshakeReq, DecodeError> {
    let version = r.u16()?;
    let device_id = r.short_str(MAX_DEVICE_ID_LEN)?;
    if !is_valid_device_id(&device_id) {
        return Err(DecodeError::InvalidField("device_id"));
    }
    let requested_mtu = r.u16()?;
    let client_info = if r.is_empty() {
        String::new()
    } else {
        let info = r.short_str(MAX_CLIENT_INFO_LEN)?;
        if !is_valid_client_info(&info) {
            return Err(DecodeError::InvalidField("client_info"));
        }
        info
    };
    Ok(HandshakeReq {
        version,
        device_id,
        requested_mtu,
        client_info,
    })
}

fn decode_resp(r: &mut Reader<'_>) -> Result<HandshakeResp, DecodeError> {
    let assigned_ip = Ipv4Addr::from(r.array4()?);
    let prefix_len = r.u8()?;
    if prefix_len > 32 {
        return Err(DecodeError::InvalidField("prefix_len"));
    }
    let server_ip = Ipv4Addr::from(r.array4()?);
    let effective_mtu = r.u16()?;
    let keepalive_secs = r.u16()?;
    if keepalive_secs == 0 {
        return Err(DecodeError::InvalidField("keepalive_secs"));
    }
    Ok(HandshakeResp {
        assigned_ip,
        prefix_len,
        server_ip,
        effective_mtu,
        keepalive_secs,
    })
}

/// `client_info` must be non-empty printable ASCII (it is rendered verbatim).
#[must_use]
pub fn is_valid_client_info(info: &str) -> bool {
    !info.is_empty()
        && info.len() <= MAX_CLIENT_INFO_LEN
        && info.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
}

#[cfg(test)]
mod tests;
