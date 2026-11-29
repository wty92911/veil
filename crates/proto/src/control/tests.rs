use std::net::Ipv4Addr;

use bytes::{BufMut, BytesMut};

use super::*;

fn samples() -> Vec<ControlMessage> {
    vec![
        ControlMessage::HandshakeReq(HandshakeReq {
            version: 1,
            device_id: "laptop-01".into(),
            requested_mtu: 1280,
            client_info: String::new(),
        }),
        ControlMessage::HandshakeReq(HandshakeReq {
            version: 1,
            device_id: "mac-mini".into(),
            requested_mtu: 1400,
            client_info: "macos/aarch64 veil 0.1.0".into(),
        }),
        ControlMessage::HandshakeResp(HandshakeResp {
            assigned_ip: Ipv4Addr::new(10, 10, 0, 2),
            prefix_len: 24,
            server_ip: Ipv4Addr::new(10, 10, 0, 1),
            effective_mtu: 1280,
            keepalive_secs: 15,
        }),
        ControlMessage::HandshakeReject(HandshakeReject {
            code: RejectCode::IdentityMismatch,
            reason: "nope ✗".into(),
        }),
        ControlMessage::Ping(u64::MAX),
        ControlMessage::Pong(7),
    ]
}

#[test]
fn roundtrip_all_messages() {
    for msg in samples() {
        let enc = msg.encode();
        let mut buf = BytesMut::from(&enc[..]);
        let dec = ControlMessage::try_decode(&mut buf).unwrap().unwrap();
        assert_eq!(dec, msg);
        assert!(buf.is_empty());
    }
}

#[test]
fn streaming_decode_handles_partial_and_concatenated_input() {
    let all: Vec<u8> = samples().iter().flat_map(|m| m.encode().to_vec()).collect();
    let mut buf = BytesMut::new();
    let mut out = Vec::new();
    for b in all {
        buf.put_u8(b);
        while let Some(m) = ControlMessage::try_decode(&mut buf).unwrap() {
            out.push(m);
        }
    }
    assert_eq!(out, samples());
}

#[test]
fn every_truncation_of_every_body_fails() {
    for msg in samples() {
        let enc = msg.encode();
        let body = &enc[LEN_PREFIX..];
        for cut in 0..body.len() {
            match ControlMessage::decode_body(&body[..cut]) {
                Err(_) => {}
                // The only valid prefix: a request cut right before its optional
                // trailing `client_info`, which is the legacy encoding.
                Ok(ControlMessage::HandshakeReq(r)) if r.client_info.is_empty() => {
                    let ControlMessage::HandshakeReq(full) = &msg else {
                        panic!("{msg:?} cut at {cut} decoded")
                    };
                    assert_eq!(cut, body.len() - 1 - full.client_info.len());
                }
                Ok(other) => panic!("{msg:?} cut at {cut} decoded as {other:?}"),
            }
        }
    }
}

#[test]
fn trailing_bytes_rejected() {
    let enc = ControlMessage::Ping(1).encode();
    let mut body = enc[LEN_PREFIX..].to_vec();
    body.push(0);
    assert_eq!(
        ControlMessage::decode_body(&body),
        Err(DecodeError::TrailingBytes(1))
    );
}

#[test]
fn unknown_tag_rejected() {
    assert_eq!(
        ControlMessage::decode_body(&[0xee]),
        Err(DecodeError::UnknownType(0xee))
    );
}

#[test]
fn oversized_and_zero_length_prefix_rejected() {
    let too_big = u32::try_from(crate::MAX_CONTROL_MESSAGE_LEN + 1).unwrap();
    assert!(matches!(
        ControlMessage::body_len(too_big.to_be_bytes()),
        Err(DecodeError::TooLong { .. })
    ));
    assert!(ControlMessage::body_len([0; 4]).is_err());
    let mut buf = BytesMut::from(&u32::MAX.to_be_bytes()[..]);
    assert!(ControlMessage::try_decode(&mut buf).is_err());
}

#[test]
fn invalid_device_id_rejected() {
    let mut body = BytesMut::new();
    body.put_u8(TAG_HANDSHAKE_REQ);
    body.put_u16(1);
    body.put_u8(3);
    body.put_slice(b"a b");
    body.put_u16(1280);
    assert_eq!(
        ControlMessage::decode_body(&body),
        Err(DecodeError::InvalidField("device_id"))
    );
}

#[test]
fn overlong_device_id_rejected() {
    let mut body = BytesMut::new();
    body.put_u8(TAG_HANDSHAKE_REQ);
    body.put_u16(1);
    body.put_u8(200);
    body.put_slice(&[b'a'; 200]);
    body.put_u16(1280);
    assert!(matches!(
        ControlMessage::decode_body(&body),
        Err(DecodeError::TooLong { len: 200, .. })
    ));
}

#[test]
fn invalid_utf8_reason_rejected() {
    let mut body = BytesMut::new();
    body.put_u8(TAG_HANDSHAKE_REJECT);
    body.put_u16(1);
    body.put_u16(2);
    body.put_slice(&[0xff, 0xfe]);
    assert_eq!(
        ControlMessage::decode_body(&body),
        Err(DecodeError::InvalidUtf8)
    );
}

#[test]
fn invalid_resp_fields_rejected() {
    let mut resp = HandshakeResp {
        assigned_ip: Ipv4Addr::new(10, 0, 0, 2),
        prefix_len: 33,
        server_ip: Ipv4Addr::new(10, 0, 0, 1),
        effective_mtu: 1280,
        keepalive_secs: 10,
    };
    let enc = ControlMessage::HandshakeResp(resp.clone()).encode();
    assert_eq!(
        ControlMessage::decode_body(&enc[LEN_PREFIX..]),
        Err(DecodeError::InvalidField("prefix_len"))
    );
    resp.prefix_len = 24;
    resp.keepalive_secs = 0;
    let enc = ControlMessage::HandshakeResp(resp).encode();
    assert_eq!(
        ControlMessage::decode_body(&enc[LEN_PREFIX..]),
        Err(DecodeError::InvalidField("keepalive_secs"))
    );
}

#[test]
fn handshake_without_client_info_matches_legacy_encoding() {
    // Legacy body: tag, version, device_id, mtu — nothing after.
    let mut body = BytesMut::new();
    body.put_u8(0x01);
    body.put_u16(1);
    body.put_u8(3);
    body.put_slice(b"old");
    body.put_u16(1280);
    let dec = ControlMessage::decode_body(&body).unwrap();
    let ControlMessage::HandshakeReq(req) = &dec else {
        panic!("{dec:?}")
    };
    assert_eq!(req.client_info, "");
    assert_eq!(&dec.encode()[4..], &body[..]);
}

#[test]
fn malformed_client_info_is_rejected() {
    let base = |info: &[u8]| {
        let mut body = BytesMut::new();
        body.put_u8(0x01);
        body.put_u16(1);
        body.put_u8(3);
        body.put_slice(b"dev");
        body.put_u16(1280);
        body.put_u8(u8::try_from(info.len()).unwrap());
        body.put_slice(info);
        body
    };
    let err = |b: BytesMut| ControlMessage::decode_body(&b).unwrap_err();
    assert_eq!(err(base(b"")), DecodeError::InvalidField("client_info"));
    assert_eq!(
        err(base(b"bad\nline")),
        DecodeError::InvalidField("client_info")
    );
    assert!(matches!(
        err(base(&[b'a'; 65])),
        DecodeError::TooLong { .. }
    ));
    let mut truncated = base(b"abc");
    truncated.truncate(truncated.len() - 1);
    assert!(matches!(err(truncated), DecodeError::Truncated { .. }));
}
