use std::net::Ipv4Addr;

use bytes::{BufMut, BytesMut};

use super::*;

fn samples() -> Vec<ControlMessage> {
    vec![
        ControlMessage::HandshakeReq(HandshakeReq {
            version: 1,
            device_id: "laptop-01".into(),
            requested_mtu: 1280,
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
            assert!(
                ControlMessage::decode_body(&body[..cut]).is_err(),
                "{msg:?} cut at {cut} decoded"
            );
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
