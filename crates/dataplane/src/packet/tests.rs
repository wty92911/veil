use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::*;

const A: Ipv4Addr = Ipv4Addr::new(10, 10, 0, 1);
const B: Ipv4Addr = Ipv4Addr::new(10, 10, 0, 2);

#[test]
fn inspect_ipv4() {
    let p = build_icmpv4_echo(A, B, 1, 1, b"hi", true);
    let info = inspect(&p).unwrap();
    assert_eq!(info.src, IpAddr::V4(A));
    assert_eq!(info.dst, IpAddr::V4(B));
}

#[test]
fn inspect_ipv6() {
    let mut p = vec![0u8; 40];
    p[0] = 0x60;
    p[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
    p[24..40].copy_from_slice(&Ipv6Addr::UNSPECIFIED.octets());
    let info = inspect(&p).unwrap();
    assert_eq!(info.src, IpAddr::V6(Ipv6Addr::LOCALHOST));
    assert!(inspect(&p[..39]).is_none());
}

#[test]
fn inspect_rejects_garbage() {
    assert!(inspect(&[]).is_none());
    assert!(inspect(&[0x45, 0, 0]).is_none());
    assert!(inspect(&[0x10; 40]).is_none());
    let mut p = build_icmpv4_echo(A, B, 1, 1, b"", true).to_vec();
    p[0] = 0x44; // IHL 16 < 20
    assert!(inspect(&p).is_none());
    let mut p = build_icmpv4_echo(A, B, 1, 1, b"", true).to_vec();
    p[3] = 200; // total length beyond buffer
    assert!(inspect(&p).is_none());
}

#[test]
fn built_packets_have_valid_checksums() {
    let p = build_icmpv4_echo(A, B, 7, 9, b"payload", true);
    assert_eq!(internet_checksum(&p[..20]), 0);
    assert_eq!(internet_checksum(&p[20..]), 0);
}

#[test]
fn checksum_known_vector() {
    // RFC 1071 example words: 0x0001 0xf203 0xf4f5 0xf6f7 -> sum 0xddf2 -> !0xddf2
    let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
    assert_eq!(internet_checksum(&data), !0xddf2);
    assert_eq!(internet_checksum(&[0xff]), !0xff00);
}

#[test]
fn reflect_produces_reply() {
    let req = build_icmpv4_echo(A, B, 42, 3, b"abcdef", true);
    let reply = reflect_icmpv4_echo(&req, B).unwrap();
    let expected = build_icmpv4_echo(B, A, 42, 3, b"abcdef", false);
    assert_eq!(reply, expected);
}

#[test]
fn reflect_ignores_other_traffic() {
    let req = build_icmpv4_echo(A, B, 1, 1, b"", true);
    assert!(reflect_icmpv4_echo(&req, A).is_none());
    let reply = build_icmpv4_echo(A, B, 1, 1, b"", false);
    assert!(reflect_icmpv4_echo(&reply, B).is_none());
    let mut udp = req.to_vec();
    udp[9] = PROTO_UDP;
    assert!(reflect_icmpv4_echo(&udp, B).is_none());
}
