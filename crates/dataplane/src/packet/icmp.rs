//! ICMP (IPv4) echo construction and in-place reflection (used by `veil probe`).

use std::net::Ipv4Addr;

use bytes::{BufMut, Bytes, BytesMut};

use super::{IPV4_MIN_HEADER, PROTO_ICMP, internet_checksum};

const ICMP_ECHO_REPLY: u8 = 0;
const ICMP_ECHO_REQUEST: u8 = 8;
const ICMP_HEADER: usize = 8;

/// Builds an IPv4 ICMP echo request (`request = true`) or reply.
#[must_use]
pub fn build_icmpv4_echo(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    ident: u16,
    seq: u16,
    payload: &[u8],
    request: bool,
) -> Bytes {
    let total = IPV4_MIN_HEADER + ICMP_HEADER + payload.len();
    let total16 = u16::try_from(total).unwrap_or(u16::MAX);
    let mut p = BytesMut::with_capacity(total);
    p.put_u8(0x45);
    p.put_u8(0);
    p.put_u16(total16);
    p.put_u16(ident);
    p.put_u16(0x4000); // DF
    p.put_u8(64);
    p.put_u8(PROTO_ICMP);
    p.put_u16(0);
    p.put_slice(&src.octets());
    p.put_slice(&dst.octets());
    let ip_csum = internet_checksum(&p[..IPV4_MIN_HEADER]);
    p[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    p.put_u8(if request {
        ICMP_ECHO_REQUEST
    } else {
        ICMP_ECHO_REPLY
    });
    p.put_u8(0);
    p.put_u16(0);
    p.put_u16(ident);
    p.put_u16(seq);
    p.put_slice(payload);
    let icmp_csum = internet_checksum(&p[IPV4_MIN_HEADER..]);
    p[IPV4_MIN_HEADER + 2..IPV4_MIN_HEADER + 4].copy_from_slice(&icmp_csum.to_be_bytes());
    p.freeze()
}

/// If `packet` is an IPv4 ICMP echo request addressed to `target`, returns the
/// matching echo reply (addresses swapped, checksums recomputed).
#[must_use]
pub fn reflect_icmpv4_echo(packet: &[u8], target: Ipv4Addr) -> Option<Bytes> {
    let info = super::inspect(packet)?;
    if info.dst != std::net::IpAddr::V4(target) {
        return None;
    }
    let ihl = usize::from(packet.first()? & 0x0f) * 4;
    let total = usize::from(u16::from_be_bytes([*packet.get(2)?, *packet.get(3)?]));
    if *packet.get(9)? != PROTO_ICMP || total < ihl + ICMP_HEADER {
        return None;
    }
    if *packet.get(ihl)? != ICMP_ECHO_REQUEST || *packet.get(ihl + 1)? != 0 {
        return None;
    }
    let mut out = BytesMut::from(packet.get(..total)?);
    // swap src/dst
    let (src, dst) = (packet.get(12..16)?, packet.get(16..20)?);
    out.get_mut(12..16)?.copy_from_slice(dst);
    out.get_mut(16..20)?.copy_from_slice(src);
    *out.get_mut(8)? = 64; // fresh TTL
    out.get_mut(10..12)?.copy_from_slice(&[0, 0]);
    let ip_csum = internet_checksum(out.get(..ihl)?);
    out.get_mut(10..12)?.copy_from_slice(&ip_csum.to_be_bytes());
    *out.get_mut(ihl)? = ICMP_ECHO_REPLY;
    out.get_mut(ihl + 2..ihl + 4)?.copy_from_slice(&[0, 0]);
    let icmp_csum = internet_checksum(out.get(ihl..)?);
    out.get_mut(ihl + 2..ihl + 4)?
        .copy_from_slice(&icmp_csum.to_be_bytes());
    Some(out.freeze())
}
