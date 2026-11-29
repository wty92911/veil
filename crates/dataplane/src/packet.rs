//! Minimal, allocation-free IP header inspection plus ICMP echo helpers (IPv4).

mod icmp;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub use icmp::{build_icmpv4_echo, reflect_icmpv4_echo};

/// IPv4 protocol number for ICMP.
pub const PROTO_ICMP: u8 = 1;
/// IPv4 protocol number for UDP.
pub const PROTO_UDP: u8 = 17;

const IPV4_MIN_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;

/// Addressing summary of a raw IP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketInfo {
    /// Source address.
    pub src: IpAddr,
    /// Destination address.
    pub dst: IpAddr,
}

/// Parses the source and destination of a raw IPv4/IPv6 packet.
///
/// Returns `None` for packets that are too short, carry an unknown version,
/// or whose IPv4 header length / total length fields are inconsistent.
#[must_use]
pub fn inspect(packet: &[u8]) -> Option<PacketInfo> {
    match packet.first()? >> 4 {
        4 => inspect_v4(packet),
        6 => inspect_v6(packet),
        _ => None,
    }
}

fn inspect_v4(p: &[u8]) -> Option<PacketInfo> {
    let ihl = usize::from(p.first()? & 0x0f) * 4;
    let total = usize::from(u16::from_be_bytes([*p.get(2)?, *p.get(3)?]));
    if ihl < IPV4_MIN_HEADER || total < ihl || p.len() < total {
        return None;
    }
    let src: [u8; 4] = p.get(12..16)?.try_into().ok()?;
    let dst: [u8; 4] = p.get(16..20)?.try_into().ok()?;
    Some(PacketInfo {
        src: IpAddr::V4(Ipv4Addr::from(src)),
        dst: IpAddr::V4(Ipv4Addr::from(dst)),
    })
}

fn inspect_v6(p: &[u8]) -> Option<PacketInfo> {
    if p.len() < IPV6_HEADER {
        return None;
    }
    let src: [u8; 16] = p.get(8..24)?.try_into().ok()?;
    let dst: [u8; 16] = p.get(24..40)?.try_into().ok()?;
    Some(PacketInfo {
        src: IpAddr::V6(Ipv6Addr::from(src)),
        dst: IpAddr::V6(Ipv6Addr::from(dst)),
    })
}

/// RFC 1071 internet checksum over `data`.
#[must_use]
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([c[0], c[1]])));
    }
    if let [last] = chunks.remainder() {
        sum = sum.wrapping_add(u32::from(*last) << 8);
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    // Truncation is the point: the folded sum fits in 16 bits.
    #[allow(clippy::cast_possible_truncation)]
    let folded = sum as u16;
    !folded
}

#[cfg(test)]
mod tests;
