//! Packet pumps shared by server and client sessions (the hot path).
//!
//! Rules: no allocation besides the frame itself, no `format!`, per-packet
//! logging at `trace!` only.

use std::net::{IpAddr, Ipv4Addr};

use bytes::Bytes;
use veil_dataplane::PacketDevice;
use veil_dataplane::packet::inspect;
use veil_proto::DataFrame;
use veil_transport::{SendFrameError, Tunnel};

use crate::error::NodeError;
use crate::stats::{Stats, bump};

/// Forwards frames from `tunnel` into `device` until either side fails.
///
/// If `expect_src` is set, packets whose IPv4 source differs are dropped
/// (anti-spoofing on the server).
pub(crate) async fn tunnel_to_device<D: PacketDevice>(
    tunnel: &Tunnel,
    device: &D,
    mtu: u16,
    expect_src: Option<Ipv4Addr>,
    stats: &Stats,
) -> Result<(), NodeError> {
    loop {
        let datagram = tunnel.recv_frame().await?;
        let Ok(DataFrame::IpPacket(packet)) = DataFrame::decode(&datagram) else {
            bump(&stats.dropped_malformed);
            tracing::trace!("dropping undecodable frame");
            continue;
        };
        if packet.len() > usize::from(mtu) {
            bump(&stats.dropped_too_large);
            continue;
        }
        if let Some(src) = expect_src {
            match inspect(&packet) {
                Some(info) if info.src == IpAddr::V4(src) => {}
                Some(_) => {
                    bump(&stats.dropped_spoofed);
                    tracing::trace!("dropping spoofed packet");
                    continue;
                }
                None => {
                    bump(&stats.dropped_malformed);
                    continue;
                }
            }
        }
        device.send_packet(packet).await?;
        bump(&stats.rx_packets);
    }
}

/// Forwards packets from `device` into `tunnel` until either side fails.
pub(crate) async fn device_to_tunnel<D: PacketDevice>(
    device: &D,
    tunnel: &Tunnel,
    mtu: u16,
    stats: &Stats,
) -> Result<(), NodeError> {
    loop {
        let packet = device.recv_packet().await?;
        forward_packet(tunnel, &packet, mtu, stats)?;
    }
}

/// Sends one packet. Non-fatal drops are counted; only a closed connection
/// is returned as an error.
pub(crate) fn forward_packet(
    tunnel: &Tunnel,
    packet: &Bytes,
    mtu: u16,
    stats: &Stats,
) -> Result<(), NodeError> {
    if packet.is_empty() {
        return Ok(());
    }
    if packet.len() > usize::from(mtu) {
        bump(&stats.dropped_too_large);
        return Ok(());
    }
    match tunnel.send_frame(DataFrame::encode_ip(packet)) {
        Ok(()) => {
            bump(&stats.tx_packets);
            Ok(())
        }
        Err(SendFrameError::TooLarge) => {
            bump(&stats.dropped_too_large);
            Ok(())
        }
        Err(SendFrameError::Unsupported) => Err(NodeError::Protocol("datagrams unavailable")),
        Err(SendFrameError::Closed) => Err(NodeError::PeerClosed),
    }
}
