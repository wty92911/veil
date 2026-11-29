//! The packet device abstraction shared by every backend.

use std::future::Future;

use bytes::Bytes;
use thiserror::Error;

/// Errors raised by a [`PacketDevice`].
#[derive(Debug, Error)]
pub enum DeviceError {
    /// The device has been closed; no further packets will flow.
    #[error("device closed")]
    Closed,
    /// The backend is not available on this platform.
    #[error("packet device unsupported on this platform")]
    Unsupported,
    /// Configuration was rejected.
    #[error("invalid device config: {0}")]
    InvalidConfig(&'static str),
    /// Underlying OS error.
    #[error("device io: {0}")]
    Io(#[from] std::io::Error),
}

/// A layer-3 virtual interface carrying raw IPv4/IPv6 packets.
///
/// Implementations must allow one concurrent reader and one concurrent writer
/// (`recv_packet` and `send_packet` may be awaited at the same time from two
/// tasks).
pub trait PacketDevice: Send + Sync + 'static {
    /// Receives the next packet written by the OS into the interface.
    fn recv_packet(&self) -> impl Future<Output = Result<Bytes, DeviceError>> + Send;

    /// Delivers a packet to the OS network stack.
    fn send_packet(&self, packet: Bytes) -> impl Future<Output = Result<(), DeviceError>> + Send;

    /// Interface MTU.
    fn mtu(&self) -> u16;
}
