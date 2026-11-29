//! Data plane for veil: the [`PacketDevice`] abstraction, the cross-platform
//! [`TunDevice`] (macOS `utun`, Windows Wintun, Linux tun), an in-memory
//! [`ChannelDevice`] for tests, and IP helpers.
//!
//! All devices exchange *raw IP packets*. Platform framing (e.g. the 4-byte
//! address-family header of macOS `utun`) never leaves this crate.

mod channel;
mod device;
pub mod packet;
mod tun;

pub use channel::{ChannelDevice, ChannelPeer};
pub use device::{DeviceError, PacketDevice};
pub use tun::{PRIVILEGE_HINT, TunConfig, TunDevice};
