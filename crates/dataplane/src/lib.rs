//! Data plane for veil: the [`PacketDevice`] abstraction, its macOS `utun`
//! implementation, an in-memory [`ChannelDevice`] for tests, and IP helpers.
//!
//! All devices exchange *raw IP packets*. Platform framing (the 4-byte
//! address-family header of macOS `utun`) never leaves this crate.

mod channel;
mod device;
pub mod packet;
mod utun;

pub use channel::{ChannelDevice, ChannelPeer};
pub use device::{DeviceError, PacketDevice};
pub use utun::{UtunConfig, UtunDevice};
