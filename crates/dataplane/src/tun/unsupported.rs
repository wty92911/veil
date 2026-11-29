//! Fallback for platforms without a TUN backend: compiles, never works.

use bytes::Bytes;

use super::TunConfig;
use crate::device::{DeviceError, PacketDevice};

/// Placeholder; creation always fails with [`DeviceError::Unsupported`].
#[derive(Debug)]
pub struct TunDevice {
    _private: (),
}

impl TunDevice {
    /// Always fails.
    ///
    /// # Errors
    /// Always returns [`DeviceError::Unsupported`].
    pub fn create(_cfg: &TunConfig) -> Result<Self, DeviceError> {
        Err(DeviceError::Unsupported)
    }

    /// Never reachable.
    #[must_use]
    pub fn name(&self) -> &str {
        ""
    }
}

impl PacketDevice for TunDevice {
    async fn recv_packet(&self) -> Result<Bytes, DeviceError> {
        Err(DeviceError::Unsupported)
    }

    async fn send_packet(&self, _packet: Bytes) -> Result<(), DeviceError> {
        Err(DeviceError::Unsupported)
    }

    fn mtu(&self) -> u16 {
        0
    }
}
