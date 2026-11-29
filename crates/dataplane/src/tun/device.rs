//! `tun-rs` backed implementation shared by all supported platforms.

use bytes::{Bytes, BytesMut};
use tokio::sync::Mutex;

use super::{TunConfig, options};
use crate::device::{DeviceError, PacketDevice};

/// A live TUN interface (requires root / Administrator).
pub struct TunDevice {
    dev: tun_rs::AsyncDevice,
    rx_buf: Mutex<BytesMut>,
    mtu: u16,
    name: String,
}

impl std::fmt::Debug for TunDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunDevice")
            .field("name", &self.name)
            .field("mtu", &self.mtu)
            .finish_non_exhaustive()
    }
}

impl TunDevice {
    /// Creates and configures the interface.
    ///
    /// # Errors
    /// Fails without sufficient privileges, if the driver is missing
    /// (Windows), or on invalid configuration.
    pub fn create(cfg: &TunConfig) -> Result<Self, DeviceError> {
        if !(1..=32).contains(&cfg.prefix_len) {
            return Err(DeviceError::InvalidConfig("prefix_len"));
        }
        options::validate_name(cfg.name.as_deref())?;
        let builder = tun_rs::DeviceBuilder::new()
            .ipv4(cfg.address, cfg.prefix_len, None)
            .mtu(cfg.mtu);
        let dev = options::apply(builder, cfg).build_async()?;
        let name = dev.name()?;
        tracing::info!(%name, address = %cfg.address, prefix = cfg.prefix_len, mtu = cfg.mtu, "tun up");
        Ok(Self {
            dev,
            rx_buf: Mutex::new(BytesMut::new()),
            mtu: cfg.mtu,
            name,
        })
    }

    /// OS interface name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl PacketDevice for TunDevice {
    async fn recv_packet(&self) -> Result<Bytes, DeviceError> {
        // Reuse one receive buffer; split() hands out the filled prefix.
        let mut buf = self.rx_buf.lock().await;
        let want = usize::from(self.mtu).max(1500) + 64;
        buf.clear();
        buf.resize(want, 0);
        let n = self.dev.recv(&mut buf).await?;
        buf.truncate(n);
        Ok(buf.split().freeze())
    }

    async fn send_packet(&self, packet: Bytes) -> Result<(), DeviceError> {
        self.dev.send(&packet).await?;
        Ok(())
    }

    fn mtu(&self) -> u16 {
        self.mtu
    }
}

impl Drop for TunDevice {
    fn drop(&mut self) {
        tracing::info!(name = %self.name, "tun down");
    }
}
