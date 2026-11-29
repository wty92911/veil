//! macOS `utun` backend.
//!
//! Interface creation, address assignment and the subnet route are handled by
//! `tun-rs`. `tun-rs` also strips/prepends the 4-byte `utun` address-family
//! header (`packet_information` defaults to `false`), so this is the single
//! place where that header is handled and it never leaves this module.
//! Dropping the device closes the control socket; the kernel then destroys the
//! interface together with its addresses and routes.

use std::net::Ipv4Addr;

/// Settings for creating a `utun` interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UtunConfig {
    /// Local tunnel address.
    pub address: Ipv4Addr,
    /// Subnet prefix length; a route for the subnet is installed.
    pub prefix_len: u8,
    /// Interface MTU.
    pub mtu: u16,
    /// Optional explicit name (`utunN`); the kernel picks one if `None`.
    pub name: Option<String>,
}

#[cfg(target_os = "macos")]
mod imp {
    use bytes::{Bytes, BytesMut};
    use tokio::sync::Mutex;

    use super::UtunConfig;
    use crate::device::{DeviceError, PacketDevice};

    /// A macOS `utun` interface (requires root).
    pub struct UtunDevice {
        dev: tun_rs::AsyncDevice,
        rx_buf: Mutex<BytesMut>,
        mtu: u16,
        name: String,
    }

    impl std::fmt::Debug for UtunDevice {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("UtunDevice")
                .field("name", &self.name)
                .field("mtu", &self.mtu)
                .finish_non_exhaustive()
        }
    }

    impl UtunDevice {
        /// Creates and configures the interface.
        ///
        /// # Errors
        /// Fails without root privileges or on invalid configuration.
        pub fn create(cfg: &UtunConfig) -> Result<Self, DeviceError> {
            if cfg.prefix_len > 32 {
                return Err(DeviceError::InvalidConfig("prefix_len"));
            }
            let mut builder = tun_rs::DeviceBuilder::new()
                .ipv4(cfg.address, cfg.prefix_len, None)
                .mtu(cfg.mtu);
            if let Some(name) = &cfg.name {
                builder = builder.name(name.clone());
            }
            let dev = builder.build_async()?;
            let name = dev.name()?;
            tracing::info!(%name, address = %cfg.address, prefix = cfg.prefix_len, mtu = cfg.mtu, "utun up");
            Ok(Self {
                dev,
                rx_buf: Mutex::new(BytesMut::new()),
                mtu: cfg.mtu,
                name,
            })
        }

        /// Kernel-assigned interface name.
        #[must_use]
        pub fn name(&self) -> &str {
            &self.name
        }
    }

    impl PacketDevice for UtunDevice {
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

    impl Drop for UtunDevice {
        fn drop(&mut self) {
            tracing::info!(name = %self.name, "utun down");
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    use bytes::Bytes;

    use super::UtunConfig;
    use crate::device::{DeviceError, PacketDevice};

    /// Placeholder on non-macOS platforms; creation always fails.
    #[derive(Debug)]
    pub struct UtunDevice {
        _private: (),
    }

    impl UtunDevice {
        /// Always returns [`DeviceError::Unsupported`].
        ///
        /// # Errors
        /// Always.
        pub fn create(_cfg: &UtunConfig) -> Result<Self, DeviceError> {
            Err(DeviceError::Unsupported)
        }

        /// Never reachable.
        #[must_use]
        pub fn name(&self) -> &str {
            ""
        }
    }

    impl PacketDevice for UtunDevice {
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
}

pub use imp::UtunDevice;

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use std::net::Ipv4Addr;

    use super::{UtunConfig, UtunDevice};

    /// Needs root: `just test-root`
    #[test]
    #[ignore = "requires root to create a utun interface"]
    fn utun_create_and_drop() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dev = UtunDevice::create(&UtunConfig {
                address: Ipv4Addr::new(10, 254, 0, 1),
                prefix_len: 24,
                mtu: 1280,
                name: None,
            })
            .unwrap();
            assert!(dev.name().starts_with("utun"));
        });
    }
}
