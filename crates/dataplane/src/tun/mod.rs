//! Cross-platform layer-3 TUN device (macOS `utun`, Windows Wintun, Linux
//! `/dev/net/tun`) built on `tun-rs`.
//!
//! One type, [`TunDevice`], one config, [`TunConfig`]. Per-OS differences are
//! confined to [`options`] (builder options) and the `unsupported` fallback.
//!
//! Platform framing never leaves this module: on macOS `tun-rs` strips and
//! prepends the 4-byte `utun` address-family header itself
//! (`packet_information` defaults to `false`); Wintun and Linux `IFF_NO_PI`
//! carry bare IP packets. Dropping the device destroys the interface; the OS
//! removes its addresses and routes with it.

use std::net::Ipv4Addr;
use std::path::PathBuf;

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
mod device;
#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
mod options;
#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
mod unsupported;

#[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
pub use device::TunDevice;
#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
pub use unsupported::TunDevice;

/// Settings for creating a TUN interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunConfig {
    /// Local tunnel address.
    pub address: Ipv4Addr,
    /// Subnet prefix length; a route for the subnet is installed.
    pub prefix_len: u8,
    /// Interface MTU.
    pub mtu: u16,
    /// Interface name; the OS picks one if `None`. macOS requires `utunN`.
    pub name: Option<String>,
    /// Windows: path to `wintun.dll`. Ignored elsewhere.
    pub driver_path: Option<PathBuf>,
}

/// Human-readable hint for the most common creation failure on this OS.
pub const PRIVILEGE_HINT: &str = if cfg!(windows) {
    "run as Administrator (or as a service) and make sure wintun.dll is next to veil.exe or set interface.wintun_dll"
} else {
    "run as root (sudo)"
};

#[cfg(all(
    test,
    any(target_os = "macos", target_os = "windows", target_os = "linux")
))]
mod tests;
