//! Per-OS builder options. The only place that knows platform quirks.

use tun_rs::DeviceBuilder;

use super::TunConfig;
use crate::device::DeviceError;

/// Rejects names the OS would refuse, before touching the system.
pub(super) fn validate_name(name: Option<&str>) -> Result<(), DeviceError> {
    let Some(name) = name else { return Ok(()) };
    if name.is_empty() || name.len() > max_name_len() {
        return Err(DeviceError::InvalidConfig("interface name length"));
    }
    if cfg!(target_os = "macos")
        && !name
            .strip_prefix("utun")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(DeviceError::InvalidConfig(
            "macOS interface name must be utunN",
        ));
    }
    Ok(())
}

fn max_name_len() -> usize {
    if cfg!(windows) { 128 } else { 15 }
}

/// Applies platform-specific options.
pub(super) fn apply(builder: DeviceBuilder, cfg: &TunConfig) -> DeviceBuilder {
    let builder = match &cfg.name {
        Some(name) => builder.name(name.clone()),
        None => builder,
    };
    platform(builder, cfg)
}

#[cfg(target_os = "macos")]
fn platform(builder: DeviceBuilder, _cfg: &TunConfig) -> DeviceBuilder {
    // tun-rs installs the subnet route and strips the utun header by default.
    builder
}

#[cfg(target_os = "windows")]
fn platform(builder: DeviceBuilder, cfg: &TunConfig) -> DeviceBuilder {
    let builder = builder.description("veil tunnel");
    match &cfg.driver_path {
        Some(path) => builder.wintun_file(path.to_string_lossy().into_owned()),
        None => builder,
    }
}

#[cfg(target_os = "linux")]
fn platform(builder: DeviceBuilder, _cfg: &TunConfig) -> DeviceBuilder {
    // Plain IFF_TUN | IFF_NO_PI; GSO offload would change the packet format.
    builder.offload(false)
}
