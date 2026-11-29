use std::net::Ipv4Addr;

use super::{TunConfig, TunDevice};
use crate::device::DeviceError;

fn cfg(name: Option<&str>) -> TunConfig {
    TunConfig {
        address: Ipv4Addr::new(10, 254, 0, 1),
        prefix_len: 24,
        mtu: 1280,
        name: name.map(str::to_owned),
        driver_path: None,
    }
}

#[test]
fn invalid_names_rejected_without_privileges() {
    let too_long = "x".repeat(200);
    assert!(matches!(
        TunDevice::create(&cfg(Some(&too_long))),
        Err(DeviceError::InvalidConfig(_))
    ));
    if cfg!(target_os = "macos") {
        assert!(matches!(
            TunDevice::create(&cfg(Some("veil0"))),
            Err(DeviceError::InvalidConfig(_))
        ));
    }
}

/// Needs root / Administrator: `just test-root`.
#[test]
#[ignore = "requires root/Administrator to create a TUN interface"]
fn tun_create_and_drop() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let dev = TunDevice::create(&cfg(None)).unwrap();
        assert_ne!(dev.name(), "");
    });
}
