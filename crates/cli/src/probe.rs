//! `veil probe`: create a TUN interface and answer pings for a fake peer.

use std::net::Ipv4Addr;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use veil_dataplane::{PRIVILEGE_HINT, TunConfig, TunDevice};

use crate::platform;

fn parse_cidr(s: &str) -> Result<(Ipv4Addr, u8)> {
    let (ip, prefix) = s
        .split_once('/')
        .context("expected ADDR/PREFIX, e.g. 10.10.0.1/24")?;
    let ip: Ipv4Addr = ip.parse().context("invalid address")?;
    let prefix: u8 = prefix.parse().context("invalid prefix")?;
    if !(8..=30).contains(&prefix) {
        bail!("prefix must be in 8..=30");
    }
    Ok((ip, prefix))
}

pub async fn run(
    addr: &str,
    peer: Ipv4Addr,
    mtu: u16,
    name: Option<String>,
    driver_path: Option<PathBuf>,
) -> Result<()> {
    let (address, prefix_len) = parse_cidr(addr)?;
    if !veil_proto::config::is_host_in_subnet(peer, address, prefix_len) || peer == address {
        bail!("--peer {peer} must be another host in {addr}");
    }
    let device = TunDevice::create(&TunConfig {
        address,
        prefix_len,
        mtu,
        name,
        driver_path,
    })
    .with_context(|| format!("creating tun interface ({PRIVILEGE_HINT})"))?;
    tracing::info!(iface = device.name(), %peer, "probe ready: run `ping {peer}` in another terminal");
    let cancel = platform::shutdown_on_signal();
    let replies = veil_node::probe::run_probe(&device, peer, &cancel).await?;
    tracing::info!(replies, "probe finished");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::parse_cidr;

    #[test]
    fn cidr_parsing() {
        assert_eq!(
            parse_cidr("10.10.0.1/24").unwrap(),
            ("10.10.0.1".parse().unwrap(), 24)
        );
        assert!(parse_cidr("10.10.0.1").is_err());
        assert!(parse_cidr("10.10.0.1/31").is_err());
        assert!(parse_cidr("x/24").is_err());
    }
}
