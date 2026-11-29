//! `veil server` / `veil client`: load config, build components, run.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use serde::de::DeserializeOwned;
use veil_dataplane::{DeviceError, UtunConfig, UtunDevice};
use veil_node::Assignment;
use veil_node::client::{ClientNode, DeviceFactory};
use veil_node::server::{ServerNode, ServerPolicy};
use veil_proto::config::{ClientConfig, ServerConfig};
use veil_transport::{ClientEndpoint, ServerEndpoint, TlsMaterial};

use crate::shutdown;

/// Reads and parses a TOML config file.
pub fn load<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading config {}", path.display()))?;
    toml::from_str(&text).with_context(|| format!("parsing config {}", path.display()))
}

pub async fn server(path: &Path) -> Result<()> {
    let cfg: ServerConfig = load(path)?;
    cfg.validate().context("invalid server config")?;
    let tls = TlsMaterial::load(&cfg.tls).context("loading TLS material")?;
    let device = UtunDevice::create(&UtunConfig {
        address: cfg.tunnel.address,
        prefix_len: cfg.tunnel.prefix_len,
        mtu: cfg.tunnel.mtu,
        name: None,
    })
    .context("creating utun (are you root?)")?;
    let endpoint = ServerEndpoint::bind(cfg.listen, &tls).context("binding UDP socket")?;
    tracing::info!(listen = %endpoint.local_addr()?, peers = cfg.peers.len(), "server listening");
    let node = ServerNode::new(
        Arc::new(device),
        ServerPolicy::new(cfg.tunnel.clone(), &cfg.peers),
    );
    node.run(endpoint, shutdown::on_signal()).await?;
    Ok(())
}

/// Creates a utun per assignment.
#[derive(Debug)]
struct UtunFactory;

impl DeviceFactory for UtunFactory {
    type Device = UtunDevice;

    fn open(&self, a: &Assignment) -> Result<Arc<UtunDevice>, DeviceError> {
        UtunDevice::create(&UtunConfig {
            address: a.assigned_ip,
            prefix_len: a.prefix_len,
            mtu: a.effective_mtu,
            name: None,
        })
        .map(Arc::new)
    }
}

pub async fn client(path: &Path) -> Result<()> {
    let cfg: ClientConfig = load(path)?;
    cfg.validate().context("invalid client config")?;
    let tls = TlsMaterial::load(&cfg.tls).context("loading TLS material")?;
    let endpoint = ClientEndpoint::new(cfg.server, &tls).context("binding UDP socket")?;
    tracing::info!(server = %cfg.server, device = %cfg.device_id, "client starting");
    let node = ClientNode::new(cfg, UtunFactory);
    node.run(endpoint, shutdown::on_signal()).await?;
    Ok(())
}
