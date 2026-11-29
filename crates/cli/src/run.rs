//! `veil server` / `veil client`: load config, build components, run until
//! the given token is cancelled. Shared by the console and service hosts.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use serde::de::DeserializeOwned;
use tokio_util::sync::CancellationToken;
use veil_dataplane::{DeviceError, PRIVILEGE_HINT, TunConfig, TunDevice};
use veil_node::Assignment;
use veil_node::client::{ClientNode, DeviceFactory};
use veil_node::server::{ServerNode, ServerPolicy};
use veil_proto::config::{ClientConfig, InterfaceConfig, ServerConfig};
use veil_transport::{ClientEndpoint, ServerEndpoint, TlsMaterial};

/// Which engine to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Role {
    /// `veil server`.
    Server,
    /// `veil client`.
    Client,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Client => "client",
        }
    }
}

/// Reads and parses a TOML config file.
pub fn load<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading config {}", path.display()))?;
    toml::from_str(&text).with_context(|| format!("parsing config {}", path.display()))
}

/// Validates the config for `role` and loads its TLS material (including the
/// key-permission check) without touching the network or creating interfaces.
pub fn check_config(role: Role, path: &Path) -> Result<()> {
    let tls = match role {
        Role::Server => {
            let cfg: ServerConfig = load(path)?;
            cfg.validate().context("invalid server config")?;
            cfg.tls
        }
        Role::Client => {
            let cfg: ClientConfig = load(path)?;
            cfg.validate().context("invalid client config")?;
            cfg.tls
        }
    };
    TlsMaterial::load(&tls).context("loading TLS material")?;
    tracing::info!(role = role.as_str(), config = %path.display(), "config OK");
    Ok(())
}

pub async fn run_role(role: Role, path: &Path, cancel: CancellationToken) -> Result<()> {
    tracing::info!(
        role = role.as_str(),
        version = env!("CARGO_PKG_VERSION"),
        "veil starting"
    );
    match role {
        Role::Server => server(path, cancel).await,
        Role::Client => client(path, cancel).await,
    }
}

fn tun_config(
    address: std::net::Ipv4Addr,
    prefix_len: u8,
    mtu: u16,
    iface: &InterfaceConfig,
) -> TunConfig {
    TunConfig {
        address,
        prefix_len,
        mtu,
        name: iface.name.clone(),
        driver_path: iface.wintun_dll.clone(),
    }
}

async fn server(path: &Path, cancel: CancellationToken) -> Result<()> {
    let cfg: ServerConfig = load(path)?;
    cfg.validate().context("invalid server config")?;
    let tls = TlsMaterial::load(&cfg.tls).context("loading TLS material")?;
    let t = &cfg.tunnel;
    let device = TunDevice::create(&tun_config(t.address, t.prefix_len, t.mtu, &cfg.interface))
        .with_context(|| format!("creating tun interface ({PRIVILEGE_HINT})"))?;
    let endpoint = ServerEndpoint::bind(cfg.listen, &tls).context("binding UDP socket")?;
    tracing::info!(listen = %endpoint.local_addr()?, peers = cfg.peers.len(), "server listening");
    let node = ServerNode::new(
        Arc::new(device),
        ServerPolicy::new(cfg.tunnel.clone(), &cfg.peers),
    );
    let dashboard = match &cfg.admin {
        Some(admin) => {
            let listener = veil_admin::bind(admin)
                .await
                .with_context(|| format!("binding dashboard on {}", admin.listen))?;
            let store = veil_admin::ConfigStore::new(path);
            Some((
                listener,
                veil_admin::router(Arc::new(node.clone()), store, admin),
            ))
        }
        None => None,
    };
    // The dashboard lives exactly as long as the engine.
    let dashboard_cancel = cancel.child_token();
    let engine = async {
        let result = node.run(endpoint, cancel).await;
        dashboard_cancel.cancel();
        result
    };
    let web = async {
        if let Some((listener, app)) = dashboard
            && let Err(e) = veil_admin::serve(listener, app, dashboard_cancel.clone()).await
        {
            tracing::error!(error = %e, "dashboard stopped");
        }
    };
    let (result, ()) = tokio::join!(engine, web);
    result?;
    Ok(())
}

/// Creates a TUN interface per assignment.
#[derive(Debug)]
struct TunFactory {
    iface: InterfaceConfig,
}

impl DeviceFactory for TunFactory {
    type Device = TunDevice;

    fn open(&self, a: &Assignment) -> Result<Arc<TunDevice>, DeviceError> {
        TunDevice::create(&tun_config(
            a.assigned_ip,
            a.prefix_len,
            a.effective_mtu,
            &self.iface,
        ))
        .inspect_err(
            |e| tracing::error!(error = %e, hint = PRIVILEGE_HINT, "creating tun interface"),
        )
        .map(Arc::new)
    }
}

async fn client(path: &Path, cancel: CancellationToken) -> Result<()> {
    let cfg: ClientConfig = load(path)?;
    cfg.validate().context("invalid client config")?;
    let tls = TlsMaterial::load(&cfg.tls).context("loading TLS material")?;
    let endpoint = ClientEndpoint::new(cfg.server, &tls).context("binding UDP socket")?;
    tracing::info!(server = %cfg.server, device = %cfg.device_id, "client starting");
    let factory = TunFactory {
        iface: cfg.interface.clone(),
    };
    let node = ClientNode::new(cfg, factory);
    node.run(endpoint, cancel).await?;
    Ok(())
}
