//! Configuration schema with fail-fast validation.
//!
//! Parsing (TOML) happens at the edge (`cli`); this module only defines the
//! types and their semantic validation.

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use serde::Deserialize;
use thiserror::Error;

use crate::{DEFAULT_TUN_MTU, MAX_TUN_MTU, MIN_TUN_MTU, is_valid_device_id};

mod admin;
pub use admin::{AdminConfig, MAX_LABEL_LEN, MIN_TOKEN_LEN, is_valid_label};

/// Semantic configuration error.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// A field is out of range or malformed.
    #[error("invalid `{field}`: {reason}")]
    Invalid {
        /// Dotted field path.
        field: &'static str,
        /// Explanation.
        reason: String,
    },
}

fn invalid(field: &'static str, reason: impl Into<String>) -> ConfigError {
    ConfigError::Invalid {
        field,
        reason: reason.into(),
    }
}

/// Paths to PEM-encoded TLS material.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TlsPaths {
    /// CA certificate used to verify the peer.
    pub ca_cert: PathBuf,
    /// Our own certificate chain.
    pub cert: PathBuf,
    /// Our own private key (must be mode 0600).
    pub key: PathBuf,
}

/// Platform-neutral settings for the local virtual interface.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InterfaceConfig {
    /// Interface name. macOS: must be `utunN`; Windows: adapter name;
    /// Linux: `ifname`. The OS picks one when unset.
    #[serde(default)]
    pub name: Option<String>,
    /// Windows only: path to `wintun.dll` (default: next to the executable /
    /// DLL search path). Ignored on other platforms.
    #[serde(default)]
    pub wintun_dll: Option<PathBuf>,
}

impl InterfaceConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if let Some(name) = &self.name {
            let ok = !name.is_empty()
                && name.len() <= 64
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b' '));
            if !ok {
                return Err(invalid("interface.name", "1..=64 of [A-Za-z0-9 ._-]"));
            }
        }
        Ok(())
    }
}

/// Server-side tunnel interface settings.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TunnelConfig {
    /// Server's own tunnel address.
    pub address: Ipv4Addr,
    /// Tunnel subnet prefix length.
    pub prefix_len: u8,
    /// Inner MTU.
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    /// Keepalive interval announced to clients.
    #[serde(default = "default_keepalive")]
    pub keepalive_secs: u16,
}

/// A client allowed to connect, keyed by certificate identity.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PeerConfig {
    /// Identity in the client certificate SAN.
    pub device_id: String,
    /// Tunnel address assigned to this client.
    pub address: Ipv4Addr,
    /// Human-friendly label shown on the dashboard (see [`is_valid_label`]).
    #[serde(default)]
    pub name: Option<String>,
}

/// Full server configuration.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// UDP socket to listen on.
    pub listen: SocketAddr,
    /// TLS material.
    pub tls: TlsPaths,
    /// Tunnel interface settings.
    pub tunnel: TunnelConfig,
    /// Local interface settings.
    #[serde(default)]
    pub interface: InterfaceConfig,
    /// Allowed clients.
    #[serde(default)]
    pub peers: Vec<PeerConfig>,
    /// Optional web dashboard / admin API (off when absent).
    #[serde(default)]
    pub admin: Option<AdminConfig>,
}

/// Reconnect backoff settings.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReconnectConfig {
    /// First retry delay.
    #[serde(default = "default_initial_ms")]
    pub initial_ms: u64,
    /// Upper bound for the retry delay.
    #[serde(default = "default_max_ms")]
    pub max_ms: u64,
}

impl Default for ReconnectConfig {
    fn default() -> Self {
        Self {
            initial_ms: default_initial_ms(),
            max_ms: default_max_ms(),
        }
    }
}

/// Full client configuration.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    /// Server UDP address.
    pub server: SocketAddr,
    /// Name the server certificate must be valid for.
    pub server_name: String,
    /// Our identity; must match our certificate.
    pub device_id: String,
    /// Inner MTU we request.
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    /// TLS material.
    pub tls: TlsPaths,
    /// Reconnect backoff.
    #[serde(default)]
    pub reconnect: ReconnectConfig,
    /// Local interface settings.
    #[serde(default)]
    pub interface: InterfaceConfig,
}

fn default_mtu() -> u16 {
    DEFAULT_TUN_MTU
}
fn default_keepalive() -> u16 {
    15
}
fn default_initial_ms() -> u64 {
    500
}
fn default_max_ms() -> u64 {
    30_000
}

fn check_mtu(field: &'static str, mtu: u16) -> Result<(), ConfigError> {
    if (MIN_TUN_MTU..=MAX_TUN_MTU).contains(&mtu) {
        Ok(())
    } else {
        Err(invalid(
            field,
            format!("{mtu} not in {MIN_TUN_MTU}..={MAX_TUN_MTU}"),
        ))
    }
}

/// Returns the network mask for `prefix_len` (0..=32).
#[must_use]
pub fn prefix_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix_len.min(32)))
    }
}

/// Returns `true` if `addr` is a usable host address in `net/prefix_len`.
#[must_use]
pub fn is_host_in_subnet(addr: Ipv4Addr, net: Ipv4Addr, prefix_len: u8) -> bool {
    let mask = prefix_mask(prefix_len);
    let a = u32::from(addr);
    if a & mask != u32::from(net) & mask {
        return false;
    }
    if prefix_len >= 31 {
        return true;
    }
    let host = a & !mask;
    host != 0 && host != !mask
}

impl TunnelConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if !(8..=30).contains(&self.prefix_len) {
            return Err(invalid("tunnel.prefix_len", "must be in 8..=30"));
        }
        if !is_host_in_subnet(self.address, self.address, self.prefix_len) {
            return Err(invalid("tunnel.address", "is a network/broadcast address"));
        }
        check_mtu("tunnel.mtu", self.mtu)?;
        if self.keepalive_secs == 0 {
            return Err(invalid("tunnel.keepalive_secs", "must be > 0"));
        }
        Ok(())
    }
}

impl ServerConfig {
    /// Validates semantic constraints.
    ///
    /// # Errors
    /// Returns the first violated constraint.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.tunnel.validate()?;
        self.interface.validate()?;
        if let Some(admin) = &self.admin {
            admin.validate()?;
        }
        validate_peers(&self.tunnel, &self.peers)
    }
}

/// Validates a peer table against the tunnel subnet: unique valid ids, unique
/// host addresses inside the subnet (never the server's own), valid labels.
/// Used for the config file and for live edits from the admin API.
///
/// # Errors
/// Returns the first violated constraint.
pub fn validate_peers(tunnel: &TunnelConfig, peers: &[PeerConfig]) -> Result<(), ConfigError> {
    let mut ids = HashSet::new();
    let mut addrs = HashSet::from([tunnel.address]);
    for p in peers {
        if !is_valid_device_id(&p.device_id) {
            return Err(invalid("peers.device_id", p.device_id.clone()));
        }
        if !ids.insert(p.device_id.as_str()) {
            return Err(invalid(
                "peers.device_id",
                format!("duplicate {}", p.device_id),
            ));
        }
        if !is_host_in_subnet(p.address, tunnel.address, tunnel.prefix_len) {
            return Err(invalid(
                "peers.address",
                format!("{} outside tunnel subnet", p.address),
            ));
        }
        if !addrs.insert(p.address) {
            let what = if p.address == tunnel.address {
                "is the server address"
            } else {
                "is already assigned"
            };
            return Err(invalid("peers.address", format!("{} {what}", p.address)));
        }
        if p.name.as_deref().is_some_and(|n| !is_valid_label(n)) {
            return Err(invalid(
                "peers.name",
                format!("1..={MAX_LABEL_LEN} printable characters"),
            ));
        }
    }
    Ok(())
}

/// First free host address in the tunnel subnet (server and `peers` excluded).
#[must_use]
pub fn next_free_address(tunnel: &TunnelConfig, peers: &[PeerConfig]) -> Option<Ipv4Addr> {
    let mask = prefix_mask(tunnel.prefix_len);
    let net = u32::from(tunnel.address) & mask;
    let used: HashSet<Ipv4Addr> = peers.iter().map(|p| p.address).collect();
    (net.saturating_add(1)..(net | !mask))
        .map(Ipv4Addr::from)
        .find(|a| *a != tunnel.address && !used.contains(a))
}

impl ClientConfig {
    /// Validates semantic constraints.
    ///
    /// # Errors
    /// Returns the first violated constraint.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !is_valid_device_id(&self.device_id) {
            return Err(invalid("device_id", "must be 1..=64 of [A-Za-z0-9._-]"));
        }
        if self.server_name.is_empty() {
            return Err(invalid("server_name", "must not be empty"));
        }
        check_mtu("mtu", self.mtu)?;
        self.interface.validate()?;
        let r = self.reconnect;
        if r.initial_ms == 0 || r.initial_ms > r.max_ms {
            return Err(invalid("reconnect", "need 0 < initial_ms <= max_ms"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
