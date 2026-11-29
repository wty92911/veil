//! Read-only views of the running server and live peer-table edits, for the
//! dashboard (`veil-admin`). Nothing here touches the data-plane hot path.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, SystemTime};

use veil_dataplane::PacketDevice;
use veil_proto::config::{ConfigError, PeerConfig, TunnelConfig, validate_peers};
use veil_transport::CloseCode;

use super::ServerNode;
use crate::stats::StatsSnapshot;

/// Whole-network snapshot.
#[derive(Debug, Clone)]
pub struct NetworkView {
    /// Server tunnel settings (address, subnet, MTU, keepalive).
    pub tunnel: TunnelConfig,
    /// When this server process started serving.
    pub started_at: SystemTime,
    /// Node-wide traffic and drop counters.
    pub totals: StatsSnapshot,
    /// Every configured device, in config order.
    pub devices: Vec<DeviceView>,
}

/// One configured device.
#[derive(Debug, Clone)]
pub struct DeviceView {
    /// Certificate identity.
    pub device_id: String,
    /// Dashboard label.
    pub name: Option<String>,
    /// Assigned tunnel address.
    pub address: Ipv4Addr,
    /// When the last session ended (`None`: never, or online now).
    pub last_seen: Option<SystemTime>,
    /// The live session, if connected.
    pub session: Option<SessionView>,
}

/// A live session.
#[derive(Debug, Clone)]
pub struct SessionView {
    /// Client's public UDP address.
    pub remote: SocketAddr,
    /// When the session was established.
    pub connected_at: SystemTime,
    /// Smoothed QUIC round-trip time.
    pub rtt: Duration,
    /// Negotiated inner MTU.
    pub mtu: u16,
    /// Platform string the client reported (may be empty).
    pub client_info: String,
    /// This session's traffic (rx = from the client, tx = to the client).
    pub stats: StatsSnapshot,
}

/// What a peer-table replacement did to a live session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerChange {
    /// The device's address changed; it was disconnected to reconnect.
    Moved(String),
    /// The device was removed; it was disconnected.
    Removed(String),
}

impl<D: PacketDevice> ServerNode<D> {
    /// Snapshot of the network for the dashboard.
    #[must_use]
    pub fn view(&self) -> NetworkView {
        let s = &self.shared;
        let routes = s.routes.all();
        let devices = s
            .peers
            .list()
            .into_iter()
            .map(|p| {
                let session = routes
                    .iter()
                    .find(|(ip, r)| *ip == p.address && r.tunnel.peer_id() == p.device_id)
                    .map(|(_, r)| SessionView {
                        remote: r.tunnel.remote_addr(),
                        connected_at: r.connected_at,
                        rtt: r.tunnel.rtt(),
                        mtu: r.mtu,
                        client_info: r.client_info.to_string(),
                        stats: r.stats.snapshot(),
                    });
                DeviceView {
                    last_seen: s.peers.last_seen(&p.device_id),
                    device_id: p.device_id,
                    name: p.name,
                    address: p.address,
                    session,
                }
            })
            .collect();
        NetworkView {
            tunnel: s.policy.tunnel().clone(),
            started_at: s.started_at,
            totals: s.stats.snapshot(),
            devices,
        }
    }

    /// Current peer table, in config order.
    #[must_use]
    pub fn peers(&self) -> Vec<PeerConfig> {
        self.shared.peers.list()
    }

    /// Replaces the peer table at runtime. Sessions of removed devices are
    /// closed; sessions of devices whose address changed are closed so the
    /// client reconnects and picks up the new address. Renames are live.
    ///
    /// # Errors
    /// Rejects tables that fail [`validate_peers`]; nothing changes then.
    pub fn set_peers(&self, peers: Vec<PeerConfig>) -> Result<Vec<PeerChange>, ConfigError> {
        let s = &self.shared;
        validate_peers(s.policy.tunnel(), &peers)?;
        s.peers.replace(peers);
        let mut changes = Vec::new();
        for (ip, route) in s.routes.all() {
            let id = route.tunnel.peer_id();
            match s.peers.address_of(id) {
                Some(addr) if addr == ip => {}
                Some(_) => {
                    route
                        .tunnel
                        .close(CloseCode::Reconfigured, "address changed");
                    changes.push(PeerChange::Moved(id.to_owned()));
                }
                None => {
                    route.tunnel.close(CloseCode::Revoked, "device removed");
                    changes.push(PeerChange::Removed(id.to_owned()));
                }
            }
        }
        for c in &changes {
            tracing::info!(change = ?c, "peer table change closed a session");
        }
        Ok(changes)
    }
}
