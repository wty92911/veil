//! JSON shapes of the admin API. Times are Unix milliseconds.

use std::net::Ipv4Addr;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use veil_node::StatsSnapshot;
use veil_node::server::{DeviceView, NetworkView, SessionView};
use veil_proto::config::{next_free_address, prefix_mask};

pub(crate) fn unix_ms(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[derive(Debug, Serialize)]
pub(crate) struct Network {
    now: u64,
    server: Server,
    totals: Traffic,
    devices: Vec<DeviceJson>,
    next_free_address: Option<Ipv4Addr>,
}

#[derive(Debug, Serialize)]
struct Server {
    version: &'static str,
    address: Ipv4Addr,
    subnet: String,
    mtu: u16,
    keepalive_secs: u16,
    started_at: u64,
}

#[derive(Debug, Serialize)]
struct Traffic {
    rx_bytes: u64,
    tx_bytes: u64,
    rx_packets: u64,
    tx_packets: u64,
    dropped: u64,
}

#[derive(Debug, Serialize)]
pub(crate) struct DeviceJson {
    device_id: String,
    name: Option<String>,
    address: Ipv4Addr,
    online: bool,
    last_seen: Option<u64>,
    session: Option<Session>,
}

#[derive(Debug, Serialize)]
struct Session {
    remote: String,
    connected_at: u64,
    rtt_ms: f64,
    mtu: u16,
    client_info: String,
    traffic: Traffic,
}

impl From<&StatsSnapshot> for Traffic {
    fn from(s: &StatsSnapshot) -> Self {
        Self {
            rx_bytes: s.rx_bytes,
            tx_bytes: s.tx_bytes,
            rx_packets: s.rx_packets,
            tx_packets: s.tx_packets,
            dropped: s.dropped(),
        }
    }
}

impl From<&SessionView> for Session {
    fn from(s: &SessionView) -> Self {
        Self {
            remote: s.remote.to_string(),
            connected_at: unix_ms(s.connected_at),
            rtt_ms: s.rtt.as_secs_f64() * 1000.0,
            mtu: s.mtu,
            client_info: s.client_info.clone(),
            traffic: Traffic::from(&s.stats),
        }
    }
}

impl From<&DeviceView> for DeviceJson {
    fn from(d: &DeviceView) -> Self {
        Self {
            device_id: d.device_id.clone(),
            name: d.name.clone(),
            address: d.address,
            online: d.session.is_some(),
            last_seen: d.last_seen.map(unix_ms),
            session: d.session.as_ref().map(Session::from),
        }
    }
}

impl From<&NetworkView> for Network {
    fn from(v: &NetworkView) -> Self {
        let t = &v.tunnel;
        let net = Ipv4Addr::from(u32::from(t.address) & prefix_mask(t.prefix_len));
        let peers: Vec<_> = v
            .devices
            .iter()
            .map(|d| veil_proto::config::PeerConfig {
                device_id: d.device_id.clone(),
                address: d.address,
                name: None,
            })
            .collect();
        Self {
            now: unix_ms(SystemTime::now()),
            server: Server {
                version: env!("CARGO_PKG_VERSION"),
                address: t.address,
                subnet: format!("{net}/{}", t.prefix_len),
                mtu: t.mtu,
                keepalive_secs: t.keepalive_secs,
                started_at: unix_ms(v.started_at),
            },
            totals: Traffic::from(&v.totals),
            devices: v.devices.iter().map(DeviceJson::from).collect(),
            next_free_address: next_free_address(t, &peers),
        }
    }
}

/// `POST /api/devices`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewDevice {
    pub(crate) device_id: String,
    #[serde(default)]
    pub(crate) name: Option<String>,
    /// Omitted: first free address.
    #[serde(default)]
    pub(crate) address: Option<Ipv4Addr>,
}

/// `PATCH /api/devices/{id}`: absent fields are unchanged; `name: ""`
/// clears the label.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DevicePatch {
    #[serde(default)]
    pub(crate) name: Option<String>,
    #[serde(default)]
    pub(crate) address: Option<Ipv4Addr>,
}
