//! Tunnel-address → session routing table.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, RwLock};
use std::time::SystemTime;

use veil_transport::Tunnel;

use crate::stats::Stats;

/// A live session reachable at a tunnel address.
#[derive(Debug, Clone)]
pub(crate) struct Route {
    pub(crate) tunnel: Tunnel,
    pub(crate) mtu: u16,
    /// This session's own traffic counters.
    pub(crate) stats: Arc<Stats>,
    pub(crate) connected_at: SystemTime,
    /// Platform string from the handshake (may be empty).
    pub(crate) client_info: Arc<str>,
}

/// Concurrent routing table. Locks are never held across `.await`.
#[derive(Debug, Default)]
pub(crate) struct RouteTable {
    inner: RwLock<HashMap<Ipv4Addr, Route>>,
}

impl RouteTable {
    /// Installs a route, returning the session it replaced (if any).
    pub(crate) fn insert(&self, addr: Ipv4Addr, route: Route) -> Option<Route> {
        match self.inner.write() {
            Ok(mut map) => map.insert(addr, route),
            Err(poisoned) => poisoned.into_inner().insert(addr, route),
        }
    }

    /// Removes the route for `addr` only if it still belongs to `conn_id`.
    pub(crate) fn remove_if(&self, addr: Ipv4Addr, conn_id: usize) {
        let mut map = match self.inner.write() {
            Ok(m) => m,
            Err(poisoned) => poisoned.into_inner(),
        };
        if map.get(&addr).is_some_and(|r| r.tunnel.id() == conn_id) {
            map.remove(&addr);
        }
    }

    /// Looks up the session for a destination address.
    pub(crate) fn lookup(&self, addr: Ipv4Addr) -> Option<Route> {
        match self.inner.read() {
            Ok(map) => map.get(&addr).cloned(),
            Err(poisoned) => poisoned.into_inner().get(&addr).cloned(),
        }
    }

    /// Number of live sessions.
    pub(crate) fn len(&self) -> usize {
        match self.inner.read() {
            Ok(map) => map.len(),
            Err(poisoned) => poisoned.into_inner().len(),
        }
    }

    /// Copy of every live route.
    pub(crate) fn all(&self) -> Vec<(Ipv4Addr, Route)> {
        match self.inner.read() {
            Ok(map) => map.iter().map(|(a, r)| (*a, r.clone())).collect(),
            Err(poisoned) => poisoned
                .into_inner()
                .iter()
                .map(|(a, r)| (*a, r.clone()))
                .collect(),
        }
    }

    /// Removes all routes, returning their tunnels.
    pub(crate) fn drain(&self) -> Vec<Tunnel> {
        let mut map = match self.inner.write() {
            Ok(m) => m,
            Err(poisoned) => poisoned.into_inner(),
        };
        map.drain().map(|(_, r)| r.tunnel).collect()
    }
}
