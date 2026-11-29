//! Live peer table: who may connect and at which address. Starts from the
//! config file and is replaced wholesale by admin edits.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::SystemTime;

use veil_proto::config::PeerConfig;

#[derive(Debug, Default)]
struct State {
    /// Config order is kept for display and persistence.
    peers: Vec<PeerConfig>,
    /// When each device's last session ended (survives edits, not restarts).
    last_seen: HashMap<String, SystemTime>,
}

/// Concurrent peer table. Locks are never held across `.await`.
#[derive(Debug, Default)]
pub(crate) struct PeerTable {
    inner: RwLock<State>,
}

impl PeerTable {
    pub(crate) fn new(peers: Vec<PeerConfig>) -> Self {
        Self {
            inner: RwLock::new(State {
                peers,
                last_seen: HashMap::new(),
            }),
        }
    }

    fn read(&self) -> RwLockReadGuard<'_, State> {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, State> {
        self.inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Address currently assigned to `device_id`, if it is allowed at all.
    pub(crate) fn address_of(&self, device_id: &str) -> Option<Ipv4Addr> {
        self.read()
            .peers
            .iter()
            .find(|p| p.device_id == device_id)
            .map(|p| p.address)
    }

    /// Copy of the table in config order.
    pub(crate) fn list(&self) -> Vec<PeerConfig> {
        self.read().peers.clone()
    }

    /// Replaces the table (already validated). History of removed devices is
    /// dropped.
    pub(crate) fn replace(&self, peers: Vec<PeerConfig>) {
        let mut state = self.write();
        state
            .last_seen
            .retain(|id, _| peers.iter().any(|p| &p.device_id == id));
        state.peers = peers;
    }

    /// Records that a session of `device_id` just ended.
    pub(crate) fn touch(&self, device_id: &str, at: SystemTime) {
        let mut state = self.write();
        if state.peers.iter().any(|p| p.device_id == device_id) {
            state.last_seen.insert(device_id.to_owned(), at);
        }
    }

    pub(crate) fn last_seen(&self, device_id: &str) -> Option<SystemTime> {
        self.read().last_seen.get(device_id).copied()
    }
}
