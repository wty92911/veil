//! Lock-free data-plane counters.

use std::sync::atomic::{AtomicU64, Ordering};

/// Counters shared by all forwarding loops of a node.
#[derive(Debug, Default)]
pub struct Stats {
    /// Packets delivered from tunnels to the local device.
    pub rx_packets: AtomicU64,
    /// Packets sent from the local device into tunnels.
    pub tx_packets: AtomicU64,
    /// Packets dropped because they exceed the session MTU / datagram size.
    pub dropped_too_large: AtomicU64,
    /// Packets dropped because no session owns the destination.
    pub dropped_no_route: AtomicU64,
    /// Packets dropped because their source address is not the sender's.
    pub dropped_spoofed: AtomicU64,
    /// Frames or packets that could not be parsed.
    pub dropped_malformed: AtomicU64,
}

/// Point-in-time copy of [`Stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StatsSnapshot {
    /// See [`Stats::rx_packets`].
    pub rx_packets: u64,
    /// See [`Stats::tx_packets`].
    pub tx_packets: u64,
    /// See [`Stats::dropped_too_large`].
    pub dropped_too_large: u64,
    /// See [`Stats::dropped_no_route`].
    pub dropped_no_route: u64,
    /// See [`Stats::dropped_spoofed`].
    pub dropped_spoofed: u64,
    /// See [`Stats::dropped_malformed`].
    pub dropped_malformed: u64,
}

pub(crate) fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

impl Stats {
    /// Reads all counters.
    #[must_use]
    pub fn snapshot(&self) -> StatsSnapshot {
        let r = |c: &AtomicU64| c.load(Ordering::Relaxed);
        StatsSnapshot {
            rx_packets: r(&self.rx_packets),
            tx_packets: r(&self.tx_packets),
            dropped_too_large: r(&self.dropped_too_large),
            dropped_no_route: r(&self.dropped_no_route),
            dropped_spoofed: r(&self.dropped_spoofed),
            dropped_malformed: r(&self.dropped_malformed),
        }
    }
}
