//! Lock-free data-plane counters.

use std::sync::atomic::{AtomicU64, Ordering};

/// Counters shared by forwarding loops. The node keeps one set for all
/// traffic; the server also keeps one per session.
#[derive(Debug, Default)]
pub struct Stats {
    /// Packets delivered from tunnels to the local device.
    pub rx_packets: AtomicU64,
    /// Bytes (inner IP packets) delivered from tunnels to the local device.
    pub rx_bytes: AtomicU64,
    /// Packets sent from the local device into tunnels.
    pub tx_packets: AtomicU64,
    /// Bytes (inner IP packets) sent from the local device into tunnels.
    pub tx_bytes: AtomicU64,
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
    /// See [`Stats::rx_bytes`].
    pub rx_bytes: u64,
    /// See [`Stats::tx_packets`].
    pub tx_packets: u64,
    /// See [`Stats::tx_bytes`].
    pub tx_bytes: u64,
    /// See [`Stats::dropped_too_large`].
    pub dropped_too_large: u64,
    /// See [`Stats::dropped_no_route`].
    pub dropped_no_route: u64,
    /// See [`Stats::dropped_spoofed`].
    pub dropped_spoofed: u64,
    /// See [`Stats::dropped_malformed`].
    pub dropped_malformed: u64,
}

impl StatsSnapshot {
    /// Sum of all drop counters.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped_too_large
            .saturating_add(self.dropped_no_route)
            .saturating_add(self.dropped_spoofed)
            .saturating_add(self.dropped_malformed)
    }
}

pub(crate) fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

fn add(counter: &AtomicU64, n: usize) {
    counter.fetch_add(u64::try_from(n).unwrap_or(u64::MAX), Ordering::Relaxed);
}

impl Stats {
    /// Reads all counters.
    #[must_use]
    pub fn snapshot(&self) -> StatsSnapshot {
        let r = |c: &AtomicU64| c.load(Ordering::Relaxed);
        StatsSnapshot {
            rx_packets: r(&self.rx_packets),
            rx_bytes: r(&self.rx_bytes),
            tx_packets: r(&self.tx_packets),
            tx_bytes: r(&self.tx_bytes),
            dropped_too_large: r(&self.dropped_too_large),
            dropped_no_route: r(&self.dropped_no_route),
            dropped_spoofed: r(&self.dropped_spoofed),
            dropped_malformed: r(&self.dropped_malformed),
        }
    }
}

/// Where a forwarding loop accounts its traffic: the node-wide counters and,
/// on the server, the session's own. Drops are only counted node-wide.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Meter<'a> {
    pub(crate) node: &'a Stats,
    pub(crate) session: Option<&'a Stats>,
}

impl Meter<'_> {
    pub(crate) fn rx(&self, len: usize) {
        for s in [Some(self.node), self.session].into_iter().flatten() {
            bump(&s.rx_packets);
            add(&s.rx_bytes, len);
        }
    }

    pub(crate) fn tx(&self, len: usize) {
        for s in [Some(self.node), self.session].into_iter().flatten() {
            bump(&s.tx_packets);
            add(&s.tx_bytes, len);
        }
    }

    pub(crate) fn drop(&self, counter: fn(&Stats) -> &AtomicU64) {
        bump(counter(self.node));
    }
}
