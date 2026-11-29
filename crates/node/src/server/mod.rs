//! Server engine: accept loop, device pump and session supervision.

mod admin;
mod connection;
mod handshake;
mod peers;
mod routes;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use veil_dataplane::PacketDevice;
use veil_dataplane::packet::inspect;
use veil_transport::{CloseCode, ServerEndpoint};

pub use admin::{DeviceView, NetworkView, PeerChange, SessionView};
pub use handshake::ServerPolicy;
use peers::PeerTable;
use routes::RouteTable;

use crate::error::NodeError;
use crate::session::forward_packet;
use crate::stats::{Meter, Stats, bump};

/// How long shutdown waits for sessions and connections to drain.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(3);

pub(crate) struct Shared<D> {
    pub(crate) device: Arc<D>,
    pub(crate) policy: ServerPolicy,
    pub(crate) peers: PeerTable,
    pub(crate) routes: RouteTable,
    pub(crate) stats: Arc<Stats>,
    pub(crate) started_at: SystemTime,
}

/// The server engine. Cheap to clone; clones share state.
pub struct ServerNode<D> {
    shared: Arc<Shared<D>>,
}

impl<D> Clone for ServerNode<D> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<D> std::fmt::Debug for ServerNode<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerNode")
            .field("sessions", &self.shared.routes.len())
            .finish_non_exhaustive()
    }
}

impl<D: PacketDevice> ServerNode<D> {
    /// Creates a server engine forwarding through `device`.
    #[must_use]
    pub fn new(device: Arc<D>, policy: ServerPolicy) -> Self {
        Self {
            shared: Arc::new(Shared {
                device,
                peers: PeerTable::new(policy.initial_peers()),
                policy,
                routes: RouteTable::default(),
                stats: Arc::new(Stats::default()),
                started_at: SystemTime::now(),
            }),
        }
    }

    /// Data-plane counters.
    #[must_use]
    pub fn stats(&self) -> Arc<Stats> {
        Arc::clone(&self.shared.stats)
    }

    /// Number of established sessions.
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.shared.routes.len()
    }

    /// Serves clients until `cancel` fires or the device fails, then closes
    /// every session and drains the endpoint.
    ///
    /// # Errors
    /// Returns an error only if the packet device fails.
    pub async fn run(
        &self,
        endpoint: ServerEndpoint,
        cancel: CancellationToken,
    ) -> Result<(), NodeError> {
        let local = cancel.child_token();
        let mut sessions = JoinSet::new();
        let pump = device_pump(&self.shared);
        tokio::pin!(pump);
        let result = loop {
            tokio::select! {
                () = local.cancelled() => break Ok(()),
                r = &mut pump => break r,
                pending = endpoint.accept() => {
                    let Some(pending) = pending else { break Ok(()) };
                    let shared = Arc::clone(&self.shared);
                    sessions.spawn(connection::serve(shared, pending, local.child_token()));
                }
                Some(joined) = sessions.join_next(), if !sessions.is_empty() => {
                    if let Err(e) = joined {
                        tracing::error!(error = %e, "session task failed");
                    }
                }
            }
        };
        local.cancel();
        self.shutdown(&endpoint, sessions).await;
        result
    }

    async fn shutdown(&self, endpoint: &ServerEndpoint, mut sessions: JoinSet<()>) {
        for tunnel in self.shared.routes.drain() {
            tunnel.close(CloseCode::Shutdown, "server shutting down");
        }
        endpoint.close();
        let drained = tokio::time::timeout(DRAIN_TIMEOUT, async {
            while sessions.join_next().await.is_some() {}
        })
        .await;
        if drained.is_err() {
            sessions.abort_all();
        }
        endpoint.wait_idle(DRAIN_TIMEOUT).await;
        tracing::info!("server stopped");
    }
}

/// Reads packets from the server interface and routes them to sessions.
async fn device_pump<D: PacketDevice>(shared: &Shared<D>) -> Result<(), NodeError> {
    let stats = &*shared.stats;
    loop {
        let packet = shared.device.recv_packet().await?;
        let Some(info) = inspect(&packet) else {
            bump(&stats.dropped_malformed);
            continue;
        };
        let IpAddr::V4(dst) = info.dst else {
            bump(&stats.dropped_no_route);
            continue;
        };
        let Some(route) = shared.routes.lookup(dst) else {
            bump(&stats.dropped_no_route);
            tracing::trace!(%dst, "no session for destination");
            continue;
        };
        let meter = Meter {
            node: stats,
            session: Some(&route.stats),
        };
        if forward_packet(&route.tunnel, &packet, route.mtu, meter).is_err() {
            tracing::trace!(%dst, "session closing; packet dropped");
        }
    }
}
