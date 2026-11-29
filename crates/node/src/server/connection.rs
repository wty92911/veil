//! One client connection: TLS → control handshake → forwarding → teardown.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use tokio_util::sync::CancellationToken;
use tracing::Instrument;
use veil_dataplane::PacketDevice;
use veil_proto::{ControlMessage, HandshakeReject};
use veil_transport::endpoint::PendingTunnel;
use veil_transport::{CloseCode, ControlReceiver, ControlSender, Tunnel};

use super::Shared;
use super::peers::PeerTable;
use super::routes::{Route, RouteTable};
use crate::error::NodeError;
use crate::keepalive::server_keepalive;
use crate::session::tunnel_to_device;
use crate::stats::{Meter, Stats};
use crate::{Assignment, HANDSHAKE_TIMEOUT};

/// Grace period for a rejected client to read the reject before we close.
const REJECT_LINGER: Duration = Duration::from_secs(2);

/// Removes the session's route when the session ends (unless replaced) and
/// records when the device was last seen.
struct RouteGuard<'a> {
    routes: &'a RouteTable,
    peers: &'a PeerTable,
    device_id: &'a str,
    addr: Ipv4Addr,
    conn_id: usize,
}

impl Drop for RouteGuard<'_> {
    fn drop(&mut self) {
        self.routes.remove_if(self.addr, self.conn_id);
        self.peers.touch(self.device_id, SystemTime::now());
    }
}

/// Entry point for a spawned connection task. Never fails; outcomes are logged.
pub(crate) async fn serve<D: PacketDevice>(
    shared: Arc<Shared<D>>,
    pending: PendingTunnel,
    cancel: CancellationToken,
) {
    let remote = pending.remote_addr();
    let tunnel = match tokio::time::timeout(HANDSHAKE_TIMEOUT, pending.establish()).await {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => return tracing::warn!(%remote, error = %e, "tls handshake failed"),
        Err(_) => return tracing::warn!(%remote, "tls handshake timed out"),
    };
    let span = tracing::info_span!("session", device = %tunnel.peer_id(), %remote);
    match run_session(&shared, &tunnel, &cancel)
        .instrument(span.clone())
        .await
    {
        Ok(()) => span.in_scope(|| tracing::info!("session closed")),
        Err(e) if e.is_orderly_close() => {
            span.in_scope(|| tracing::info!(reason = %e, "session closed"));
        }
        Err(e) => span.in_scope(|| tracing::warn!(error = %e, "session ended")),
    }
}

async fn read_handshake(
    tunnel: &Tunnel,
) -> Result<(ControlSender, ControlReceiver, ControlMessage), NodeError> {
    let fut = async {
        let (tx, mut rx) = tunnel.accept_control().await?;
        let msg = rx.recv().await?.ok_or(NodeError::PeerClosed)?;
        Ok::<_, NodeError>((tx, rx, msg))
    };
    tokio::time::timeout(HANDSHAKE_TIMEOUT, fut)
        .await
        .map_err(|_| NodeError::HandshakeTimeout)?
}

async fn run_session<D: PacketDevice>(
    shared: &Shared<D>,
    tunnel: &Tunnel,
    cancel: &CancellationToken,
) -> Result<(), NodeError> {
    let (mut tx, mut rx, msg) = read_handshake(tunnel).await?;
    let ControlMessage::HandshakeReq(req) = msg else {
        tunnel.close(CloseCode::ProtocolError, "expected handshake");
        return Err(NodeError::Protocol(
            "first control message was not a handshake",
        ));
    };
    let assigned = shared.peers.address_of(tunnel.peer_id());
    let assignment =
        match shared
            .policy
            .negotiate(&req, tunnel.peer_id(), tunnel.max_frame_size(), assigned)
        {
            Ok(a) => a,
            Err(refusal) => {
                let reject = HandshakeReject {
                    code: refusal.code,
                    reason: refusal.reason.clone(),
                };
                let _ = tx.send(&ControlMessage::HandshakeReject(reject)).await;
                let _ = tokio::time::timeout(REJECT_LINGER, tunnel.closed()).await;
                tunnel.close(CloseCode::Rejected, &refusal.reason);
                return Err(NodeError::Rejected {
                    code: refusal.code,
                    reason: refusal.reason,
                });
            }
        };
    let stats = Arc::new(Stats::default());
    let _guard = install_route(shared, tunnel, &assignment, &stats, &req.client_info);
    // An admin edit may have moved or removed this device between negotiate
    // and install; `set_peers` only sees installed routes, so re-check here.
    if shared.peers.address_of(tunnel.peer_id()) != Some(assignment.assigned_ip) {
        tunnel.close(CloseCode::Reconfigured, "peer table changed");
        return Err(NodeError::PeerClosed);
    }
    tx.send(&ControlMessage::HandshakeResp(assignment.clone()))
        .await?;
    tracing::info!(ip = %assignment.assigned_ip, mtu = assignment.effective_mtu, "session established");
    let meter = Meter {
        node: &shared.stats,
        session: Some(&stats),
    };

    let period = Duration::from_secs(u64::from(assignment.keepalive_secs));
    let result = tokio::select! {
        () = cancel.cancelled() => Ok(()),
        r = tunnel_to_device(tunnel, &*shared.device, assignment.effective_mtu,
                             Some(assignment.assigned_ip), meter) => r,
        r = server_keepalive(&mut tx, &mut rx, period) => r,
    };
    let code = match &result {
        Err(NodeError::KeepaliveTimeout) => CloseCode::KeepaliveTimeout,
        Err(NodeError::Protocol(_)) => CloseCode::ProtocolError,
        _ => CloseCode::Shutdown,
    };
    tunnel.close(code, "session ended");
    result
}

fn install_route<'a, D>(
    shared: &'a Shared<D>,
    tunnel: &'a Tunnel,
    a: &Assignment,
    stats: &Arc<Stats>,
    client_info: &str,
) -> RouteGuard<'a> {
    let route = Route {
        tunnel: tunnel.clone(),
        mtu: a.effective_mtu,
        stats: Arc::clone(stats),
        connected_at: SystemTime::now(),
        client_info: client_info.into(),
    };
    let routes = &shared.routes;
    if let Some(old) = routes.insert(a.assigned_ip, route) {
        tracing::info!(ip = %a.assigned_ip, "replacing previous session");
        old.tunnel
            .close(CloseCode::Replaced, "replaced by newer session");
    }
    RouteGuard {
        routes,
        peers: &shared.peers,
        device_id: tunnel.peer_id(),
        addr: a.assigned_ip,
        conn_id: tunnel.id(),
    }
}
