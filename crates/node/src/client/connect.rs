//! One connection attempt and the resulting forwarding session.

use std::time::Duration;

use tokio_util::sync::CancellationToken;
use veil_dataplane::PacketDevice;
use veil_proto::config::ClientConfig;
use veil_proto::{ControlMessage, HandshakeReq, MIN_TUN_MTU, PROTOCOL_VERSION};
use veil_transport::{ClientEndpoint, CloseCode, ControlReceiver, ControlSender, Tunnel};

use crate::error::NodeError;
use crate::keepalive::client_keepalive;
use crate::session::{device_to_tunnel, tunnel_to_device};
use crate::stats::{Meter, Stats};
use crate::{Assignment, HANDSHAKE_TIMEOUT};

/// A tunnel that completed the control handshake.
pub(crate) struct Established {
    tunnel: Tunnel,
    tx: ControlSender,
    rx: ControlReceiver,
    pub(crate) assignment: Assignment,
}

/// `os/arch veil <version>`, reported to the server for its dashboard.
fn client_info() -> String {
    let info = format!(
        "{}/{} veil {}",
        std::env::consts::OS,
        std::env::consts::ARCH,
        env!("CARGO_PKG_VERSION")
    );
    if veil_proto::control::is_valid_client_info(&info) {
        info
    } else {
        String::new()
    }
}

/// Dials the server and performs the control handshake.
pub(crate) async fn dial(
    endpoint: &ClientEndpoint,
    cfg: &ClientConfig,
) -> Result<Established, NodeError> {
    tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake(endpoint, cfg))
        .await
        .map_err(|_| NodeError::HandshakeTimeout)?
}

async fn handshake(
    endpoint: &ClientEndpoint,
    cfg: &ClientConfig,
) -> Result<Established, NodeError> {
    let tunnel = endpoint.connect(cfg.server, &cfg.server_name).await?;
    let (mut tx, mut rx) = tunnel.open_control().await?;
    let req = HandshakeReq {
        version: PROTOCOL_VERSION,
        device_id: cfg.device_id.clone(),
        requested_mtu: cfg.mtu,
        client_info: client_info(),
    };
    tx.send(&ControlMessage::HandshakeReq(req)).await?;
    match rx.recv().await? {
        Some(ControlMessage::HandshakeResp(assignment)) => {
            if assignment.effective_mtu < MIN_TUN_MTU || assignment.effective_mtu > cfg.mtu {
                tunnel.close(CloseCode::ProtocolError, "bad mtu");
                return Err(NodeError::Protocol("server assigned an invalid mtu"));
            }
            tracing::info!(ip = %assignment.assigned_ip, server = %cfg.server, "handshake complete");
            Ok(Established {
                tunnel,
                tx,
                rx,
                assignment,
            })
        }
        Some(ControlMessage::HandshakeReject(r)) => {
            tunnel.close(CloseCode::Rejected, "rejected");
            Err(NodeError::Rejected {
                code: r.code,
                reason: r.reason,
            })
        }
        Some(_) => {
            tunnel.close(CloseCode::ProtocolError, "unexpected message");
            Err(NodeError::Protocol("unexpected handshake reply"))
        }
        None => Err(NodeError::PeerClosed),
    }
}

/// Forwards traffic until the session fails or `cancel` fires.
pub(crate) async fn run_session<D: PacketDevice>(
    est: Established,
    device: &D,
    stats: &Stats,
    cancel: &CancellationToken,
) -> Result<(), NodeError> {
    let Established {
        tunnel,
        mut tx,
        mut rx,
        assignment,
    } = est;
    let mtu = assignment.effective_mtu;
    let meter = Meter {
        node: stats,
        session: None,
    };
    let period = Duration::from_secs(u64::from(assignment.keepalive_secs));
    let result = tokio::select! {
        () = cancel.cancelled() => Ok(()),
        r = device_to_tunnel(device, &tunnel, mtu, meter) => r,
        r = tunnel_to_device(&tunnel, device, mtu, None, meter) => r,
        r = client_keepalive(&mut tx, &mut rx, period) => r,
    };
    let code = match &result {
        Err(NodeError::KeepaliveTimeout) => CloseCode::KeepaliveTimeout,
        Err(NodeError::Protocol(_)) => CloseCode::ProtocolError,
        _ => CloseCode::Shutdown,
    };
    tunnel.close(code, "client session ended");
    result
}
