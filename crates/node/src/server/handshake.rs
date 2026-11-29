//! Pure handshake policy: decides whether a client may join and with which
//! parameters. No IO, fully unit-tested.

use std::net::Ipv4Addr;

use veil_proto::config::{PeerConfig, TunnelConfig};
use veil_proto::frame::FRAME_HEADER_LEN;
use veil_proto::{HandshakeReq, HandshakeResp, MIN_TUN_MTU, PROTOCOL_VERSION, RejectCode};

/// Server policy derived from configuration: tunnel parameters plus the
/// initial peer table (which the engine may later replace, see
/// [`super::ServerNode::set_peers`]).
#[derive(Debug, Clone)]
pub struct ServerPolicy {
    tunnel: TunnelConfig,
    peers: Vec<PeerConfig>,
}

/// A refusal to send back to the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refusal {
    pub(crate) code: RejectCode,
    pub(crate) reason: String,
}

fn refuse(code: RejectCode, reason: impl Into<String>) -> Refusal {
    Refusal {
        code,
        reason: reason.into(),
    }
}

impl ServerPolicy {
    /// Builds the policy. The configuration must already be validated.
    #[must_use]
    pub fn new(tunnel: TunnelConfig, peers: &[PeerConfig]) -> Self {
        Self {
            tunnel,
            peers: peers.to_vec(),
        }
    }

    pub(crate) fn initial_peers(&self) -> Vec<PeerConfig> {
        self.peers.clone()
    }

    /// Server tunnel settings.
    #[must_use]
    pub fn tunnel(&self) -> &TunnelConfig {
        &self.tunnel
    }

    /// Evaluates a handshake request from a client whose certificate identity
    /// is `cert_id` and whose connection can carry frames of `max_frame` bytes.
    /// `assigned` is the peer table's address for `cert_id` (`None`: unknown).
    pub(crate) fn negotiate(
        &self,
        req: &HandshakeReq,
        cert_id: &str,
        max_frame: usize,
        assigned: Option<Ipv4Addr>,
    ) -> Result<HandshakeResp, Refusal> {
        if req.version != PROTOCOL_VERSION {
            return Err(refuse(
                RejectCode::UnsupportedVersion,
                "server speaks version 1",
            ));
        }
        if req.device_id != cert_id {
            return Err(refuse(
                RejectCode::IdentityMismatch,
                "device_id differs from certificate",
            ));
        }
        let Some(assigned_ip) = assigned else {
            return Err(refuse(
                RejectCode::UnknownDevice,
                "device not in peer table",
            ));
        };
        let path_limit =
            u16::try_from(max_frame.saturating_sub(FRAME_HEADER_LEN)).unwrap_or(u16::MAX);
        let effective_mtu = req.requested_mtu.min(self.tunnel.mtu).min(path_limit);
        if effective_mtu < MIN_TUN_MTU {
            return Err(refuse(
                RejectCode::MtuUnsupported,
                "path cannot carry 1280-byte packets",
            ));
        }
        Ok(HandshakeResp {
            assigned_ip,
            prefix_len: self.tunnel.prefix_len,
            server_ip: self.tunnel.address,
            effective_mtu,
            keepalive_secs: self.tunnel.keepalive_secs,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use veil_proto::config::{PeerConfig, TunnelConfig};
    use veil_proto::{HandshakeReq, RejectCode};

    use super::ServerPolicy;

    fn policy() -> ServerPolicy {
        ServerPolicy::new(
            TunnelConfig {
                address: Ipv4Addr::new(10, 10, 0, 1),
                prefix_len: 24,
                mtu: 1400,
                keepalive_secs: 5,
            },
            &[PeerConfig {
                device_id: "laptop-01".into(),
                address: Ipv4Addr::new(10, 10, 0, 2),
                name: None,
            }],
        )
    }

    const IP: Option<Ipv4Addr> = Some(Ipv4Addr::new(10, 10, 0, 2));

    fn req(id: &str, mtu: u16) -> HandshakeReq {
        HandshakeReq {
            version: 1,
            device_id: id.into(),
            requested_mtu: mtu,
            client_info: String::new(),
        }
    }

    #[test]
    fn accepts_known_device_and_negotiates_mtu() {
        let r = policy()
            .negotiate(&req("laptop-01", 1300), "laptop-01", 1400, IP)
            .unwrap();
        assert_eq!(r.assigned_ip, Ipv4Addr::new(10, 10, 0, 2));
        assert_eq!(r.effective_mtu, 1300);
        let r = policy()
            .negotiate(&req("laptop-01", 9000), "laptop-01", 1350, IP)
            .unwrap();
        assert_eq!(r.effective_mtu, 1349);
    }

    #[test]
    fn rejections() {
        let p = policy();
        let code = |r: HandshakeReq, cert: &str, frame| {
            let assigned = (cert == "laptop-01").then_some(IP).flatten();
            p.negotiate(&r, cert, frame, assigned).unwrap_err().code
        };
        let mut bad_version = req("laptop-01", 1280);
        bad_version.version = 2;
        assert_eq!(
            code(bad_version, "laptop-01", 1400),
            RejectCode::UnsupportedVersion
        );
        assert_eq!(
            code(req("laptop-01", 1280), "phone", 1400),
            RejectCode::IdentityMismatch
        );
        assert_eq!(
            code(req("phone", 1280), "phone", 1400),
            RejectCode::UnknownDevice
        );
        assert_eq!(
            code(req("laptop-01", 1280), "laptop-01", 1200),
            RejectCode::MtuUnsupported
        );
        assert_eq!(
            code(req("laptop-01", 1000), "laptop-01", 1400),
            RejectCode::MtuUnsupported
        );
    }
}
