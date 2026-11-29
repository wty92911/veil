//! QUIC server and client endpoints.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use quinn::{IdleTimeout, TransportConfig, VarInt};

use crate::error::TransportError;
use crate::tls::TlsMaterial;
use crate::tunnel::Tunnel;

/// Initial outer path MTU. quinn's default (1200) leaves too little room for a
/// 1280-byte inner packet plus framing; 1400 fits typical 1500-byte paths and
/// PMTUD refines it. If a path black-holes it, quinn falls back to 1200.
pub const OUTER_INITIAL_MTU: u16 = 1400;

/// QUIC idle timeout; the application keepalive detects loss much sooner.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// QUIC-level keepalive (keeps NAT bindings warm).
pub const QUIC_KEEPALIVE: Duration = Duration::from_secs(5);

const DATAGRAM_BUFFER: usize = 2 * 1024 * 1024;

fn transport_config() -> Arc<TransportConfig> {
    let mut t = TransportConfig::default();
    t.initial_mtu(OUTER_INITIAL_MTU)
        .max_idle_timeout(Some(IdleTimeout::from(VarInt::from_u32(
            u32::try_from(IDLE_TIMEOUT.as_millis()).unwrap_or(u32::MAX),
        ))))
        .keep_alive_interval(Some(QUIC_KEEPALIVE))
        .datagram_receive_buffer_size(Some(DATAGRAM_BUFFER))
        .datagram_send_buffer_size(DATAGRAM_BUFFER)
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .max_concurrent_bidi_streams(VarInt::from_u32(1));
    Arc::new(t)
}

/// Listening endpoint that accepts client tunnels.
#[derive(Debug)]
pub struct ServerEndpoint {
    endpoint: quinn::Endpoint,
}

/// A connection attempt that has not finished its handshake yet.
#[derive(Debug)]
pub struct PendingTunnel {
    incoming: quinn::Incoming,
}

impl PendingTunnel {
    /// Remote address of the attempt.
    #[must_use]
    pub fn remote_addr(&self) -> SocketAddr {
        self.incoming.remote_address()
    }

    /// Completes the QUIC/TLS handshake.
    ///
    /// # Errors
    /// Fails if the handshake fails or the client presents no usable identity.
    pub async fn establish(self) -> Result<Tunnel, TransportError> {
        let conn = self.incoming.await?;
        Tunnel::from_connection(conn)
    }
}

impl ServerEndpoint {
    /// Binds a UDP socket and starts accepting connections.
    ///
    /// # Errors
    /// Fails on invalid TLS material or if the socket cannot be bound.
    pub fn bind(addr: SocketAddr, tls: &TlsMaterial) -> Result<Self, TransportError> {
        let mut cfg = quinn::ServerConfig::with_crypto(tls.server_crypto()?);
        cfg.transport_config(transport_config());
        cfg.migration(true);
        let endpoint = quinn::Endpoint::server(cfg, addr)?;
        Ok(Self { endpoint })
    }

    /// Bound socket address.
    ///
    /// # Errors
    /// Fails if the socket address cannot be queried.
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.endpoint.local_addr()?)
    }

    /// Waits for the next connection attempt; `None` once the endpoint is closed.
    pub async fn accept(&self) -> Option<PendingTunnel> {
        self.endpoint
            .accept()
            .await
            .map(|incoming| PendingTunnel { incoming })
    }

    /// Stops accepting and closes all connections.
    pub fn close(&self) {
        self.endpoint.close(VarInt::from_u32(0), b"shutdown");
    }

    /// Waits (bounded) until all connections have been cleanly closed.
    pub async fn wait_idle(&self, timeout: Duration) {
        let _ = tokio::time::timeout(timeout, self.endpoint.wait_idle()).await;
    }
}

/// Client endpoint used to dial the server (and redial after failures).
#[derive(Debug)]
pub struct ClientEndpoint {
    endpoint: quinn::Endpoint,
}

impl ClientEndpoint {
    /// Creates a client endpoint on an ephemeral port of the same address
    /// family as `server`.
    ///
    /// # Errors
    /// Fails on invalid TLS material or if the socket cannot be bound.
    pub fn new(server: SocketAddr, tls: &TlsMaterial) -> Result<Self, TransportError> {
        let bind: SocketAddr = if server.is_ipv4() {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        };
        let mut endpoint = quinn::Endpoint::client(bind)?;
        let mut cfg = quinn::ClientConfig::new(tls.client_crypto()?);
        cfg.transport_config(transport_config());
        endpoint.set_default_client_config(cfg);
        Ok(Self { endpoint })
    }

    /// Dials `server`, verifying its certificate against `server_name`.
    ///
    /// # Errors
    /// Fails if the connection or TLS handshake fails.
    pub async fn connect(
        &self,
        server: SocketAddr,
        server_name: &str,
    ) -> Result<Tunnel, TransportError> {
        let conn = self.endpoint.connect(server, server_name)?.await?;
        Tunnel::from_connection(conn)
    }

    /// Closes the endpoint and waits (bounded) for connections to drain.
    pub async fn shutdown(&self, timeout: Duration) {
        self.endpoint.close(VarInt::from_u32(0), b"shutdown");
        let _ = tokio::time::timeout(timeout, self.endpoint.wait_idle()).await;
    }
}
