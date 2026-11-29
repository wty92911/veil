//! The veil engine. Bridges a [`veil_dataplane::PacketDevice`] with QUIC
//! [`veil_transport::Tunnel`]s:
//!
//! * [`server::ServerNode`] — accepts clients, assigns addresses, routes
//!   packets between the server interface and client sessions.
//! * [`client::ClientNode`] — dials the server, reconnects with backoff, and
//!   forwards packets between its interface and the tunnel.
//! * [`probe::run_probe`] — local ICMP echo reflector for `utun` smoke tests.

pub mod client;
mod error;
mod keepalive;
pub mod probe;
pub mod server;
mod session;
mod stats;

pub use error::NodeError;
pub use stats::{Stats, StatsSnapshot};

/// Address assignment handed out by the server during the handshake.
pub type Assignment = veil_proto::HandshakeResp;

/// Upper bound for TLS + control handshake.
pub const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// A session is declared dead after this many missed keepalive intervals.
pub const KEEPALIVE_MISSES: u32 = 3;
