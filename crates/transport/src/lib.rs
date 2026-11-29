//! QUIC transport for veil.
//!
//! * [`tls`] — mutual-TLS configuration from PEM material.
//! * [`pki`] — self-signed CA and certificate issuance (`veil keygen`).
//! * [`endpoint`] — server/client endpoints producing [`Tunnel`]s.
//! * [`tunnel`] — datagram data channel plus the control stream.
//! * [`backoff`] — reconnect delays.
//! * [`secret_file`] — owner-only private key files on every platform.
//!
//! This crate knows nothing about packet devices (see `AGENTS.md` §1).

pub mod backoff;
pub mod endpoint;
mod error;
mod identity;
pub mod pki;
pub mod secret_file;
pub mod tls;
pub mod tunnel;

pub use backoff::Backoff;
pub use endpoint::{ClientEndpoint, ServerEndpoint};
pub use error::{SendFrameError, TransportError};
pub use tls::TlsMaterial;
pub use tunnel::{CloseCode, ControlReceiver, ControlSender, Tunnel};
