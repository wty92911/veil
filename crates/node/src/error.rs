//! Engine errors.

use thiserror::Error;
use veil_dataplane::DeviceError;
use veil_proto::RejectCode;
use veil_transport::TransportError;

/// Errors surfaced by the engine.
#[derive(Debug, Error)]
pub enum NodeError {
    /// Transport failure.
    #[error(transparent)]
    Transport(#[from] TransportError),
    /// Packet device failure.
    #[error(transparent)]
    Device(#[from] DeviceError),
    /// The server refused our handshake.
    #[error("handshake rejected: {code} ({reason})")]
    Rejected {
        /// Machine-readable reason.
        code: RejectCode,
        /// Human-readable detail from the server.
        reason: String,
    },
    /// The peer violated the control protocol.
    #[error("protocol violation: {0}")]
    Protocol(&'static str),
    /// Handshake did not finish in time.
    #[error("handshake timed out")]
    HandshakeTimeout,
    /// The peer stopped answering keepalives.
    #[error("keepalive timeout")]
    KeepaliveTimeout,
    /// The peer closed the control stream.
    #[error("peer closed the session")]
    PeerClosed,
}

impl NodeError {
    /// Whether the session ended by an orderly close from either side.
    #[must_use]
    pub fn is_orderly_close(&self) -> bool {
        match self {
            Self::PeerClosed => true,
            Self::Transport(e) => e.is_orderly_close(),
            _ => false,
        }
    }

    /// Whether retrying cannot succeed without a configuration change.
    #[must_use]
    pub fn is_fatal(&self) -> bool {
        match self {
            Self::Rejected { code, .. } => matches!(
                code,
                RejectCode::UnsupportedVersion
                    | RejectCode::IdentityMismatch
                    | RejectCode::UnknownDevice
                    | RejectCode::MtuUnsupported
            ),
            Self::Device(_) => true,
            _ => false,
        }
    }
}
