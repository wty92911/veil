//! Transport error types.

use std::path::PathBuf;

use thiserror::Error;
use veil_proto::DecodeError;

/// Errors raised while setting up or using the transport.
#[derive(Debug, Error)]
pub enum TransportError {
    /// Filesystem error while reading TLS material.
    #[error("reading {path}: {source}")]
    ReadFile {
        /// Offending path.
        path: PathBuf,
        /// Underlying error.
        source: std::io::Error,
    },
    /// Private key file is accessible by other users.
    #[error("private key {path} is accessible by other users; fix: {fix}")]
    KeyPermissions {
        /// Offending path.
        path: PathBuf,
        /// Platform-specific command that fixes it.
        fix: String,
    },
    /// Key permissions could not be determined (fails closed).
    #[error("cannot verify permissions of {path}: {detail}")]
    PermissionCheck {
        /// Offending path.
        path: PathBuf,
        /// Underlying failure.
        detail: String,
    },
    /// PEM content could not be parsed.
    #[error("invalid PEM in {what}: {detail}")]
    Pem {
        /// What was being parsed.
        what: &'static str,
        /// Parser message.
        detail: String,
    },
    /// rustls rejected the configuration.
    #[error("tls config: {0}")]
    Tls(#[from] rustls::Error),
    /// Client certificate verifier could not be built.
    #[error("client verifier: {0}")]
    Verifier(#[from] rustls::server::VerifierBuilderError),
    /// Certificate generation failed.
    #[error("certificate generation: {0}")]
    Pki(#[from] rcgen::Error),
    /// Socket error.
    #[error("socket: {0}")]
    Io(#[from] std::io::Error),
    /// Could not start connecting.
    #[error("connect: {0}")]
    Connect(#[from] quinn::ConnectError),
    /// The QUIC connection failed or was closed.
    #[error("connection: {0}")]
    Connection(#[from] quinn::ConnectionError),
    /// Stream write failed.
    #[error("stream write: {0}")]
    Write(#[from] quinn::WriteError),
    /// Stream read failed.
    #[error("stream read: {0}")]
    Read(#[from] quinn::ReadError),
    /// Stream closed in the middle of a message.
    #[error("control stream ended mid-message")]
    UnexpectedEof,
    /// The peer sent an undecodable control message.
    #[error("control decode: {0}")]
    Decode(#[from] DecodeError),
    /// The peer certificate carries no usable identity.
    #[error("peer certificate has no usable identity")]
    MissingIdentity,
    /// The peer did not advertise QUIC datagram support.
    #[error("peer does not support datagrams")]
    DatagramsUnsupported,
}

impl TransportError {
    /// Whether this is an orderly close (application close or local close)
    /// rather than a failure.
    #[must_use]
    pub fn is_orderly_close(&self) -> bool {
        let orderly = |e: &quinn::ConnectionError| {
            matches!(
                e,
                quinn::ConnectionError::ApplicationClosed(_)
                    | quinn::ConnectionError::LocallyClosed
            )
        };
        match self {
            Self::Connection(e)
            | Self::Read(quinn::ReadError::ConnectionLost(e))
            | Self::Write(quinn::WriteError::ConnectionLost(e)) => orderly(e),
            _ => false,
        }
    }
}

/// Reasons a single data frame could not be sent. None of these are fatal for
/// the connection except [`SendFrameError::Closed`].
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum SendFrameError {
    /// Frame exceeds the current maximum datagram size; it was dropped.
    #[error("frame larger than max datagram size")]
    TooLarge,
    /// Datagrams are unsupported or disabled on this connection.
    #[error("datagrams unsupported")]
    Unsupported,
    /// The connection is closed.
    #[error("connection closed")]
    Closed,
}
