//! A tunnel is one QUIC connection: unreliable datagrams for IP packets plus a
//! single bidirectional control stream.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use quinn::{SendDatagramError, VarInt};
use rustls_pki_types::CertificateDer;
use veil_proto::ControlMessage;
use veil_proto::control::LEN_PREFIX;

use crate::error::{SendFrameError, TransportError};
use crate::identity::device_id_from_cert;

/// Application close codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseCode {
    /// Orderly shutdown.
    Shutdown = 0,
    /// Handshake rejected.
    Rejected = 1,
    /// Peer stopped answering keepalives.
    KeepaliveTimeout = 2,
    /// Peer violated the protocol.
    ProtocolError = 3,
    /// A newer session for the same device replaced this one.
    Replaced = 4,
    /// The server's peer table changed (e.g. new address); reconnect.
    Reconfigured = 5,
    /// The device was removed from the server's peer table.
    Revoked = 6,
}

/// One established, mutually authenticated QUIC connection.
#[derive(Debug, Clone)]
pub struct Tunnel {
    conn: quinn::Connection,
    peer_id: Arc<str>,
}

impl Tunnel {
    pub(crate) fn from_connection(conn: quinn::Connection) -> Result<Self, TransportError> {
        let peer_id = conn
            .peer_identity()
            .and_then(|any| any.downcast::<Vec<CertificateDer<'static>>>().ok())
            .and_then(|chain| chain.first().and_then(device_id_from_cert))
            .ok_or(TransportError::MissingIdentity)?;
        if conn.max_datagram_size().is_none() {
            conn.close(
                VarInt::from_u32(CloseCode::ProtocolError as u32),
                b"datagrams required",
            );
            return Err(TransportError::DatagramsUnsupported);
        }
        Ok(Self {
            conn,
            peer_id: peer_id.into(),
        })
    }

    /// Identity from the peer's certificate (device id or server name).
    #[must_use]
    pub fn peer_id(&self) -> &str {
        &self.peer_id
    }

    /// Current remote address (changes on migration).
    #[must_use]
    pub fn remote_addr(&self) -> SocketAddr {
        self.conn.remote_address()
    }

    /// Current smoothed round-trip time estimate.
    #[must_use]
    pub fn rtt(&self) -> std::time::Duration {
        self.conn.rtt()
    }

    /// Process-unique connection id.
    #[must_use]
    pub fn id(&self) -> usize {
        self.conn.stable_id()
    }

    /// Largest frame that can currently be sent (0 if datagrams are unavailable).
    #[must_use]
    pub fn max_frame_size(&self) -> usize {
        self.conn.max_datagram_size().unwrap_or(0)
    }

    /// Sends one data frame as an unreliable datagram.
    ///
    /// # Errors
    /// See [`SendFrameError`]; only `Closed` is fatal.
    pub fn send_frame(&self, frame: Bytes) -> Result<(), SendFrameError> {
        self.conn.send_datagram(frame).map_err(|e| match e {
            SendDatagramError::TooLarge => SendFrameError::TooLarge,
            SendDatagramError::UnsupportedByPeer | SendDatagramError::Disabled => {
                SendFrameError::Unsupported
            }
            SendDatagramError::ConnectionLost(_) => SendFrameError::Closed,
        })
    }

    /// Receives the next data frame.
    ///
    /// # Errors
    /// Fails once the connection is closed.
    pub async fn recv_frame(&self) -> Result<Bytes, TransportError> {
        Ok(self.conn.read_datagram().await?)
    }

    /// Opens the control stream (client side).
    ///
    /// # Errors
    /// Fails if the connection is closed.
    pub async fn open_control(&self) -> Result<(ControlSender, ControlReceiver), TransportError> {
        let (send, recv) = self.conn.open_bi().await?;
        Ok(control_pair(send, recv))
    }

    /// Accepts the control stream (server side).
    ///
    /// # Errors
    /// Fails if the connection is closed.
    pub async fn accept_control(&self) -> Result<(ControlSender, ControlReceiver), TransportError> {
        let (send, recv) = self.conn.accept_bi().await?;
        Ok(control_pair(send, recv))
    }

    /// Closes the connection with an application code.
    pub fn close(&self, code: CloseCode, reason: &str) {
        self.conn
            .close(VarInt::from_u32(code as u32), reason.as_bytes());
    }

    /// Resolves when the connection is closed, with the reason.
    pub async fn closed(&self) -> TransportError {
        TransportError::Connection(self.conn.closed().await)
    }
}

fn control_pair(
    send: quinn::SendStream,
    recv: quinn::RecvStream,
) -> (ControlSender, ControlReceiver) {
    (
        ControlSender { send },
        ControlReceiver {
            recv,
            body: BytesMut::new(),
        },
    )
}

/// Write half of the control stream.
#[derive(Debug)]
pub struct ControlSender {
    send: quinn::SendStream,
}

impl ControlSender {
    /// Sends one control message.
    ///
    /// # Errors
    /// Fails if the stream or connection is closed.
    pub async fn send(&mut self, msg: &ControlMessage) -> Result<(), TransportError> {
        self.send.write_all(&msg.encode()).await?;
        Ok(())
    }
}

/// Read half of the control stream.
#[derive(Debug)]
pub struct ControlReceiver {
    recv: quinn::RecvStream,
    body: BytesMut,
}

impl ControlReceiver {
    /// Receives the next control message; `Ok(None)` on clean end of stream.
    ///
    /// # Errors
    /// Fails on IO errors, truncation or undecodable messages.
    pub async fn recv(&mut self) -> Result<Option<ControlMessage>, TransportError> {
        let mut prefix = [0u8; LEN_PREFIX];
        match self.recv.read_exact(&mut prefix).await {
            Ok(()) => {}
            Err(quinn::ReadExactError::FinishedEarly(0)) => return Ok(None),
            Err(quinn::ReadExactError::FinishedEarly(_)) => {
                return Err(TransportError::UnexpectedEof);
            }
            Err(quinn::ReadExactError::ReadError(e)) => return Err(e.into()),
        }
        let len = ControlMessage::body_len(prefix)?;
        self.body.clear();
        self.body.resize(len, 0);
        match self.recv.read_exact(&mut self.body).await {
            Ok(()) => {}
            Err(quinn::ReadExactError::FinishedEarly(_)) => {
                return Err(TransportError::UnexpectedEof);
            }
            Err(quinn::ReadExactError::ReadError(e)) => return Err(e.into()),
        }
        Ok(Some(ControlMessage::decode_body(&self.body)?))
    }
}
