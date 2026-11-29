//! veil server dashboard.
//!
//! * JSON admin API under `/api` (see [`api`]) over the engine's
//!   [`Network`] view: devices, sessions, traffic; rename / readdress / add /
//!   remove devices.
//! * Edits are validated, written back to `server.toml` (comments kept, see
//!   [`store`]) and then applied live — in that order, so the file is never
//!   behind the running server.
//! * A static single-page UI embedded in the binary (`web/`).
//!
//! Access ([`auth`]): a bearer token when configured; without a token the
//! listener must be loopback and only loopback `Host` headers are served.

mod api;
mod assets;
mod auth;
mod dto;
pub mod store;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use veil_dataplane::PacketDevice;
use veil_node::server::{NetworkView, PeerChange, ServerNode};
use veil_proto::config::{AdminConfig, ConfigError, PeerConfig};

pub use store::{ConfigStore, StoreError};

/// What the dashboard needs from the engine. Implemented for every
/// [`ServerNode`]; object-safe so the router is not generic.
pub trait Network: Send + Sync + 'static {
    /// Current snapshot.
    fn view(&self) -> NetworkView;
    /// Current peer table.
    fn peers(&self) -> Vec<PeerConfig>;
    /// Replaces the peer table live.
    ///
    /// # Errors
    /// Invalid tables are rejected unchanged.
    fn set_peers(&self, peers: Vec<PeerConfig>) -> Result<Vec<PeerChange>, ConfigError>;
}

impl<D: PacketDevice> Network for ServerNode<D> {
    fn view(&self) -> NetworkView {
        ServerNode::view(self)
    }
    fn peers(&self) -> Vec<PeerConfig> {
        ServerNode::peers(self)
    }
    fn set_peers(&self, peers: Vec<PeerConfig>) -> Result<Vec<PeerChange>, ConfigError> {
        ServerNode::set_peers(self, peers)
    }
}

/// Shared router state.
#[derive(Clone)]
pub(crate) struct AppState {
    pub(crate) net: Arc<dyn Network>,
    pub(crate) store: Arc<ConfigStore>,
    pub(crate) access: Arc<auth::Access>,
    /// Serialises read-modify-persist-apply edits.
    pub(crate) edits: Arc<tokio::sync::Mutex<()>>,
}

/// Builds the dashboard router (API + static UI).
pub fn router(net: Arc<dyn Network>, store: ConfigStore, cfg: &AdminConfig) -> Router {
    let state = AppState {
        net,
        store: Arc::new(store),
        access: Arc::new(auth::Access::new(cfg)),
        edits: Arc::new(tokio::sync::Mutex::new(())),
    };
    Router::new()
        .nest("/api", api::routes(state.clone()))
        .merge(assets::routes())
        .layer(axum::middleware::from_fn_with_state(state, auth::guard))
}

/// Binds the dashboard listener (fail fast at startup).
///
/// # Errors
/// Fails if the address cannot be bound.
pub async fn bind(cfg: &AdminConfig) -> std::io::Result<TcpListener> {
    TcpListener::bind(cfg.listen).await
}

/// Serves `app` until `cancel` fires.
///
/// # Errors
/// Fails on listener IO errors.
pub async fn serve(
    listener: TcpListener,
    app: Router,
    cancel: CancellationToken,
) -> std::io::Result<()> {
    let addr: Option<SocketAddr> = listener.local_addr().ok();
    tracing::info!(addr = ?addr, "dashboard listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(cancel.cancelled_owned())
        .await
}
