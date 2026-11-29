//! Client engine: dial, handshake, forward, and reconnect with backoff.

mod connect;

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use veil_dataplane::{DeviceError, PacketDevice};
use veil_proto::config::ClientConfig;
use veil_transport::{Backoff, ClientEndpoint};

use crate::Assignment;
use crate::error::NodeError;
use crate::stats::Stats;

/// Creates the local interface once the server has assigned an address.
pub trait DeviceFactory: Send + Sync + 'static {
    /// Device type produced.
    type Device: PacketDevice;

    /// Opens (creates and configures) a device for `assignment`.
    ///
    /// # Errors
    /// Fails if the device cannot be created.
    fn open(&self, assignment: &Assignment) -> Result<Arc<Self::Device>, DeviceError>;
}

/// Observable connection state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientState {
    /// Dialling / handshaking.
    Connecting,
    /// Session established with this assignment.
    Connected(Assignment),
    /// Waiting before the next attempt.
    Backoff(Duration),
    /// `run` has returned.
    Stopped,
}

/// The client engine.
pub struct ClientNode<F: DeviceFactory> {
    cfg: ClientConfig,
    factory: F,
    state: watch::Sender<ClientState>,
    stats: Arc<Stats>,
}

impl<F: DeviceFactory> std::fmt::Debug for ClientNode<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientNode")
            .field("device_id", &self.cfg.device_id)
            .field("state", &*self.state.borrow())
            .finish_non_exhaustive()
    }
}

type Slot<D> = Option<(Assignment, Arc<D>)>;

fn same_interface(a: &Assignment, b: &Assignment) -> bool {
    a.assigned_ip == b.assigned_ip
        && a.prefix_len == b.prefix_len
        && a.effective_mtu == b.effective_mtu
}

impl<F: DeviceFactory> ClientNode<F> {
    /// Creates a client engine. `cfg` must already be validated.
    #[must_use]
    pub fn new(cfg: ClientConfig, factory: F) -> Self {
        let (state, _) = watch::channel(ClientState::Connecting);
        Self {
            cfg,
            factory,
            state,
            stats: Arc::new(Stats::default()),
        }
    }

    /// Subscribes to state changes.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<ClientState> {
        self.state.subscribe()
    }

    /// Data-plane counters.
    #[must_use]
    pub fn stats(&self) -> Arc<Stats> {
        Arc::clone(&self.stats)
    }

    /// Runs until `cancel` fires or a fatal error occurs (rejected identity,
    /// device creation failure). Transient failures are retried with backoff.
    ///
    /// # Errors
    /// Returns fatal errors only.
    pub async fn run(
        &self,
        endpoint: ClientEndpoint,
        cancel: CancellationToken,
    ) -> Result<(), NodeError> {
        let r = &self.cfg.reconnect;
        let mut backoff = Backoff::new(
            Duration::from_millis(r.initial_ms),
            Duration::from_millis(r.max_ms),
        );
        let mut slot: Slot<F::Device> = None;
        let result = loop {
            self.state.send_replace(ClientState::Connecting);
            let attempt = tokio::select! {
                () = cancel.cancelled() => break Ok(()),
                a = connect::dial(&endpoint, &self.cfg) => a,
            };
            match attempt {
                Ok(est) => {
                    backoff.reset();
                    let device = match self.device_for(&mut slot, &est.assignment) {
                        Ok(d) => d,
                        Err(e) => break Err(e),
                    };
                    self.state
                        .send_replace(ClientState::Connected(est.assignment.clone()));
                    if let Err(e) = connect::run_session(est, &*device, &self.stats, &cancel).await
                    {
                        tracing::warn!(error = %e, "session lost");
                    }
                }
                Err(e) if e.is_fatal() => break Err(e),
                Err(e) => tracing::warn!(error = %e, "connect failed"),
            }
            let delay = backoff.next_delay();
            self.state.send_replace(ClientState::Backoff(delay));
            tokio::select! {
                () = cancel.cancelled() => break Ok(()),
                () = tokio::time::sleep(delay) => {}
            }
        };
        endpoint.shutdown(Duration::from_secs(1)).await;
        drop(slot);
        self.state.send_replace(ClientState::Stopped);
        result
    }

    fn device_for(
        &self,
        slot: &mut Slot<F::Device>,
        a: &Assignment,
    ) -> Result<Arc<F::Device>, NodeError> {
        if let Some((current, dev)) = slot.as_ref()
            && same_interface(current, a)
        {
            return Ok(Arc::clone(dev));
        }
        // Tear down the old interface before creating its replacement.
        *slot = None;
        let dev = self.factory.open(a)?;
        tracing::info!(ip = %a.assigned_ip, mtu = a.effective_mtu, "interface ready");
        *slot = Some((a.clone(), Arc::clone(&dev)));
        Ok(dev)
    }
}
