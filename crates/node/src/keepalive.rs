//! Application-level keepalive on the control stream.
//!
//! The client pings every `period`; the server answers and declares the
//! session dead after [`KEEPALIVE_MISSES`] silent periods. The control
//! receiver is not cancel-safe, so it always runs in its own loop and is only
//! dropped when the whole session ends.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::time::{Instant, MissedTickBehavior};
use veil_proto::ControlMessage;
use veil_transport::{ControlReceiver, ControlSender};

use crate::KEEPALIVE_MISSES;
use crate::error::NodeError;

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// Client side: sends pings, expects pongs.
pub(crate) async fn client_keepalive(
    tx: &mut ControlSender,
    rx: &mut ControlReceiver,
    period: Duration,
) -> Result<(), NodeError> {
    let start = Instant::now();
    let last_pong = AtomicU64::new(0);
    let reader = async {
        loop {
            match rx.recv().await? {
                Some(ControlMessage::Pong(_)) => {
                    last_pong.store(millis(start.elapsed()), Ordering::Relaxed);
                }
                Some(_) => return Err(NodeError::Protocol("unexpected control message")),
                None => return Err(NodeError::PeerClosed),
            }
        }
    };
    let deadline = millis(period * KEEPALIVE_MISSES);
    let pinger = async {
        let mut tick = tokio::time::interval(period);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut seq: u64 = 0;
        loop {
            tick.tick().await;
            let silent = millis(start.elapsed()).saturating_sub(last_pong.load(Ordering::Relaxed));
            if silent > deadline {
                return Err(NodeError::KeepaliveTimeout);
            }
            seq = seq.wrapping_add(1);
            tx.send(&ControlMessage::Ping(seq)).await?;
        }
    };
    tokio::select! {
        r = reader => r,
        r = pinger => r,
    }
}

/// Server side: answers pings; fails if the client goes silent.
pub(crate) async fn server_keepalive(
    tx: &mut ControlSender,
    rx: &mut ControlReceiver,
    period: Duration,
) -> Result<(), NodeError> {
    let deadline = period * KEEPALIVE_MISSES;
    loop {
        let Ok(msg) = tokio::time::timeout(deadline, rx.recv()).await else {
            return Err(NodeError::KeepaliveTimeout);
        };
        match msg? {
            Some(ControlMessage::Ping(seq)) => tx.send(&ControlMessage::Pong(seq)).await?,
            Some(_) => return Err(NodeError::Protocol("unexpected control message")),
            None => return Err(NodeError::PeerClosed),
        }
    }
}
