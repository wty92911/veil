//! `veil probe`: answer ICMP echo requests for a fake peer address directly on
//! the local interface. Proves interface creation, addressing, routing and
//! packet framing without a second machine.

use std::net::Ipv4Addr;

use tokio_util::sync::CancellationToken;
use veil_dataplane::PacketDevice;
use veil_dataplane::packet::reflect_icmpv4_echo;

use crate::error::NodeError;

/// Reflects echo requests addressed to `peer` until cancelled. Returns the
/// number of replies sent.
///
/// # Errors
/// Fails if the device fails.
pub async fn run_probe<D: PacketDevice>(
    device: &D,
    peer: Ipv4Addr,
    cancel: &CancellationToken,
) -> Result<u64, NodeError> {
    let mut replies = 0u64;
    loop {
        let packet = tokio::select! {
            () = cancel.cancelled() => return Ok(replies),
            p = device.recv_packet() => p?,
        };
        if let Some(reply) = reflect_icmpv4_echo(&packet, peer) {
            device.send_packet(reply).await?;
            replies += 1;
            tracing::debug!(replies, "echo reply sent");
        } else {
            tracing::trace!(len = packet.len(), "ignoring packet");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use tokio_util::sync::CancellationToken;
    use veil_dataplane::ChannelDevice;
    use veil_dataplane::packet::build_icmpv4_echo;

    use super::run_probe;

    #[tokio::test]
    async fn probe_answers_pings_for_peer_only() {
        let (dev, mut stack) = ChannelDevice::pair(1280, 8);
        let me = Ipv4Addr::new(10, 10, 0, 1);
        let peer = Ipv4Addr::new(10, 10, 0, 2);
        let cancel = CancellationToken::new();
        let task = {
            let cancel = cancel.clone();
            tokio::spawn(async move { run_probe(&dev, peer, &cancel).await })
        };
        stack
            .inject(build_icmpv4_echo(
                me,
                Ipv4Addr::new(10, 10, 0, 3),
                1,
                1,
                b"x",
                true,
            ))
            .await
            .unwrap();
        stack
            .inject(build_icmpv4_echo(me, peer, 1, 2, b"x", true))
            .await
            .unwrap();
        let reply = stack.recv().await.unwrap();
        assert_eq!(reply, build_icmpv4_echo(peer, me, 1, 2, b"x", false));
        cancel.cancel();
        assert_eq!(task.await.unwrap().unwrap(), 1);
        assert!(stack.try_recv().is_none());
    }
}
