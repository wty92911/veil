//! In-memory [`PacketDevice`] backed by bounded tokio channels.
//!
//! The [`ChannelPeer`] half plays the role of the OS network stack: packets
//! injected there appear on [`PacketDevice::recv_packet`], and packets sent
//! into the device are observed with [`ChannelPeer::recv`].

use bytes::Bytes;
use tokio::sync::{Mutex, mpsc};

use crate::device::{DeviceError, PacketDevice};

/// In-memory virtual interface.
#[derive(Debug)]
pub struct ChannelDevice {
    to_stack: mpsc::Sender<Bytes>,
    from_stack: Mutex<mpsc::Receiver<Bytes>>,
    mtu: u16,
}

/// The "network stack" side of a [`ChannelDevice`].
#[derive(Debug)]
pub struct ChannelPeer {
    to_device: mpsc::Sender<Bytes>,
    from_device: mpsc::Receiver<Bytes>,
}

impl ChannelDevice {
    /// Creates a device and its stack-side peer. `capacity` bounds each
    /// direction's queue.
    #[must_use]
    pub fn pair(mtu: u16, capacity: usize) -> (Self, ChannelPeer) {
        let (to_stack, from_device) = mpsc::channel(capacity.max(1));
        let (to_device, from_stack) = mpsc::channel(capacity.max(1));
        let dev = Self {
            to_stack,
            from_stack: Mutex::new(from_stack),
            mtu,
        };
        (
            dev,
            ChannelPeer {
                to_device,
                from_device,
            },
        )
    }
}

impl PacketDevice for ChannelDevice {
    async fn recv_packet(&self) -> Result<Bytes, DeviceError> {
        // tokio's async Mutex may be held across .await; there is a single reader.
        let mut rx = self.from_stack.lock().await;
        rx.recv().await.ok_or(DeviceError::Closed)
    }

    async fn send_packet(&self, packet: Bytes) -> Result<(), DeviceError> {
        self.to_stack
            .send(packet)
            .await
            .map_err(|_| DeviceError::Closed)
    }

    fn mtu(&self) -> u16 {
        self.mtu
    }
}

impl ChannelPeer {
    /// Injects a packet as if the OS routed it into the interface.
    ///
    /// # Errors
    /// Returns [`DeviceError::Closed`] if the device was dropped.
    pub async fn inject(&self, packet: Bytes) -> Result<(), DeviceError> {
        self.to_device
            .send(packet)
            .await
            .map_err(|_| DeviceError::Closed)
    }

    /// Waits for the next packet the device delivered to the stack.
    pub async fn recv(&mut self) -> Option<Bytes> {
        self.from_device.recv().await
    }

    /// Returns a delivered packet if one is already queued.
    pub fn try_recv(&mut self) -> Option<Bytes> {
        self.from_device.try_recv().ok()
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use super::ChannelDevice;
    use crate::device::{DeviceError, PacketDevice};

    #[tokio::test]
    async fn packets_flow_both_ways() {
        let (dev, mut peer) = ChannelDevice::pair(1280, 4);
        peer.inject(Bytes::from_static(b"in")).await.unwrap();
        assert_eq!(&dev.recv_packet().await.unwrap()[..], b"in");
        dev.send_packet(Bytes::from_static(b"out")).await.unwrap();
        assert_eq!(&peer.recv().await.unwrap()[..], b"out");
        assert_eq!(dev.mtu(), 1280);
    }

    #[tokio::test]
    async fn closed_when_peer_dropped() {
        let (dev, peer) = ChannelDevice::pair(1280, 4);
        drop(peer);
        assert!(matches!(dev.recv_packet().await, Err(DeviceError::Closed)));
        assert!(matches!(
            dev.send_packet(Bytes::new()).await,
            Err(DeviceError::Closed)
        ));
    }
}
