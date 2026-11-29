//! Shared harness: in-memory PKI, server and client wired to `ChannelDevice`s.
#![allow(
    dead_code,
    reason = "each test binary uses a different subset of the harness"
)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use veil_dataplane::{ChannelDevice, ChannelPeer, DeviceError};
use veil_node::client::{ClientNode, ClientState, DeviceFactory};
use veil_node::server::{ServerNode, ServerPolicy};
use veil_node::{Assignment, NodeError};
use veil_proto::config::{ClientConfig, PeerConfig, ReconnectConfig, TlsPaths, TunnelConfig};
use veil_transport::pki::CertAuthority;
use veil_transport::{ClientEndpoint, ServerEndpoint, TlsMaterial};

pub const SERVER_NAME: &str = "veil-server";
pub const SERVER_IP: Ipv4Addr = Ipv4Addr::new(10, 10, 0, 1);
pub const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 10, 0, 2);
pub const DEVICE: &str = "laptop-01";
pub const WAIT: Duration = Duration::from_secs(10);

pub struct Pki {
    pub ca: CertAuthority,
}

impl Pki {
    pub fn new() -> Self {
        Self {
            ca: CertAuthority::generate("veil test ca", 1).unwrap(),
        }
    }

    fn material(&self, leaf: &veil_transport::pki::PemPair) -> TlsMaterial {
        TlsMaterial::from_pem(
            self.ca.pem().cert_pem.as_bytes(),
            leaf.cert_pem.as_bytes(),
            leaf.key_pem.as_bytes(),
        )
        .unwrap()
    }

    pub fn server_tls(&self) -> TlsMaterial {
        self.material(&self.ca.issue_server(SERVER_NAME, 1).unwrap())
    }

    pub fn client_tls(&self, device_id: &str) -> TlsMaterial {
        self.material(&self.ca.issue_client(device_id, 1).unwrap())
    }
}

pub struct TestServer {
    pub node: ServerNode<ChannelDevice>,
    pub stack: ChannelPeer,
    pub addr: SocketAddr,
    pub cancel: CancellationToken,
    pub task: JoinHandle<Result<(), NodeError>>,
}

pub fn policy(keepalive_secs: u16) -> ServerPolicy {
    let tunnel = TunnelConfig {
        address: SERVER_IP,
        prefix_len: 24,
        mtu: 1280,
        keepalive_secs,
    };
    ServerPolicy::new(
        tunnel,
        &[PeerConfig {
            device_id: DEVICE.into(),
            address: CLIENT_IP,
            name: None,
        }],
    )
}

pub fn start_server(pki: &Pki, bind: SocketAddr) -> TestServer {
    let endpoint = ServerEndpoint::bind(bind, &pki.server_tls()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    let (dev, stack) = ChannelDevice::pair(1280, 64);
    let node = ServerNode::new(Arc::new(dev), policy(1));
    let cancel = CancellationToken::new();
    let task = {
        let (node, cancel) = (node.clone(), cancel.clone());
        tokio::spawn(async move { node.run(endpoint, cancel).await })
    };
    TestServer {
        node,
        stack,
        addr,
        cancel,
        task,
    }
}

/// Factory handing every created device's stack side to the test.
pub struct ChannelFactory {
    pub stacks: mpsc::Sender<ChannelPeer>,
    pub opened: Arc<AtomicUsize>,
}

impl DeviceFactory for ChannelFactory {
    type Device = ChannelDevice;

    fn open(&self, a: &Assignment) -> Result<Arc<ChannelDevice>, DeviceError> {
        let (dev, stack) = ChannelDevice::pair(a.effective_mtu, 64);
        self.stacks
            .try_send(stack)
            .map_err(|_| DeviceError::Closed)?;
        self.opened.fetch_add(1, Ordering::SeqCst);
        Ok(Arc::new(dev))
    }
}

pub struct TestClient {
    pub node: Arc<ClientNode<ChannelFactory>>,
    pub state: watch::Receiver<ClientState>,
    pub stacks: mpsc::Receiver<ChannelPeer>,
    pub opened: Arc<AtomicUsize>,
    pub cancel: CancellationToken,
    pub task: JoinHandle<Result<(), NodeError>>,
}

pub fn client_config(server: SocketAddr, device_id: &str) -> ClientConfig {
    ClientConfig {
        server,
        server_name: SERVER_NAME.into(),
        device_id: device_id.into(),
        mtu: 1280,
        tls: TlsPaths {
            ca_cert: "unused".into(),
            cert: "unused".into(),
            key: "unused".into(),
        },
        reconnect: ReconnectConfig {
            initial_ms: 50,
            max_ms: 200,
        },
        interface: veil_proto::config::InterfaceConfig::default(),
    }
}

pub fn start_client(pki: &Pki, server: SocketAddr, cert_id: &str, device_id: &str) -> TestClient {
    let endpoint = ClientEndpoint::new(server, &pki.client_tls(cert_id)).unwrap();
    let (tx, stacks) = mpsc::channel(8);
    let opened = Arc::new(AtomicUsize::new(0));
    let factory = ChannelFactory {
        stacks: tx,
        opened: Arc::clone(&opened),
    };
    let node = Arc::new(ClientNode::new(client_config(server, device_id), factory));
    let state = node.subscribe();
    let cancel = CancellationToken::new();
    let task = {
        let (node, cancel) = (Arc::clone(&node), cancel.clone());
        tokio::spawn(async move { node.run(endpoint, cancel).await })
    };
    TestClient {
        node,
        state,
        stacks,
        opened,
        cancel,
        task,
    }
}

pub async fn wait_connected(state: &mut watch::Receiver<ClientState>) -> Assignment {
    let s = tokio::time::timeout(
        WAIT,
        state.wait_for(|s| matches!(s, ClientState::Connected(_))),
    )
    .await
    .expect("timed out waiting for connection")
    .unwrap()
    .clone();
    match s {
        ClientState::Connected(a) => a,
        other => panic!("unexpected state {other:?}"),
    }
}

pub async fn wait_disconnected(state: &mut watch::Receiver<ClientState>) {
    tokio::time::timeout(
        WAIT,
        state.wait_for(|s| !matches!(s, ClientState::Connected(_))),
    )
    .await
    .expect("timed out waiting for disconnect")
    .unwrap();
}

pub async fn recv(stack: &mut ChannelPeer) -> bytes::Bytes {
    tokio::time::timeout(WAIT, stack.recv())
        .await
        .expect("timed out waiting for packet")
        .unwrap()
}

/// Sends `pkt` repeatedly until the other side sees it (datagrams are
/// unreliable and the first ones may race session setup).
pub async fn deliver(from: &ChannelPeer, to: &mut ChannelPeer, pkt: bytes::Bytes) {
    for _ in 0..50 {
        from.inject(pkt.clone()).await.unwrap();
        if let Ok(Some(got)) = tokio::time::timeout(Duration::from_millis(200), to.recv()).await {
            assert_eq!(got, pkt);
            return;
        }
    }
    panic!("packet never delivered");
}
