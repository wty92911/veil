#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration-test crate: test-only code may panic (AGENTS.md §3)"
)]

//! Dashboard-facing engine API over real QUIC: live views and peer edits.

mod common;

use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime};

use common::*;
use veil_dataplane::packet::build_icmpv4_echo;
use veil_node::NodeError;
use veil_node::server::PeerChange;
use veil_proto::RejectCode;
use veil_proto::config::PeerConfig;

const NEW_IP: Ipv4Addr = Ipv4Addr::new(10, 10, 0, 42);

fn peer(address: Ipv4Addr, name: Option<&str>) -> PeerConfig {
    PeerConfig {
        device_id: DEVICE.into(),
        address,
        name: name.map(Into::into),
    }
}

#[tokio::test]
async fn view_reports_session_traffic_and_platform() {
    let pki = Pki::new();
    let mut srv = start_server(&pki, "127.0.0.1:0".parse().unwrap());
    let mut cli = start_client(&pki, srv.addr, DEVICE, DEVICE);
    wait_connected(&mut cli.state).await;
    let mut cstack = cli.stacks.recv().await.unwrap();

    let offline = srv.node.view();
    assert_eq!(offline.devices.len(), 1);
    let req = build_icmpv4_echo(CLIENT_IP, SERVER_IP, 3, 1, b"stats", true);
    let len = u64::try_from(req.len()).unwrap();
    deliver(&cstack, &mut srv.stack, req).await;
    let reply = build_icmpv4_echo(SERVER_IP, CLIENT_IP, 3, 1, b"stats", false);
    deliver(&srv.stack, &mut cstack, reply).await;

    let view = srv.node.view();
    let dev = &view.devices[0];
    assert_eq!((dev.device_id.as_str(), dev.address), (DEVICE, CLIENT_IP));
    let s = dev.session.as_ref().expect("device should be online");
    assert!(s.stats.rx_packets >= 1 && s.stats.rx_bytes >= len);
    assert!(s.stats.tx_packets >= 1);
    assert!(
        s.client_info.contains(std::env::consts::OS),
        "{}",
        s.client_info
    );
    assert!(s.remote.ip().is_loopback());
    assert!(s.connected_at <= SystemTime::now());
    assert!(view.totals.rx_bytes >= s.stats.rx_bytes);
    assert_eq!(view.tunnel.address, SERVER_IP);

    cli.cancel.cancel();
    cli.task.await.unwrap().unwrap();
    tokio::time::timeout(WAIT, async {
        while srv.node.view().devices[0].session.is_some() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(srv.node.view().devices[0].last_seen.is_some());
    srv.cancel.cancel();
}

#[tokio::test]
async fn rename_is_live_and_keeps_the_session() {
    let pki = Pki::new();
    let srv = start_server(&pki, "127.0.0.1:0".parse().unwrap());
    let mut cli = start_client(&pki, srv.addr, DEVICE, DEVICE);
    wait_connected(&mut cli.state).await;
    let changes = srv
        .node
        .set_peers(vec![peer(CLIENT_IP, Some("Laptop"))])
        .unwrap();
    assert_eq!(changes, Vec::new());
    let dev = &srv.node.view().devices[0];
    assert_eq!(dev.name.as_deref(), Some("Laptop"));
    assert!(dev.session.is_some());
    assert_eq!(cli.opened.load(std::sync::atomic::Ordering::SeqCst), 1);
    srv.cancel.cancel();
    cli.cancel.cancel();
}

#[tokio::test]
async fn address_change_moves_the_client_to_its_new_ip() {
    let pki = Pki::new();
    let mut srv = start_server(&pki, "127.0.0.1:0".parse().unwrap());
    let mut cli = start_client(&pki, srv.addr, DEVICE, DEVICE);
    assert_eq!(wait_connected(&mut cli.state).await.assigned_ip, CLIENT_IP);
    let _old = cli.stacks.recv().await.unwrap();

    let changes = srv.node.set_peers(vec![peer(NEW_IP, None)]).unwrap();
    assert_eq!(changes, vec![PeerChange::Moved(DEVICE.into())]);
    let a = tokio::time::timeout(WAIT, async {
        loop {
            let a = wait_connected(&mut cli.state).await;
            if a.assigned_ip == NEW_IP {
                break a;
            }
            cli.state.changed().await.unwrap();
        }
    })
    .await
    .expect("client never got the new address");
    assert_eq!(a.assigned_ip, NEW_IP);
    // A fresh interface with the new address carries traffic.
    let mut cstack = cli.stacks.recv().await.unwrap();
    let req = build_icmpv4_echo(NEW_IP, SERVER_IP, 4, 1, b"moved", true);
    deliver(&cstack, &mut srv.stack, req).await;
    let reply = build_icmpv4_echo(SERVER_IP, NEW_IP, 4, 1, b"moved", false);
    deliver(&srv.stack, &mut cstack, reply).await;
    let view = srv.node.view();
    assert_eq!(view.devices[0].address, NEW_IP);
    assert!(view.devices[0].session.is_some());
    srv.cancel.cancel();
    cli.cancel.cancel();
}

#[tokio::test]
async fn removing_a_device_disconnects_it_for_good() {
    let pki = Pki::new();
    let srv = start_server(&pki, "127.0.0.1:0".parse().unwrap());
    let mut cli = start_client(&pki, srv.addr, DEVICE, DEVICE);
    wait_connected(&mut cli.state).await;
    let changes = srv.node.set_peers(Vec::new()).unwrap();
    assert_eq!(changes, vec![PeerChange::Removed(DEVICE.into())]);
    let res = tokio::time::timeout(WAIT, cli.task).await.unwrap().unwrap();
    assert!(
        matches!(
            res,
            Err(NodeError::Rejected {
                code: RejectCode::UnknownDevice,
                ..
            })
        ),
        "{res:?}"
    );
    assert!(srv.node.view().devices.is_empty());
    assert_eq!(srv.node.session_count(), 0);
    srv.cancel.cancel();
}

#[tokio::test]
async fn invalid_tables_are_rejected_without_side_effects() {
    let pki = Pki::new();
    let srv = start_server(&pki, "127.0.0.1:0".parse().unwrap());
    let mut cli = start_client(&pki, srv.addr, DEVICE, DEVICE);
    wait_connected(&mut cli.state).await;
    for bad in [
        vec![peer(SERVER_IP, None)],
        vec![peer(Ipv4Addr::new(192, 168, 1, 2), None)],
        vec![peer(CLIENT_IP, None), peer(NEW_IP, None)],
    ] {
        assert!(srv.node.set_peers(bad).is_err());
    }
    assert_eq!(srv.node.peers(), vec![peer(CLIENT_IP, None)]);
    assert_eq!(srv.node.session_count(), 1);
    srv.cancel.cancel();
    cli.cancel.cancel();
}
