#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration-test crate: test-only code may panic (AGENTS.md §3)"
)]

//! End-to-end: real QUIC over loopback, in-memory interfaces on both ends.

mod common;

use std::sync::atomic::Ordering;
use std::time::Duration;

use common::*;
use veil_dataplane::packet::build_icmpv4_echo;
use veil_node::NodeError;
use veil_node::client::ClientState;
use veil_proto::RejectCode;

#[tokio::test]
async fn icmp_echo_roundtrip_through_tunnel() {
    let pki = Pki::new();
    let mut srv = start_server(&pki, "127.0.0.1:0".parse().unwrap());
    let mut cli = start_client(&pki, srv.addr, DEVICE, DEVICE);
    let a = wait_connected(&mut cli.state).await;
    assert_eq!(a.assigned_ip, CLIENT_IP);
    assert_eq!(a.server_ip, SERVER_IP);
    assert_eq!(a.effective_mtu, 1280);
    let mut cstack = cli.stacks.recv().await.unwrap();

    let req = build_icmpv4_echo(CLIENT_IP, SERVER_IP, 7, 1, b"ping", true);
    deliver(&cstack, &mut srv.stack, req).await;
    let reply = build_icmpv4_echo(SERVER_IP, CLIENT_IP, 7, 1, b"ping", false);
    deliver(&srv.stack, &mut cstack, reply).await;

    assert_eq!(srv.node.session_count(), 1);
    assert!(cli.node.stats().snapshot().tx_packets >= 1);
    assert!(srv.node.stats().snapshot().rx_packets >= 1);

    cli.cancel.cancel();
    cli.task.await.unwrap().unwrap();
    assert_eq!(*cli.state.borrow(), ClientState::Stopped);
    srv.cancel.cancel();
    srv.task.await.unwrap().unwrap();
}

#[tokio::test]
async fn spoofed_oversized_and_unroutable_packets_are_dropped() {
    let pki = Pki::new();
    let mut srv = start_server(&pki, "127.0.0.1:0".parse().unwrap());
    let mut cli = start_client(&pki, srv.addr, DEVICE, DEVICE);
    wait_connected(&mut cli.state).await;
    let mut cstack = cli.stacks.recv().await.unwrap();
    // Session is live once a legit packet makes it through.
    let ok = build_icmpv4_echo(CLIENT_IP, SERVER_IP, 1, 1, b"", true);
    deliver(&cstack, &mut srv.stack, ok).await;

    let spoofed = build_icmpv4_echo("10.10.0.99".parse().unwrap(), SERVER_IP, 1, 2, b"", true);
    cstack.inject(spoofed).await.unwrap();
    let big = build_icmpv4_echo(CLIENT_IP, SERVER_IP, 1, 3, &[0u8; 1400], true);
    cstack.inject(big).await.unwrap();
    let nowhere = build_icmpv4_echo(SERVER_IP, "10.10.0.50".parse().unwrap(), 1, 4, b"", true);
    srv.stack.inject(nowhere).await.unwrap();

    let marker = build_icmpv4_echo(CLIENT_IP, SERVER_IP, 1, 5, b"marker", true);
    deliver(&cstack, &mut srv.stack, marker).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        srv.stack.try_recv().is_none(),
        "spoofed/oversized packet leaked"
    );
    assert!(cstack.try_recv().is_none());
    assert_eq!(srv.node.stats().snapshot().dropped_spoofed, 1);
    assert_eq!(cli.node.stats().snapshot().dropped_too_large, 1);
    assert_eq!(srv.node.stats().snapshot().dropped_no_route, 1);
    srv.cancel.cancel();
    cli.cancel.cancel();
}

#[tokio::test]
async fn identity_mismatch_is_fatal() {
    let pki = Pki::new();
    let srv = start_server(&pki, "127.0.0.1:0".parse().unwrap());
    // Certificate says laptop-01, handshake claims phone-01.
    let cli = start_client(&pki, srv.addr, DEVICE, "phone-01");
    let res = tokio::time::timeout(WAIT, cli.task).await.unwrap().unwrap();
    assert!(
        matches!(
            res,
            Err(NodeError::Rejected {
                code: RejectCode::IdentityMismatch,
                ..
            })
        ),
        "{res:?}"
    );
    assert_eq!(cli.opened.load(Ordering::SeqCst), 0);
    srv.cancel.cancel();
}

#[tokio::test]
async fn unknown_device_is_fatal() {
    let pki = Pki::new();
    let srv = start_server(&pki, "127.0.0.1:0".parse().unwrap());
    let cli = start_client(&pki, srv.addr, "ghost", "ghost");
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
    srv.cancel.cancel();
}

#[tokio::test]
async fn client_reconnects_after_server_restart_and_keeps_its_interface() {
    let pki = Pki::new();
    let srv = start_server(&pki, "127.0.0.1:0".parse().unwrap());
    let addr = srv.addr;
    let mut cli = start_client(&pki, addr, DEVICE, DEVICE);
    wait_connected(&mut cli.state).await;
    let mut cstack = cli.stacks.recv().await.unwrap();

    srv.cancel.cancel();
    srv.task.await.unwrap().unwrap();
    wait_disconnected(&mut cli.state).await;
    assert_eq!(srv.node.session_count(), 0);

    let mut srv2 = start_server(&pki, addr);
    wait_connected(&mut cli.state).await;
    let req = build_icmpv4_echo(CLIENT_IP, SERVER_IP, 9, 1, b"again", true);
    deliver(&cstack, &mut srv2.stack, req).await;
    let reply = build_icmpv4_echo(SERVER_IP, CLIENT_IP, 9, 1, b"again", false);
    deliver(&srv2.stack, &mut cstack, reply).await;
    assert_eq!(
        cli.opened.load(Ordering::SeqCst),
        1,
        "interface must be reused"
    );

    cli.cancel.cancel();
    cli.task.await.unwrap().unwrap();
    srv2.cancel.cancel();
    srv2.task.await.unwrap().unwrap();
}

#[tokio::test]
async fn server_detects_client_disappearing() {
    let pki = Pki::new();
    let srv = start_server(&pki, "127.0.0.1:0".parse().unwrap());
    let mut cli = start_client(&pki, srv.addr, DEVICE, DEVICE);
    wait_connected(&mut cli.state).await;
    assert_eq!(srv.node.session_count(), 1);
    // Abort without graceful close: the server must notice via QUIC close or
    // missed keepalives and drop the route.
    cli.task.abort();
    let _ = cli.task.await;
    tokio::time::timeout(WAIT, async {
        while srv.node.session_count() != 0 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("server kept a dead session");
    srv.cancel.cancel();
}
