#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration-test crate: test-only code may panic (AGENTS.md §3)"
)]

//! Loopback tests for mutual TLS, datagrams and the control stream.

use std::time::Duration;

use bytes::Bytes;
use veil_proto::ControlMessage;
use veil_transport::pki::{CertAuthority, PemPair};
use veil_transport::{ClientEndpoint, SendFrameError, ServerEndpoint, TlsMaterial, Tunnel};

const SERVER_NAME: &str = "veil-server";

fn material(ca: &CertAuthority, leaf: &PemPair) -> TlsMaterial {
    TlsMaterial::from_pem(
        ca.pem().cert_pem.as_bytes(),
        leaf.cert_pem.as_bytes(),
        leaf.key_pem.as_bytes(),
    )
    .unwrap()
}

fn server(ca: &CertAuthority) -> ServerEndpoint {
    let leaf = ca.issue_server(SERVER_NAME, 1).unwrap();
    ServerEndpoint::bind("127.0.0.1:0".parse().unwrap(), &material(ca, &leaf)).unwrap()
}

async fn accept(server: &ServerEndpoint) -> Result<Tunnel, veil_transport::TransportError> {
    let pending = server.accept().await.unwrap();
    pending.establish().await
}

#[tokio::test]
async fn mutual_tls_datagrams_and_control() {
    let ca = CertAuthority::generate("test ca", 1).unwrap();
    let srv = server(&ca);
    let addr = srv.local_addr().unwrap();
    let client_tls = material(&ca, &ca.issue_client("laptop-01", 1).unwrap());
    let client = ClientEndpoint::new(addr, &client_tls).unwrap();

    let (c, s) = tokio::join!(client.connect(addr, SERVER_NAME), accept(&srv));
    let (c, s) = (c.unwrap(), s.unwrap());
    assert_eq!(s.peer_id(), "laptop-01");
    assert_eq!(c.peer_id(), SERVER_NAME);
    assert!(
        c.max_frame_size() >= 1281,
        "max frame {}",
        c.max_frame_size()
    );

    c.send_frame(Bytes::from_static(b"\x01hello")).unwrap();
    assert_eq!(&s.recv_frame().await.unwrap()[..], b"\x01hello");

    let (mut ctx, mut crx) = c.open_control().await.unwrap();
    ctx.send(&ControlMessage::Ping(9)).await.unwrap();
    let (mut stx, mut srx) = s.accept_control().await.unwrap();
    assert_eq!(srx.recv().await.unwrap(), Some(ControlMessage::Ping(9)));
    stx.send(&ControlMessage::Pong(9)).await.unwrap();
    assert_eq!(crx.recv().await.unwrap(), Some(ControlMessage::Pong(9)));

    let huge = Bytes::from(vec![1u8; 4000]);
    assert_eq!(c.send_frame(huge), Err(SendFrameError::TooLarge));
}

#[tokio::test]
async fn client_from_foreign_ca_is_rejected() {
    let ca = CertAuthority::generate("real ca", 1).unwrap();
    let rogue = CertAuthority::generate("rogue ca", 1).unwrap();
    let srv = server(&ca);
    let addr = srv.local_addr().unwrap();
    // Trusts the real CA (so the server is accepted) but presents a rogue cert.
    let leaf = rogue.issue_client("laptop-01", 1).unwrap();
    let tls = TlsMaterial::from_pem(
        ca.pem().cert_pem.as_bytes(),
        leaf.cert_pem.as_bytes(),
        leaf.key_pem.as_bytes(),
    )
    .unwrap();
    let client = ClientEndpoint::new(addr, &tls).unwrap();
    let res = tokio::time::timeout(Duration::from_secs(5), async {
        let (c, s) = tokio::join!(client.connect(addr, SERVER_NAME), accept(&srv));
        // TLS 1.3: client may finish before the server rejects its certificate,
        // so the client connection must die promptly if it was reported up.
        if let Ok(c) = c {
            let _ = c.closed().await;
        }
        s
    })
    .await
    .unwrap();
    assert!(res.is_err());
}

#[tokio::test]
async fn wrong_server_name_is_rejected() {
    let ca = CertAuthority::generate("test ca", 1).unwrap();
    let srv = server(&ca);
    let addr = srv.local_addr().unwrap();
    let tls = material(&ca, &ca.issue_client("laptop-01", 1).unwrap());
    let client = ClientEndpoint::new(addr, &tls).unwrap();
    let accept_task = async {
        let _ = tokio::time::timeout(Duration::from_secs(2), accept(&srv)).await;
    };
    let (c, ()) = tokio::join!(client.connect(addr, "other-name"), accept_task);
    assert!(c.is_err());
}

#[test]
fn loose_key_permissions_rejected() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("veil-perm-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ca = CertAuthority::generate("test ca", 1).unwrap();
    let leaf = ca.issue_client("laptop-01", 1).unwrap();
    let paths = veil_proto::config::TlsPaths {
        ca_cert: dir.join("ca.crt"),
        cert: dir.join("c.crt"),
        key: dir.join("c.key"),
    };
    std::fs::write(&paths.ca_cert, &ca.pem().cert_pem).unwrap();
    std::fs::write(&paths.cert, &leaf.cert_pem).unwrap();
    std::fs::write(&paths.key, &leaf.key_pem).unwrap();
    std::fs::set_permissions(&paths.key, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        TlsMaterial::load(&paths),
        Err(veil_transport::TransportError::KeyPermissions(_))
    ));
    std::fs::set_permissions(&paths.key, std::fs::Permissions::from_mode(0o600)).unwrap();
    TlsMaterial::load(&paths).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}
