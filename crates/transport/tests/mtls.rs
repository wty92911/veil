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

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("veil-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_material(dir: &std::path::Path) -> veil_proto::config::TlsPaths {
    use veil_transport::secret_file::{write_public, write_secret};
    let ca = CertAuthority::generate("test ca", 1).unwrap();
    let leaf = ca.issue_client("laptop-01", 1).unwrap();
    let paths = veil_proto::config::TlsPaths {
        ca_cert: dir.join("ca.crt"),
        cert: dir.join("c.crt"),
        key: dir.join("c.key"),
    };
    write_public(&paths.ca_cert, ca.pem().cert_pem.as_bytes()).unwrap();
    write_public(&paths.cert, leaf.cert_pem.as_bytes()).unwrap();
    write_secret(&paths.key, leaf.key_pem.as_bytes()).unwrap();
    paths
}

/// Grants read access to a broad group, the classic mistake.
fn open_up(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    #[cfg(windows)]
    {
        let ok = std::process::Command::new("icacls")
            .arg(path)
            .args(["/grant", "*S-1-5-32-545:R"])
            .status()
            .unwrap()
            .success();
        assert!(ok, "icacls grant failed");
    }
}

#[test]
fn secret_written_by_us_loads_and_opened_up_key_is_rejected() {
    let dir = temp_dir("perm");
    let paths = write_material(&dir);
    TlsMaterial::load(&paths).unwrap();
    open_up(&paths.key);
    let err = TlsMaterial::load(&paths).unwrap_err();
    assert!(
        matches!(err, veil_transport::TransportError::KeyPermissions { .. }),
        "{err}"
    );
    // Re-writing through write_secret tightens the existing file again.
    let pem = std::fs::read(&paths.key).unwrap();
    veil_transport::secret_file::write_secret(&paths.key, &pem).unwrap();
    TlsMaterial::load(&paths).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn graceful_peer_close_is_reported_as_orderly() {
    let ca = CertAuthority::generate("test ca", 1).unwrap();
    let srv = server(&ca);
    let addr = srv.local_addr().unwrap();
    let tls = material(&ca, &ca.issue_client("laptop-01", 1).unwrap());
    let client = ClientEndpoint::new(addr, &tls).unwrap();
    let (c, s) = tokio::join!(client.connect(addr, SERVER_NAME), accept(&srv));
    let (c, s) = (c.unwrap(), s.unwrap());
    let (mut ctx, _crx) = c.open_control().await.unwrap();
    ctx.send(&ControlMessage::Ping(1)).await.unwrap();
    let (_stx, mut srx) = s.accept_control().await.unwrap();
    assert_eq!(srx.recv().await.unwrap(), Some(ControlMessage::Ping(1)));

    c.close(veil_transport::CloseCode::Shutdown, "bye");
    let read_err = srx.recv().await.unwrap_err();
    assert!(read_err.is_orderly_close(), "{read_err:?}");
    assert!(s.recv_frame().await.unwrap_err().is_orderly_close());
}

#[tokio::test]
async fn client_issued_by_reloaded_ca_is_accepted() {
    // `veil keygen --add`: the CA is re-read from PEM later and must issue
    // certificates that the server (issued by the original CA) accepts.
    let ca = CertAuthority::generate("veil ca", 1).unwrap();
    let srv = server(&ca);
    let addr = srv.local_addr().unwrap();
    let reloaded = CertAuthority::from_pem(&ca.pem().cert_pem, &ca.pem().key_pem).unwrap();
    let client_tls = material(&ca, &reloaded.issue_client("macbook", 1).unwrap());
    let client = ClientEndpoint::new(addr, &client_tls).unwrap();
    let (c, s) = tokio::join!(client.connect(addr, SERVER_NAME), accept(&srv));
    c.unwrap();
    assert_eq!(s.unwrap().peer_id(), "macbook");
}
