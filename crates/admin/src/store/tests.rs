use std::net::Ipv4Addr;

use veil_proto::config::{PeerConfig, ServerConfig};

use super::ConfigStore;

const CFG: &str = r#"# my veil server
listen = "0.0.0.0:4433"

[tls]
ca_cert = "pki/ca.crt"
cert = "pki/server.crt"
key = "pki/server.key"

[tunnel]
address = "10.10.0.1"   # gateway
prefix_len = 24

# the windows box
[[peers]]
device_id = "win-01"
address = "10.10.0.2"

[[peers]]
device_id = "old"
address = "10.10.0.9"

[admin]
listen = "127.0.0.1:8080"
"#;

fn temp(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("veil-store-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("server.toml")
}

fn peer(id: &str, last: u8, name: Option<&str>) -> PeerConfig {
    PeerConfig {
        device_id: id.into(),
        address: Ipv4Addr::new(10, 10, 0, last),
        name: name.map(Into::into),
    }
}

fn reload(path: &std::path::Path) -> ServerConfig {
    toml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn rewrites_only_peers_and_keeps_comments() {
    let path = temp("keep");
    std::fs::write(&path, CFG).unwrap();
    let before = std::fs::metadata(&path).unwrap().permissions();
    let store = ConfigStore::new(&path);
    let peers = vec![
        peer("win-01", 7, Some("Windows 台式机")),
        peer("mbp", 3, None),
    ];
    store.save_peers(&peers).unwrap();

    let text = std::fs::read_to_string(&path).unwrap();
    for kept in [
        "# my veil server",
        "# gateway",
        "# the windows box",
        "[admin]",
    ] {
        assert!(text.contains(kept), "lost {kept:?}:\n{text}");
    }
    assert!(!text.contains("\"old\""));
    let cfg = reload(&path);
    cfg.validate().unwrap();
    assert_eq!(cfg.peers, peers);
    assert!(cfg.admin.is_some());
    assert_eq!(std::fs::metadata(&path).unwrap().permissions(), before);

    // Clearing a name removes the key.
    store.save_peers(&[peer("win-01", 7, None)]).unwrap();
    assert_eq!(reload(&path).peers, vec![peer("win-01", 7, None)]);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn empty_table_and_errors() {
    let path = temp("errs");
    std::fs::write(&path, CFG).unwrap();
    let store = ConfigStore::new(&path);
    store.save_peers(&[]).unwrap();
    assert_eq!(reload(&path).peers, Vec::<PeerConfig>::new());
    // Adding to a file that has no peers at all.
    store.save_peers(&[peer("new", 5, Some("New"))]).unwrap();
    assert_eq!(reload(&path).peers, vec![peer("new", 5, Some("New"))]);

    std::fs::write(&path, "not = [valid").unwrap();
    assert!(store.save_peers(&[]).is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "not = [valid");
    let missing = ConfigStore::new(path.with_file_name("nope.toml"));
    assert!(missing.save_peers(&[]).is_err());
    assert!(!path.with_file_name("nope.toml").exists());
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}
