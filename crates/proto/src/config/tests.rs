use std::net::Ipv4Addr;

use super::*;

const SERVER: &str = r#"
listen = "0.0.0.0:4433"
[tls]
ca_cert = "pki/ca.crt"
cert = "pki/server.crt"
key = "pki/server.key"
[tunnel]
address = "10.10.0.1"
prefix_len = 24
[[peers]]
device_id = "laptop-01"
address = "10.10.0.2"
"#;

const CLIENT: &str = r#"
server = "127.0.0.1:4433"
server_name = "veil-server"
device_id = "laptop-01"
[tls]
ca_cert = "pki/ca.crt"
cert = "pki/laptop-01.crt"
key = "pki/laptop-01.key"
"#;

fn server() -> ServerConfig {
    toml::from_str(SERVER).unwrap()
}

fn client() -> ClientConfig {
    toml::from_str(CLIENT).unwrap()
}

#[test]
fn parses_with_defaults() {
    let s = server();
    s.validate().unwrap();
    assert_eq!(s.tunnel.mtu, 1280);
    assert_eq!(s.tunnel.keepalive_secs, 15);
    let c = client();
    c.validate().unwrap();
    assert_eq!(c.reconnect, ReconnectConfig::default());
}

#[test]
fn unknown_fields_rejected() {
    let bad = format!("{CLIENT}\nbogus = 1\n");
    assert!(toml::from_str::<ClientConfig>(&bad).is_err());
}

#[test]
fn server_rejects_bad_peers() {
    let mut s = server();
    s.peers[0].address = Ipv4Addr::new(10, 11, 0, 2);
    assert!(s.validate().is_err());

    let mut s = server();
    s.peers[0].address = s.tunnel.address;
    assert!(s.validate().is_err());

    let mut s = server();
    s.peers.push(s.peers[0].clone());
    assert!(s.validate().is_err());

    let mut s = server();
    s.peers[0].address = Ipv4Addr::new(10, 10, 0, 255);
    assert!(s.validate().is_err());
}

#[test]
fn server_rejects_bad_tunnel() {
    let mut s = server();
    s.tunnel.mtu = 1000;
    assert!(s.validate().is_err());
    let mut s = server();
    s.tunnel.prefix_len = 32;
    assert!(s.validate().is_err());
    let mut s = server();
    s.tunnel.keepalive_secs = 0;
    assert!(s.validate().is_err());
    let mut s = server();
    s.tunnel.address = Ipv4Addr::new(10, 10, 0, 0);
    assert!(s.validate().is_err());
}

#[test]
fn client_rejects_bad_values() {
    let mut c = client();
    c.device_id = "bad id".into();
    assert!(c.validate().is_err());
    let mut c = client();
    c.reconnect.initial_ms = 60_000;
    assert!(c.validate().is_err());
    let mut c = client();
    c.server_name.clear();
    assert!(c.validate().is_err());
}

#[test]
fn subnet_math() {
    let net = Ipv4Addr::new(10, 10, 0, 0);
    assert_eq!(prefix_mask(24), 0xffff_ff00);
    assert_eq!(prefix_mask(0), 0);
    assert!(is_host_in_subnet(Ipv4Addr::new(10, 10, 0, 7), net, 24));
    assert!(!is_host_in_subnet(Ipv4Addr::new(10, 10, 0, 0), net, 24));
    assert!(!is_host_in_subnet(Ipv4Addr::new(10, 10, 1, 7), net, 24));
}

#[test]
fn interface_section_is_optional_and_validated() {
    assert_eq!(client().interface, InterfaceConfig::default());
    let with_iface =
        format!("{CLIENT}\n[interface]\nname = \"veil 0\"\nwintun_dll = 'C:\\veil\\wintun.dll'\n");
    let c: ClientConfig = toml::from_str(&with_iface).unwrap();
    c.validate().unwrap();
    assert_eq!(c.interface.name.as_deref(), Some("veil 0"));
    let mut bad = c.clone();
    bad.interface.name = Some("a/b".into());
    assert!(bad.validate().is_err());
    let mut s = server();
    s.interface.name = Some(String::new());
    assert!(s.validate().is_err());
}

fn tunnel() -> TunnelConfig {
    server().tunnel
}

fn peer(id: &str, last: u8, name: Option<&str>) -> PeerConfig {
    PeerConfig {
        device_id: id.into(),
        address: Ipv4Addr::new(10, 10, 0, last),
        name: name.map(Into::into),
    }
}

#[test]
fn peer_names_parse_and_validate() {
    let s: ServerConfig = toml::from_str(&SERVER.replace(
        "address = \"10.10.0.2\"",
        "address = \"10.10.0.2\"\nname = \"Mac mini 客厅\"",
    ))
    .unwrap();
    s.validate().unwrap();
    assert_eq!(s.peers[0].name.as_deref(), Some("Mac mini 客厅"));
    for bad in ["", " padded", "tab\tinside", &"x".repeat(65)] {
        let err = validate_peers(&tunnel(), &[peer("a", 2, Some(bad))]).unwrap_err();
        assert!(
            matches!(
                err,
                ConfigError::Invalid {
                    field: "peers.name",
                    ..
                }
            ),
            "{bad:?}"
        );
    }
    assert!(is_valid_label(&"名".repeat(64)));
}

#[test]
fn validate_peers_explains_address_conflicts() {
    let t = tunnel();
    let msg = |peers: &[PeerConfig]| validate_peers(&t, peers).unwrap_err().to_string();
    assert!(msg(&[peer("a", 1, None)]).contains("server address"));
    assert!(msg(&[peer("a", 2, None), peer("b", 2, None)]).contains("already assigned"));
    assert!(msg(&[peer("a", 2, None), peer("a", 3, None)]).contains("duplicate a"));
    validate_peers(&t, &[peer("a", 2, None), peer("b", 3, Some("B"))]).unwrap();
}

#[test]
fn next_free_address_skips_server_and_peers() {
    let t = tunnel();
    assert_eq!(
        next_free_address(&t, &[]),
        Some(Ipv4Addr::new(10, 10, 0, 2))
    );
    let peers = [peer("a", 2, None), peer("b", 3, None)];
    assert_eq!(
        next_free_address(&t, &peers),
        Some(Ipv4Addr::new(10, 10, 0, 4))
    );
    let small = TunnelConfig {
        prefix_len: 30,
        ..t
    };
    // /30 has hosts .1 (server) and .2 only.
    assert_eq!(next_free_address(&small, &[peer("a", 2, None)]), None);
}

#[test]
fn admin_section_access_rules() {
    let with = |admin: &str| -> Result<(), ConfigError> {
        toml::from_str::<ServerConfig>(&format!("{SERVER}\n[admin]\n{admin}\n"))
            .unwrap()
            .validate()
    };
    with("listen = \"127.0.0.1:8080\"").unwrap();
    with("listen = \"[::1]:8080\"").unwrap();
    with("listen = \"0.0.0.0:8080\"\ntoken = \"0123456789abcdef\"").unwrap();
    let field = |r: Result<(), ConfigError>| match r.unwrap_err() {
        ConfigError::Invalid { field, .. } => field,
    };
    assert_eq!(field(with("listen = \"0.0.0.0:8080\"")), "admin.token");
    assert_eq!(
        field(with("listen = \"127.0.0.1:8080\"\ntoken = \"short\"")),
        "admin.token"
    );
    assert_eq!(
        field(with(
            "listen = \"127.0.0.1:8080\"\ntoken = \"has space 0123456789\""
        )),
        "admin.token"
    );
    let cfg: ServerConfig = toml::from_str(&format!(
        "{SERVER}\n[admin]\nlisten = \"0.0.0.0:1\"\ntoken = \"supersecret-token-x\"\n"
    ))
    .unwrap();
    assert!(!format!("{cfg:?}").contains("supersecret"));
}
