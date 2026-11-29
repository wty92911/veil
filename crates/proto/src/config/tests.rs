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
