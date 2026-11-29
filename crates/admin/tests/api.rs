#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration-test crate: test-only code may panic (AGENTS.md §3)"
)]

//! Drives the dashboard router in-process against a real (idle) engine and a
//! real config file.

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;
use veil_admin::{ConfigStore, router};
use veil_dataplane::ChannelDevice;
use veil_node::server::{ServerNode, ServerPolicy};
use veil_proto::config::{AdminConfig, PeerConfig, ServerConfig};

const TOKEN: &str = "0123456789abcdef-token";

const CFG: &str = r#"listen = "127.0.0.1:4433"
[tls]
ca_cert = "ca.crt"
cert = "server.crt"
key = "server.key"
[tunnel]
address = "10.10.0.1"
prefix_len = 24
# keep me
[[peers]]
device_id = "win-01"
address = "10.10.0.2"
name = "Windows"
"#;

struct Harness {
    app: Router,
    node: ServerNode<ChannelDevice>,
    path: PathBuf,
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.path.parent().unwrap());
    }
}

fn harness(name: &str, token: Option<&str>) -> Harness {
    let dir = std::env::temp_dir().join(format!("veil-api-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("server.toml");
    std::fs::write(&path, CFG).unwrap();
    let cfg: ServerConfig = toml::from_str(CFG).unwrap();
    let (dev, _stack) = ChannelDevice::pair(1280, 8);
    let node = ServerNode::new(Arc::new(dev), ServerPolicy::new(cfg.tunnel, &cfg.peers));
    let admin = AdminConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        token: token.map(Into::into),
    };
    let app = router(Arc::new(node.clone()), ConfigStore::new(&path), &admin);
    Harness { app, node, path }
}

struct Call<'a> {
    method: &'a str,
    uri: &'a str,
    host: &'a str,
    marker: bool,
    token: Option<&'a str>,
    body: Option<Value>,
}

fn call<'a>(method: &'a str, uri: &'a str) -> Call<'a> {
    Call {
        method,
        uri,
        host: "127.0.0.1:8080",
        marker: true,
        token: None,
        body: None,
    }
}

impl Harness {
    async fn send(&self, c: Call<'_>) -> (StatusCode, Value, axum::http::HeaderMap) {
        let mut req = Request::builder()
            .method(c.method)
            .uri(c.uri)
            .header(header::HOST, c.host);
        if c.marker {
            req = req.header("x-veil-request", "1");
        }
        if let Some(t) = c.token {
            req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        let body = match c.body {
            Some(v) => {
                req = req.header(header::CONTENT_TYPE, "application/json");
                Body::from(v.to_string())
            }
            None => Body::empty(),
        };
        let resp = self
            .app
            .clone()
            .oneshot(req.body(body).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, json, headers)
    }

    async fn json(&self, method: &str, uri: &str, body: Value) -> (StatusCode, Value) {
        let (s, v, _) = self
            .send(Call {
                body: Some(body),
                ..call(method, uri)
            })
            .await;
        (s, v)
    }

    fn file(&self) -> ServerConfig {
        toml::from_str(&std::fs::read_to_string(&self.path).unwrap()).unwrap()
    }
}

#[tokio::test]
async fn network_snapshot_shape() {
    let h = harness("shape", None);
    let (status, v, headers) = h.send(call("GET", "/api/network")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(v["server"]["address"], "10.10.0.1");
    assert_eq!(v["server"]["subnet"], "10.10.0.0/24");
    assert_eq!(v["next_free_address"], "10.10.0.3");
    let d = &v["devices"][0];
    assert_eq!(d["device_id"], "win-01");
    assert_eq!(d["name"], "Windows");
    assert_eq!(d["online"], false);
    assert_eq!(d["session"], Value::Null);
    assert!(v["now"].as_u64().unwrap() >= v["server"]["started_at"].as_u64().unwrap());
}

#[tokio::test]
async fn loopback_mode_blocks_csrf_and_rebinding() {
    let h = harness("loopback", None);
    let (s, v, _) = h
        .send(Call {
            marker: false,
            ..call("GET", "/api/network")
        })
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    let (s, _, _) = h
        .send(Call {
            host: "evil.example:8080",
            ..call("GET", "/api/network")
        })
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, _) = h
        .send(Call {
            host: "evil.example",
            ..call("GET", "/")
        })
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, headers) = h
        .send(Call {
            host: "localhost:8080",
            ..call("GET", "/")
        })
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        headers[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .contains("default-src 'none'")
    );
    for asset in ["/app.js", "/app.css", "/icon.svg"] {
        assert_eq!(
            h.send(call("GET", asset)).await.0,
            StatusCode::OK,
            "{asset}"
        );
    }
}

#[tokio::test]
async fn token_mode_requires_bearer_on_api_only() {
    let h = harness("token", Some(TOKEN));
    let lan = "192.168.31.123:8080";
    let (s, _, _) = h
        .send(Call {
            host: lan,
            ..call("GET", "/api/network")
        })
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let wrong = Call {
        host: lan,
        token: Some("0123456789abcdef-tokem"),
        ..call("GET", "/api/network")
    };
    assert_eq!(h.send(wrong).await.0, StatusCode::UNAUTHORIZED);
    let ok = Call {
        host: lan,
        token: Some(TOKEN),
        ..call("GET", "/api/network")
    };
    assert_eq!(h.send(ok).await.0, StatusCode::OK);
    let no_marker = Call {
        host: lan,
        token: Some(TOKEN),
        marker: false,
        ..call("GET", "/api/network")
    };
    assert_eq!(h.send(no_marker).await.0, StatusCode::FORBIDDEN);
    assert_eq!(
        h.send(Call {
            host: lan,
            ..call("GET", "/")
        })
        .await
        .0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn add_rename_readdress_remove_are_persisted_and_live() {
    let h = harness("crud", None);
    let (s, v) = h
        .json(
            "POST",
            "/api/devices",
            json!({"device_id": "mbp", "name": " MacBook "}),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(
        (v["address"].as_str(), v["name"].as_str()),
        (Some("10.10.0.3"), Some("MacBook"))
    );

    let (s, v) = h
        .json(
            "PATCH",
            "/api/devices/win-01",
            json!({"name": "台式机", "address": "10.10.0.20"}),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["address"], "10.10.0.20");
    let (s, _) = h
        .json("PATCH", "/api/devices/mbp", json!({"name": ""}))
        .await;
    assert_eq!(s, StatusCode::OK);

    let expected = vec![
        PeerConfig {
            device_id: "win-01".into(),
            address: Ipv4Addr::new(10, 10, 0, 20),
            name: Some("台式机".into()),
        },
        PeerConfig {
            device_id: "mbp".into(),
            address: Ipv4Addr::new(10, 10, 0, 3),
            name: None,
        },
    ];
    assert_eq!(h.node.peers(), expected);
    assert_eq!(h.file().peers, expected);
    assert!(
        std::fs::read_to_string(&h.path)
            .unwrap()
            .contains("# keep me")
    );

    let (s, _, _) = h.send(call("DELETE", "/api/devices/mbp")).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(
        h.send(call("DELETE", "/api/devices/mbp")).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(h.file().peers.len(), 1);
    assert_eq!(h.node.peers().len(), 1);
}

/// `(method, uri, json body, expected status)`.
const INVALID: [(&str, &str, &str, u16); 10] = [
    ("POST", "/api/devices", r#"{"device_id":"mbp"}"#, 409),
    ("POST", "/api/devices", r#"{"device_id":"bad id"}"#, 400),
    (
        "POST",
        "/api/devices",
        r#"{"device_id":"x","address":"10.10.0.1"}"#,
        409,
    ),
    (
        "POST",
        "/api/devices",
        r#"{"device_id":"x","bogus":1}"#,
        400,
    ),
    (
        "PATCH",
        "/api/devices/win-01",
        r#"{"address":"10.10.0.3"}"#,
        409,
    ),
    (
        "PATCH",
        "/api/devices/win-01",
        r#"{"address":"192.168.1.9"}"#,
        400,
    ),
    (
        "PATCH",
        "/api/devices/win-01",
        r#"{"address":"10.10.0.255"}"#,
        400,
    ),
    (
        "PATCH",
        "/api/devices/win-01",
        r#"{"address":"not-an-ip"}"#,
        400,
    ),
    (
        "PATCH",
        "/api/devices/win-01",
        r#"{"name":"tab\there"}"#,
        400,
    ),
    ("PATCH", "/api/devices/ghost", r#"{"name":"G"}"#, 404),
];

#[tokio::test]
async fn invalid_edits_are_rejected_without_changes() {
    let h = harness("invalid", None);
    h.json("POST", "/api/devices", json!({"device_id": "mbp"}))
        .await;
    let before = std::fs::read_to_string(&h.path).unwrap();
    for (method, uri, body, want) in INVALID {
        let (got, v) = h
            .json(method, uri, serde_json::from_str(body).unwrap())
            .await;
        assert_eq!(got.as_u16(), want, "{method} {uri} {body} -> {v}");
        assert!(v["error"].as_str().is_some_and(|e| !e.is_empty()), "{v}");
    }
    assert_eq!(std::fs::read_to_string(&h.path).unwrap(), before);
    assert_eq!(h.node.peers().len(), 2);
    assert_eq!(
        h.send(call("GET", "/api/nope")).await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn failed_persist_leaves_the_running_table_unchanged() {
    let h = harness("persist", None);
    std::fs::remove_file(&h.path).unwrap();
    let (s, v) = h
        .json(
            "PATCH",
            "/api/devices/win-01",
            json!({"address": "10.10.0.9"}),
        )
        .await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{v}");
    assert_eq!(h.node.peers()[0].address, Ipv4Addr::new(10, 10, 0, 2));
    std::fs::write(&h.path, CFG).unwrap();
}
