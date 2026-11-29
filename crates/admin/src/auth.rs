//! Access control for the whole dashboard.
//!
//! * `/api/*` requires the `X-Veil-Request: 1` header. Browsers cannot attach
//!   custom headers cross-origin without a CORS preflight, which we never
//!   approve, so other websites cannot drive the API (CSRF).
//! * With a token: `/api/*` also requires `Authorization: Bearer <token>`
//!   (compared in constant time). Static files are public: they hold no data.
//! * Without a token (loopback only, enforced by config validation): every
//!   request must carry a loopback `Host`, which defeats DNS rebinding.

use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use veil_proto::config::AdminConfig;

use crate::AppState;
use crate::api::ApiError;

/// Header the UI sends on every API call.
pub(crate) const REQUEST_HEADER: &str = "x-veil-request";

#[derive(Debug)]
pub(crate) struct Access {
    token: Option<String>,
}

impl Access {
    pub(crate) fn new(cfg: &AdminConfig) -> Self {
        Self {
            token: cfg.token.clone(),
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// `true` for `localhost`, `127.x.y.z` and `[::1]`, with or without a port.
fn is_loopback_host(host: &str) -> bool {
    let name = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or_default()
    } else {
        host.rsplit_once(':').map_or(host, |(h, _)| h)
    };
    name.eq_ignore_ascii_case("localhost")
        || name
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

pub(crate) async fn guard(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let headers = req.headers();
    let token = state.access.token.as_deref();
    if token.is_none() {
        let host = headers.get(header::HOST).and_then(|h| h.to_str().ok());
        if !host.is_some_and(is_loopback_host) {
            return ApiError::new(StatusCode::FORBIDDEN, "dashboard is loopback-only")
                .into_response();
        }
    }
    let path = req.uri().path();
    let is_api = path == "/api" || path.starts_with("/api/");
    if is_api {
        if headers.get(REQUEST_HEADER).is_none() {
            return ApiError::new(StatusCode::FORBIDDEN, "missing X-Veil-Request header")
                .into_response();
        }
        if let Some(expected) = token {
            let ok = bearer(headers)
                .is_some_and(|got| constant_time_eq(got.as_bytes(), expected.as_bytes()));
            if !ok {
                return ApiError::new(StatusCode::UNAUTHORIZED, "invalid or missing token")
                    .into_response();
            }
        }
    }
    let mut resp = next.run(req).await;
    if is_api {
        resp.headers_mut().insert(
            header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("no-store"),
        );
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::{constant_time_eq, is_loopback_host};

    #[test]
    fn loopback_hosts() {
        for ok in [
            "localhost",
            "localhost:8080",
            "127.0.0.1:80",
            "127.1.2.3",
            "[::1]:9",
            "LOCALHOST",
        ] {
            assert!(is_loopback_host(ok), "{ok}");
        }
        for bad in [
            "evil.com",
            "evil.com:8080",
            "192.168.1.2:8080",
            "localhost.evil.com",
            "[::2]:1",
            "",
        ] {
            assert!(!is_loopback_host(bad), "{bad}");
        }
    }

    #[test]
    fn token_compare() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
    }
}
