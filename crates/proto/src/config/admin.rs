//! `[admin]`: the optional web dashboard and its access rules.

use std::net::SocketAddr;

use serde::Deserialize;

use super::{ConfigError, invalid};

/// Shortest accepted admin token (e.g. `openssl rand -hex 24`).
pub const MIN_TOKEN_LEN: usize = 16;

/// Longest accepted device label, in characters.
pub const MAX_LABEL_LEN: usize = 64;

/// Web dashboard / admin API settings.
///
/// Without a token the dashboard may only listen on a loopback address; any
/// other address requires `token` (sent as `Authorization: Bearer <token>`).
#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AdminConfig {
    /// TCP address for the dashboard, e.g. `127.0.0.1:8080`.
    pub listen: SocketAddr,
    /// Bearer token; required unless `listen` is loopback.
    #[serde(default)]
    pub token: Option<String>,
}

impl std::fmt::Debug for AdminConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminConfig")
            .field("listen", &self.listen)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl AdminConfig {
    pub(super) fn validate(&self) -> Result<(), ConfigError> {
        match &self.token {
            Some(t) if t.len() < MIN_TOKEN_LEN || t.len() > 256 => Err(invalid(
                "admin.token",
                format!("must be {MIN_TOKEN_LEN}..=256 characters"),
            )),
            Some(t) if !t.bytes().all(|b| b.is_ascii_graphic()) => Err(invalid(
                "admin.token",
                "printable ASCII without spaces only",
            )),
            Some(_) => Ok(()),
            None if self.listen.ip().is_loopback() => Ok(()),
            None => Err(invalid(
                "admin.token",
                "required when admin.listen is not a loopback address",
            )),
        }
    }
}

/// A device label: 1..=64 characters, no control characters, no leading or
/// trailing whitespace.
#[must_use]
pub fn is_valid_label(label: &str) -> bool {
    let n = label.chars().count();
    (1..=MAX_LABEL_LEN).contains(&n)
        && label.trim() == label
        && !label.chars().any(char::is_control)
}
