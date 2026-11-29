//! `/api` routes.
//!
//! | method | path | body | result |
//! | --- | --- | --- | --- |
//! | GET | `/api/network` | — | whole-network snapshot |
//! | POST | `/api/devices` | `{device_id, name?, address?}` | 201 + device |
//! | PATCH | `/api/devices/{id}` | `{name?, address?}` | device |
//! | DELETE | `/api/devices/{id}` | — | 204 |
//!
//! Errors are `{"error": "..."}` with 400 (invalid), 404 (unknown device),
//! 409 (id or address taken), 500 (config file could not be written).

use std::net::Ipv4Addr;
use std::sync::Arc;

use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use serde::Serialize;
use veil_proto::config::{ConfigError, PeerConfig, next_free_address, validate_peers};

use crate::AppState;
use crate::dto::{DeviceJson, DevicePatch, Network, NewDevice};

/// An API failure rendered as `{"error": message}`.
#[derive(Debug)]
pub(crate) struct ApiError {
    status: StatusCode,
    message: String,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    error: &'a str,
}

impl ApiError {
    pub(crate) fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ErrorBody {
                error: &self.message,
            }),
        )
            .into_response()
    }
}

impl From<ConfigError> for ApiError {
    fn from(e: ConfigError) -> Self {
        Self::new(StatusCode::BAD_REQUEST, e.to_string())
    }
}

impl From<JsonRejection> for ApiError {
    fn from(e: JsonRejection) -> Self {
        Self::new(StatusCode::BAD_REQUEST, e.body_text())
    }
}

pub(crate) fn routes(state: AppState) -> Router {
    Router::new()
        .route("/network", get(network))
        .route("/devices", post(create))
        .route("/devices/{id}", patch(update).delete(remove))
        .fallback(|| async { ApiError::new(StatusCode::NOT_FOUND, "no such endpoint") })
        .with_state(state)
}

async fn network(State(s): State<AppState>) -> Json<Network> {
    Json(Network::from(&s.net.view()))
}

fn conflict(msg: String) -> ApiError {
    ApiError::new(StatusCode::CONFLICT, msg)
}

fn check_address_free(
    peers: &[PeerConfig],
    server: Ipv4Addr,
    addr: Ipv4Addr,
    except: &str,
) -> Result<(), ApiError> {
    if addr == server {
        return Err(conflict(format!("{addr} is the server address")));
    }
    if let Some(other) = peers
        .iter()
        .find(|p| p.address == addr && p.device_id != except)
    {
        return Err(conflict(format!(
            "{addr} is already used by {}",
            other.device_id
        )));
    }
    Ok(())
}

/// Read-modify-validate-persist-apply under the edit lock.
async fn apply(
    s: &AppState,
    edit: impl FnOnce(&mut Vec<PeerConfig>, &veil_proto::config::TunnelConfig) -> Result<(), ApiError>,
) -> Result<(), ApiError> {
    let _serialised = s.edits.lock().await;
    let tunnel = s.net.view().tunnel;
    let mut peers = s.net.peers();
    edit(&mut peers, &tunnel)?;
    validate_peers(&tunnel, &peers)?;
    let (store, to_save) = (Arc::clone(&s.store), peers.clone());
    tokio::task::spawn_blocking(move || store.save_peers(&to_save))
        .await
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(|e| {
            tracing::error!(error = %e, "saving peer table");
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("saving config: {e}"),
            )
        })?;
    s.net.set_peers(peers)?;
    Ok(())
}

fn device(s: &AppState, id: &str) -> Result<Json<DeviceJson>, ApiError> {
    s.net
        .view()
        .devices
        .iter()
        .find(|d| d.device_id == id)
        .map(|d| Json(DeviceJson::from(d)))
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no device {id}")))
}

async fn create(
    State(s): State<AppState>,
    body: Result<Json<NewDevice>, JsonRejection>,
) -> Result<(StatusCode, Json<DeviceJson>), ApiError> {
    let Json(req) = body?;
    let id = req.device_id.clone();
    apply(&s, |peers, tunnel| {
        if peers.iter().any(|p| p.device_id == req.device_id) {
            return Err(conflict(format!("device {} already exists", req.device_id)));
        }
        let address = match req.address {
            Some(a) => a,
            None => next_free_address(tunnel, peers)
                .ok_or_else(|| conflict("tunnel subnet is full".into()))?,
        };
        check_address_free(peers, tunnel.address, address, &req.device_id)?;
        let name = req
            .name
            .map(|n| n.trim().to_owned())
            .filter(|n| !n.is_empty());
        peers.push(PeerConfig {
            device_id: req.device_id,
            address,
            name,
        });
        Ok(())
    })
    .await?;
    tracing::info!(device = %id, "device added");
    Ok((StatusCode::CREATED, device(&s, &id)?))
}

async fn update(
    State(s): State<AppState>,
    Path(id): Path<String>,
    body: Result<Json<DevicePatch>, JsonRejection>,
) -> Result<Json<DeviceJson>, ApiError> {
    let Json(patch) = body?;
    apply(&s, |peers, tunnel| {
        if let Some(addr) = patch.address {
            check_address_free(peers, tunnel.address, addr, &id)?;
        }
        let peer = peers
            .iter_mut()
            .find(|p| p.device_id == id)
            .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no device {id}")))?;
        if let Some(name) = patch.name {
            let name = name.trim();
            peer.name = (!name.is_empty()).then(|| name.to_owned());
        }
        if let Some(addr) = patch.address {
            peer.address = addr;
        }
        Ok(())
    })
    .await?;
    tracing::info!(device = %id, "device updated");
    device(&s, &id)
}

async fn remove(State(s): State<AppState>, Path(id): Path<String>) -> Result<StatusCode, ApiError> {
    apply(&s, |peers, _| {
        let before = peers.len();
        peers.retain(|p| p.device_id != id);
        if peers.len() == before {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                format!("no device {id}"),
            ));
        }
        Ok(())
    })
    .await?;
    tracing::info!(device = %id, "device removed");
    Ok(StatusCode::NO_CONTENT)
}
