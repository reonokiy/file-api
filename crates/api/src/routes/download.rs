//! Isolated download listener (`:8081`) serving `GET /c/{node_id}` and `HEAD /c/{node_id}`.
//!
//! Security boundary:
//! - NEVER reads or parses session cookies or API keys (`Cookie` / `Authorization`).
//! - Verifies HMAC-SHA256 signature constant-time BEFORE querying Postgres or `foyer`.
//! - Enforces DB active status + version match before serving from cache.
//! - Forces `attachment` for active/non-allowlisted MIME types (SVG/HTML) and sends sandbox CSP headers.

use crate::delivery::{serve_resolved_node, ServeOptions};
use crate::error::ApiError;
use crate::extractors::RequestMeta;
use crate::middleware::{catch_panic_layer, redacted_trace_layer, request_id_middleware};
use crate::routes::health;
use crate::state::AppState;
use api_types::{AppError, ContentDisposition};
use axum::extract::{Path, Query, State};
use axum::middleware;
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use chrono::Utc;
use file_api_core::{CryptoError, SignedDownloadParams};
use http::HeaderMap;
use serde::Deserialize;
use std::str::FromStr;
use uuid::Uuid;

#[derive(Debug, Deserialize)]
struct SignedDownloadQuery {
    v: Option<String>,
    exp: Option<i64>,
    disp: Option<String>,
    filename: Option<String>,
    sig: Option<String>,
}

/// Builds the isolated download listener router (`:8081`).
/// Exposes only `/c/{node_id}` (`GET` & `HEAD`) and `/health/live`.
pub fn download_router(state: AppState) -> Router {
    Router::new()
        .route("/health/live", get(health::live))
        .route("/c/{node_id}", get(get_signed).head(head_signed))
        .layer(redacted_trace_layer())
        .layer(middleware::from_fn(request_id_middleware))
        .layer(catch_panic_layer())
        .with_state(state)
}

async fn get_signed(
    State(state): State<AppState>,
    meta: RequestMeta,
    Path(raw_node_id): Path<String>,
    Query(query): Query<SignedDownloadQuery>,
    req_headers: HeaderMap,
) -> Result<Response, ApiError> {
    handle_signed(state, meta, raw_node_id, query, req_headers, false).await
}

async fn head_signed(
    State(state): State<AppState>,
    meta: RequestMeta,
    Path(raw_node_id): Path<String>,
    Query(query): Query<SignedDownloadQuery>,
    req_headers: HeaderMap,
) -> Result<Response, ApiError> {
    handle_signed(state, meta, raw_node_id, query, req_headers, true).await
}

async fn handle_signed(
    state: AppState,
    meta: RequestMeta,
    raw_node_id: String,
    query: SignedDownloadQuery,
    req_headers: HeaderMap,
    is_head: bool,
) -> Result<Response, ApiError> {
    // Intentionally ignore Cookie and Authorization headers completely.
    let node_id = Uuid::from_str(&raw_node_id).map_err(|_| {
        ApiError::with_context(
            AppError::bad_request("invalid node identifier"),
            meta.request_id.clone(),
            Some(meta.instance.clone()),
        )
    })?;

    let exp = query.exp.ok_or_else(|| {
        ApiError::with_context(
            AppError::unauthorized("missing download signature expiration"),
            meta.request_id.clone(),
            Some(meta.instance.clone()),
        )
    })?;
    let sig = query
        .sig
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::with_context(
                AppError::unauthorized("missing download signature"),
                meta.request_id.clone(),
                Some(meta.instance.clone()),
            )
        })?;
    let disp_raw = query.disp.as_deref().ok_or_else(|| {
        ApiError::with_context(
            AppError::unauthorized("missing content disposition parameter"),
            meta.request_id.clone(),
            Some(meta.instance.clone()),
        )
    })?;
    let disp = ContentDisposition::from_str(disp_raw).map_err(|_| {
        ApiError::with_context(
            AppError::unauthorized("invalid content disposition parameter"),
            meta.request_id.clone(),
            Some(meta.instance.clone()),
        )
    })?;
    let filename = query.filename.unwrap_or_else(|| "download".to_owned());

    let params = SignedDownloadParams {
        node_id,
        version_id: query.v.clone(),
        exp,
        disp,
        filename: filename.clone(),
    };

    // Constant-time HMAC verification runs BEFORE any DB or cache access.
    state
        .signer
        .verify(&params, sig, Utc::now().timestamp())
        .map_err(|err| {
            let app_err = match err {
                CryptoError::SignatureExpired => AppError::Forbidden {
                    code: "signature_expired",
                    message: "download URL has expired".to_owned(),
                },
                _ => AppError::unauthorized("invalid download signature"),
            };
            ApiError::with_context(app_err, meta.request_id.clone(), Some(meta.instance.clone()))
        })?;

    // DB active/unexpired check runs BEFORE cache hit.
    let resolved = state
        .fs
        .resolve_download_by_signed_id(node_id)
        .await
        .map_err(|e| {
            ApiError::with_context(e, meta.request_id.clone(), Some(meta.instance.clone()))
        })?;

    if resolved.storage_version_id != query.v {
        return Err(ApiError::with_context(
            AppError::Forbidden {
                code: "signature_version_mismatch",
                message: "download URL version does not match current file".to_owned(),
            },
            meta.request_id,
            Some(meta.instance),
        ));
    }

    serve_resolved_node(
        &state,
        &meta,
        resolved,
        &req_headers,
        ServeOptions {
            requested_disp: disp,
            filename: &filename,
            same_origin: false,
            is_head,
            cache_control: "private, max-age=300",
        },
    )
    .await
}
