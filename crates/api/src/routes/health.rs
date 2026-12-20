//! Internal liveness, readiness, and optional Prometheus metrics endpoints (outside `/v1`).

use crate::state::AppState;
use api_types::HealthResponse;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::Json;
use http::{header, HeaderValue, StatusCode};
use prometheus_client::encoding::text::encode;

/// Minimal liveness probe (`GET /health/live`). Never touches DB or object storage.
pub async fn live() -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(HealthResponse {
            status: "ok".to_owned(),
            db: None,
            storage: None,
        }),
    )
}

/// Readiness probe (`GET /health/ready`) checking Postgres connectivity and cached storage health.
pub async fn ready(State(state): State<AppState>) -> impl IntoResponse {
    let db_ok = sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(&state.pool)
        .await
        .is_ok();
    let storage_res = state.check_storage_health().await;
    let storage_ok = storage_res.is_ok();

    if !db_ok {
        tracing::warn!("readiness check failed: database unreachable");
    }
    if let Err(ref err) = storage_res {
        tracing::warn!(error = %err, "readiness check failed: object storage unreachable");
    }

    let status_code = if db_ok && storage_ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let status = if db_ok && storage_ok {
        "ready"
    } else {
        "degraded"
    };

    (
        status_code,
        Json(HealthResponse {
            status: status.to_owned(),
            db: Some(if db_ok { "ok" } else { "error" }.to_owned()),
            storage: Some(if storage_ok { "ok" } else { "error" }.to_owned()),
        }),
    )
}

/// Prometheus metrics scrape endpoint (`GET /metrics`), enabled when a [`Registry`] is wired.
pub async fn metrics(State(state): State<AppState>) -> Response {
    let Some(ref registry) = state.metrics else {
        return (StatusCode::NOT_FOUND, "metrics registry not enabled").into_response();
    };
    let mut buf = String::new();
    if encode(&mut buf, registry).is_err() {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to encode Prometheus metrics",
        )
            .into_response();
    }
    let mut resp = Response::new(axum::body::Body::from(buf));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/openmetrics-text; version=1.0.0; charset=utf-8"),
    );
    resp
}
