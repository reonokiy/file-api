//! Control-plane (`:8080`) and isolated download (`:8081`) router assembly.

pub mod admin;
pub mod api_keys;
pub mod buckets;
pub mod download;
pub mod files;
pub mod health;
pub mod uploads;

pub use download::download_router;

use crate::middleware::{
    build_cors_layer, catch_panic_layer, redacted_trace_layer, request_id_middleware,
    sensitive_headers_layer,
};
use crate::openapi::{build_openapi_from_parts, docs_html, openapi_json, openapi_yaml};
use crate::state::{AppState, JSON_BODY_LIMIT_BYTES, PROXY_MULTIPART_OVERHEAD_BYTES};
use axum::extract::DefaultBodyLimit;
use axum::middleware;
use axum::routing::{get, post};
use axum::Router;
use utoipa::openapi::OpenApi;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

/// Builds the typed `OpenApiRouter<AppState>` registering JSON `/v1/*` API operations
/// (excludes `/v1/files/proxy`, which is mounted separately with a larger multipart body limit).
fn api_json_openapi_router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        // Admin console auth & telemetry (OIDC login -> adminSession cookie only; API keys rejected)
        .routes(routes!(admin::oidc_config))
        .routes(routes!(admin::oidc_start))
        .routes(routes!(admin::oidc_callback))
        .routes(routes!(admin::logout))
        .routes(routes!(admin::me))
        .routes(routes!(admin::usage))
        .routes(routes!(admin::list_audit_logs))
        .routes(routes!(admin::list_jobs))
        // Buckets
        .routes(routes!(buckets::list_buckets, buckets::create_bucket))
        .routes(routes!(
            buckets::get_bucket,
            buckets::patch_bucket,
            buckets::delete_bucket
        ))
        // Uploads
        .routes(routes!(uploads::init_upload))
        .routes(routes!(uploads::get_upload, uploads::abort_upload))
        .routes(routes!(uploads::complete_upload))
        .routes(routes!(uploads::presign_upload_parts))
        // Files (metadata, download URL, same-origin content)
        .routes(routes!(files::list_files))
        .routes(routes!(
            files::get_file,
            files::patch_file,
            files::delete_file
        ))
        .routes(routes!(files::create_download_url))
        .routes(routes!(files::get_file_content, files::head_file_content))
        // API keys
        .routes(routes!(api_keys::list_api_keys, api_keys::create_api_key))
        .routes(routes!(
            api_keys::get_api_key,
            api_keys::patch_api_key,
            api_keys::revoke_api_key
        ))
}

/// Builds the complete OpenAPI 3.1 document without needing Postgres or object storage.
#[must_use]
pub fn build_openapi() -> OpenApi {
    let (_router, raw_api) = api_json_openapi_router()
        .routes(routes!(files::proxy_upload))
        .split_for_parts();
    build_openapi_from_parts(raw_api)
}

/// Builds the control-plane HTTP router (`:8080`) with all `/v1/*` routes, `/health/*`,
/// `/openapi.json`, `/openapi.yaml`, `/docs`, optional `/metrics`, and security middleware.
///
/// The `/v1/files/proxy` route overrides `DefaultBodyLimit` with
/// `proxy_upload_max_bytes + 1 MiB` while all JSON routes stay capped at `2 MiB`.
pub fn api_router(state: AppState) -> Router {
    let cors = build_cors_layer(&state.config.cors_allowed_origins);
    let proxy_limit = usize::try_from(state.config.proxy_upload_max_bytes)
        .unwrap_or(10 * 1024 * 1024)
        .saturating_add(PROXY_MULTIPART_OVERHEAD_BYTES);

    let (openapi_axum_router, _raw_api) = api_json_openapi_router().split_for_parts();

    // Mount multipart proxy upload separately with its own larger body limit.
    let proxy_route = Router::new()
        .route("/v1/files/proxy", post(files::proxy_upload))
        .layer(DefaultBodyLimit::max(proxy_limit));

    let json_routes = openapi_axum_router.layer(DefaultBodyLimit::max(JSON_BODY_LIMIT_BYTES));

    let merged_v1 = json_routes.merge(proxy_route);

    Router::new()
        .route("/health/live", get(health::live))
        .route("/health/ready", get(health::ready))
        .route("/metrics", get(health::metrics))
        .route("/openapi.json", get(openapi_json))
        .route("/openapi.yaml", get(openapi_yaml))
        .route("/docs", get(docs_html))
        .merge(merged_v1)
        .layer(cors)
        .layer(redacted_trace_layer())
        .layer(sensitive_headers_layer())
        .layer(middleware::from_fn(request_id_middleware))
        .layer(catch_panic_layer())
        .with_state(state)
}
