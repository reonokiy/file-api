//! Control-plane (`:8080` external, `:8082` internal) and isolated download (`:8081`) router assembly.

pub mod admin;
pub mod api_keys;
pub mod auth;
pub mod download;
pub mod fs;
pub mod health;
pub mod uploads;

pub use download::download_router;

use crate::middleware::{
    build_cors_layer, catch_panic_layer, redacted_trace_layer, request_id_middleware,
    sensitive_headers_layer,
};
use crate::openapi::{build_openapi_from_parts, docs_html, openapi_json, openapi_yaml};
use crate::state::{AppState, JSON_BODY_LIMIT_BYTES};
use api_types::NetworkZone;
use axum::extract::DefaultBodyLimit;
use axum::routing::{get, put};
use axum::{middleware, Extension, Router};
use utoipa::openapi::OpenApi;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

/// Builds the typed `OpenApiRouter<AppState>` registering JSON `/v1/*` API operations.
/// (`PUT /v1/fs/content` is mounted separately with `proxy_upload_max_bytes` body limit.)
fn api_json_openapi_router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        // Auth (OIDC-only for both admin and member)
        .routes(routes!(auth::oidc_config))
        .routes(routes!(auth::oidc_start))
        .routes(routes!(auth::oidc_callback))
        .routes(routes!(auth::logout))
        .routes(routes!(auth::me))
        // VFS
        .routes(routes!(fs::list_nodes))
        .routes(routes!(fs::stat_node))
        .routes(routes!(fs::mkdir))
        .routes(routes!(fs::move_node))
        .routes(routes!(fs::delete_node))
        .routes(routes!(fs::get_content, fs::head_content))
        .routes(routes!(fs::create_download_url))
        // Presigned PUT Uploads
        .routes(routes!(uploads::init_upload))
        .routes(routes!(uploads::get_upload, uploads::delete_upload))
        .routes(routes!(uploads::complete_upload))
        .routes(routes!(uploads::abort_upload))
        // User API Keys
        .routes(routes!(api_keys::list_api_keys, api_keys::create_api_key))
        .routes(routes!(api_keys::revoke_api_key))
        // Admin (Role::Admin session only)
        .routes(routes!(admin::list_users))
        .routes(routes!(admin::patch_user))
        .routes(routes!(admin::list_acls, admin::create_acl))
        .routes(routes!(admin::delete_acl))
        .routes(routes!(admin::check_permission))
        .routes(routes!(admin::usage))
        .routes(routes!(admin::list_audit_logs))
        .routes(routes!(admin::list_jobs))
}

/// Builds the complete OpenAPI 3.1 document without needing Postgres or object storage.
#[must_use]
pub fn build_openapi() -> OpenApi {
    let (_router, raw_api) = api_json_openapi_router()
        .routes(routes!(fs::put_content))
        .split_for_parts();
    build_openapi_from_parts(raw_api)
}

/// Builds the control-plane HTTP router bound to `zone`.
/// Both `NetworkZone::External` (`:8080`) and `NetworkZone::Internal` (`:8082`) mount the exact
/// same route surface; only permission rules and zone-specific auth/download config differ.
/// `PUT /v1/fs/content` overrides `DefaultBodyLimit` with `proxy_upload_max_bytes` while
/// all JSON routes remain capped at `2 MiB`.
pub fn api_router_for_zone(state: AppState, zone: NetworkZone) -> Router {
    let cors = build_cors_layer(&state.config.cors_allowed_origins);
    let proxy_limit =
        usize::try_from(state.config.proxy_upload_max_bytes).unwrap_or(10 * 1024 * 1024);

    let (openapi_axum_router, _raw_api) = api_json_openapi_router().split_for_parts();

    let put_content_route = Router::new()
        .route("/v1/fs/content", put(fs::put_content))
        .layer(DefaultBodyLimit::max(proxy_limit));

    let json_routes = openapi_axum_router.layer(DefaultBodyLimit::max(JSON_BODY_LIMIT_BYTES));

    let merged_v1 = json_routes.merge(put_content_route);

    Router::new()
        .route("/health/live", get(health::live))
        .route("/health/ready", get(health::ready))
        .route("/metrics", get(health::metrics))
        .route("/openapi.json", get(openapi_json))
        .route("/openapi.yaml", get(openapi_yaml))
        .route("/docs", get(docs_html))
        .merge(merged_v1)
        .layer(Extension(zone))
        .layer(cors)
        .layer(redacted_trace_layer())
        .layer(sensitive_headers_layer())
        .layer(middleware::from_fn(request_id_middleware))
        .layer(catch_panic_layer())
        .with_state(state)
}

/// Builds the external control-plane HTTP router (`:8080`).
pub fn api_router(state: AppState) -> Router {
    api_router_for_zone(state, NetworkZone::External)
}

/// Builds the internal control-plane HTTP router (`:8082`).
pub fn internal_api_router(state: AppState) -> Router {
    api_router_for_zone(state, NetworkZone::Internal)
}
