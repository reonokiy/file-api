//! Virtual filesystem routes (`/v1/fs/*`).

use crate::delivery::{serve_resolved_node, ServeOptions};
use crate::error::ApiError;
use crate::extractors::{AppJson, AppQuery, FlexAuth, OptionalFlexAuth, RequestMeta};
use crate::state::AppState;
use api_types::{
    AuditOutcome, ContentDisposition, DeleteNodeResponse, DownloadUrlRequest, DownloadUrlResponse,
    FsListResponse, FsNodeDto, MkdirRequest, MoveNodeRequest, NetworkZone, ProblemDetails,
};
use axum::body::Bytes;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use file_api_core::{path_matches_dir_prefix, AuditEntry, PutContentRequest};
use http::{header, HeaderMap, HeaderValue, StatusCode};
use serde::Deserialize;
use utoipa::IntoParams;

/// Flat query parameters for `GET /v1/fs/list`.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct FsListQuery {
    /// Directory path to list (supports `/me` and `/me/...`; defaults to `/`).
    pub path: Option<String>,
    pub limit: Option<u32>,
    pub cursor: Option<String>,
}

/// Flat query parameters for `GET /v1/fs/stat`.
#[derive(Debug, Clone, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct FsPathQuery {
    /// Virtual filesystem path (supports `/me` and `/me/...`).
    pub path: String,
}

/// Flat query parameters for `DELETE /v1/fs`.
#[derive(Debug, Clone, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct FsDeleteQuery {
    /// Virtual filesystem path to delete (supports `/me` and `/me/...`).
    pub path: String,
    /// Required to be `true` when deleting non-empty directories.
    #[serde(default)]
    pub recursive: bool,
}

const fn default_overwrite_true() -> bool {
    true
}

/// Flat query parameters for `PUT /v1/fs/content`.
#[derive(Debug, Clone, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct PutContentQuery {
    /// Destination file path (supports `/me` and `/me/...`).
    pub path: String,
    /// Defaults to `true` (atomically replaces existing file).
    #[serde(default = "default_overwrite_true")]
    pub overwrite: bool,
    /// Optional expected lowercase SHA-256 hex digest.
    pub checksum_sha256: Option<String>,
    /// Optional TTL in seconds before automatic expiration.
    pub ttl_seconds: Option<u64>,
}

/// Flat query parameters for `GET /v1/fs/content` and `HEAD /v1/fs/content`.
#[derive(Debug, Clone, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct GetContentQuery {
    /// File path to fetch (supports `/me` and `/me/...`).
    pub path: String,
    pub disposition: Option<ContentDisposition>,
    pub filename: Option<String>,
}

/// List entries in a VFS directory, hiding unreadable siblings while preserving navigable branches.
/// Authentication is optional on the internal listener (`/` reveals only `/internal`, and `/internal`
/// subtrees are browsable anonymously); the external listener requires authentication.
#[utoipa::path(
    get,
    path = "/v1/fs/list",
    operation_id = "fsList",
    tag = "fs",
    params(FsListQuery),
    security((), ("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 200, description = "Directory listing with effective_permission", body = FsListResponse),
        (status = 400, description = "Invalid path or not a directory", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Permission denied", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Directory not found", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn list_nodes(
    State(state): State<AppState>,
    OptionalFlexAuth(ctx): OptionalFlexAuth,
    meta: RequestMeta,
    AppQuery(query): AppQuery<FsListQuery>,
) -> Result<Json<FsListResponse>, ApiError> {
    let path = query.path.as_deref().unwrap_or("/");
    let resp = state
        .fs
        .list(&ctx, path, query.limit, query.cursor.as_deref())
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id, Some(meta.instance)))?;
    Ok(Json(resp))
}

/// Inspect metadata and strong ETag for a VFS file or directory node.
/// Authentication is optional for `/public/...` files on both listeners and for `/internal`
/// dirs/files on the internal listener (anonymous responses redact owner/metadata).
#[utoipa::path(
    get,
    path = "/v1/fs/stat",
    operation_id = "fsStat",
    tag = "fs",
    params(FsPathQuery),
    security((), ("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 200, description = "Node metadata", body = FsNodeDto),
        (status = 304, description = "Not Modified"),
        (status = 400, description = "Invalid path", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Permission denied", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Node not found", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn stat_node(
    State(state): State<AppState>,
    OptionalFlexAuth(ctx): OptionalFlexAuth,
    meta: RequestMeta,
    req_headers: HeaderMap,
    AppQuery(query): AppQuery<FsPathQuery>,
) -> Result<Response, ApiError> {
    let inm = req_headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok());
    let maybe = state
        .fs
        .stat_if_none_match(&ctx, &query.path, inm)
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id, Some(meta.instance)))?;

    match maybe {
        None => Ok(StatusCode::NOT_MODIFIED.into_response()),
        Some((dto, etag)) => {
            let mut headers = HeaderMap::new();
            if let Ok(val) = HeaderValue::from_str(&etag) {
                headers.insert(header::ETAG, val);
            }
            Ok((StatusCode::OK, headers, Json(dto)).into_response())
        }
    }
}

/// Create a directory (and any missing parent directories) idempotently.
#[utoipa::path(
    post,
    path = "/v1/fs/mkdir",
    operation_id = "fsMkdir",
    tag = "fs",
    request_body = MkdirRequest,
    security(("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 201, description = "Directory created or already exists", body = FsNodeDto),
        (status = 400, description = "Invalid path", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Permission denied", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "Ancestor path is a file", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn mkdir(
    State(state): State<AppState>,
    FlexAuth(ctx): FlexAuth,
    meta: RequestMeta,
    AppJson(req): AppJson<MkdirRequest>,
) -> Result<(StatusCode, Json<FsNodeDto>), ApiError> {
    let dto = state
        .fs
        .mkdir(&ctx, &req.path)
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id.clone(), Some(meta.instance.clone())))?;

    let principal = ctx
        .require_authenticated()
        .map_err(|e| ApiError::with_context(e, meta.request_id.clone(), Some(meta.instance.clone())))?;
    let _ = state
        .audit
        .record(AuditEntry {
            actor_type: principal.actor_type,
            actor_id: Some(principal.actor_id),
            action: "fs.mkdir".to_owned(),
            resource_type: "node".to_owned(),
            resource_id: Some(dto.id.as_uuid()),
            resource_path: Some(dto.path.clone()),
            outcome: AuditOutcome::Success,
            metadata: None,
            request_id: meta.request_id,
            ip: meta.ip,
            user_agent: meta.user_agent,
        })
        .await;

    Ok((StatusCode::CREATED, Json(dto)))
}

/// Move or rename a file or directory atomically inside PostgreSQL (zero object-storage copy).
#[utoipa::path(
    post,
    path = "/v1/fs/move",
    operation_id = "fsMove",
    tag = "fs",
    request_body = MoveNodeRequest,
    security(("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 200, description = "Node moved", body = FsNodeDto),
        (status = 400, description = "Invalid move target", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Permission denied or system path protected", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Source not found", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "Destination already exists", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn move_node(
    State(state): State<AppState>,
    FlexAuth(ctx): FlexAuth,
    meta: RequestMeta,
    AppJson(req): AppJson<MoveNodeRequest>,
) -> Result<Json<FsNodeDto>, ApiError> {
    let dto = state
        .fs
        .move_node(&ctx, &req.from_path, &req.to_path, req.overwrite)
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id.clone(), Some(meta.instance.clone())))?;

    let principal = ctx
        .require_authenticated()
        .map_err(|e| ApiError::with_context(e, meta.request_id.clone(), Some(meta.instance.clone())))?;
    let _ = state
        .audit
        .record(AuditEntry {
            actor_type: principal.actor_type,
            actor_id: Some(principal.actor_id),
            action: "fs.move".to_owned(),
            resource_type: "node".to_owned(),
            resource_id: Some(dto.id.as_uuid()),
            resource_path: Some(dto.path.clone()),
            outcome: AuditOutcome::Success,
            metadata: Some(serde_json::json!({
                "from_path": req.from_path,
                "to_path": dto.path,
                "overwrite": req.overwrite,
            })),
            request_id: meta.request_id,
            ip: meta.ip,
            user_agent: meta.user_agent,
        })
        .await;

    Ok(Json(dto))
}

/// Delete a file or directory (pass `recursive=true` for non-empty directories).
#[utoipa::path(
    delete,
    path = "/v1/fs",
    operation_id = "fsDelete",
    tag = "fs",
    params(FsDeleteQuery),
    security(("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 200, description = "Node deleted or scheduled for hard delete", body = DeleteNodeResponse),
        (status = 400, description = "Invalid path", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Permission denied or system path protected", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Path not found", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "Directory not empty", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn delete_node(
    State(state): State<AppState>,
    FlexAuth(ctx): FlexAuth,
    meta: RequestMeta,
    AppQuery(query): AppQuery<FsDeleteQuery>,
) -> Result<Json<DeleteNodeResponse>, ApiError> {
    let resp = state
        .fs
        .delete(&ctx, &query.path, query.recursive)
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id.clone(), Some(meta.instance.clone())))?;

    let principal = ctx
        .require_authenticated()
        .map_err(|e| ApiError::with_context(e, meta.request_id.clone(), Some(meta.instance.clone())))?;
    let _ = state
        .audit
        .record(AuditEntry {
            actor_type: principal.actor_type,
            actor_id: Some(principal.actor_id),
            action: "fs.delete".to_owned(),
            resource_type: "node".to_owned(),
            resource_id: None,
            resource_path: Some(resp.path.clone()),
            outcome: AuditOutcome::Success,
            metadata: Some(serde_json::json!({
                "recursive": query.recursive,
                "deleted_nodes": resp.deleted_nodes,
                "deleted_files": resp.deleted_files,
            })),
            request_id: meta.request_id,
            ip: meta.ip,
            user_agent: meta.user_agent,
        })
        .await;

    Ok(Json(resp))
}

/// 1-step small file upload (`<= PROXY_UPLOAD_MAX_BYTES`) with inline SHA-256 verification.
/// Mounted with a dedicated `DefaultBodyLimit` equal to `proxy_upload_max_bytes`.
#[utoipa::path(
    put,
    path = "/v1/fs/content",
    operation_id = "fsPutContent",
    tag = "fs",
    params(PutContentQuery),
    request_body(content = Vec<u8>, content_type = "application/octet-stream", description = "Raw file bytes"),
    security(("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 200, description = "Existing file overwritten", body = FsNodeDto),
        (status = 201, description = "New file created", body = FsNodeDto),
        (status = 400, description = "Invalid input", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Permission denied or quota exceeded", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "Path conflict", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 413, description = "Payload too large", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "Checksum mismatch", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn put_content(
    State(state): State<AppState>,
    FlexAuth(ctx): FlexAuth,
    meta: RequestMeta,
    AppQuery(query): AppQuery<PutContentQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<FsNodeDto>), ApiError> {
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);

    let (dto, overwritten) = state
        .fs
        .put_content(
            &ctx,
            PutContentRequest {
                path: query.path,
                content_type,
                overwrite: query.overwrite,
                data: body,
                expected_sha256: query.checksum_sha256,
                ttl_seconds: query.ttl_seconds,
                metadata: None,
            },
        )
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id.clone(), Some(meta.instance.clone())))?;

    let principal = ctx
        .require_authenticated()
        .map_err(|e| ApiError::with_context(e, meta.request_id.clone(), Some(meta.instance.clone())))?;
    let _ = state
        .audit
        .record(AuditEntry {
            actor_type: principal.actor_type,
            actor_id: Some(principal.actor_id),
            action: if overwritten {
                "fs.overwrite".to_owned()
            } else {
                "fs.upload".to_owned()
            },
            resource_type: "node".to_owned(),
            resource_id: Some(dto.id.as_uuid()),
            resource_path: Some(dto.path.clone()),
            outcome: AuditOutcome::Success,
            metadata: Some(serde_json::json!({
                "size_bytes": dto.size_bytes,
                "content_type": dto.content_type,
                "mode": "proxy",
                "overwritten": overwritten,
            })),
            request_id: meta.request_id,
            ip: meta.ip,
            user_agent: meta.user_agent,
        })
        .await;

    let status = if overwritten {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    Ok((status, Json(dto)))
}

/// Download file bytes via same-origin control plane (forces `attachment` + sandbox CSP).
/// Authentication is optional for `/public/...` files on both listeners and for `/internal/...`
/// files on the internal listener.
#[utoipa::path(
    get,
    path = "/v1/fs/content",
    operation_id = "fsGetContent",
    tag = "fs",
    params(GetContentQuery),
    security((), ("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 200, description = "File bytes"),
        (status = 206, description = "Partial content"),
        (status = 302, description = "Redirect to direct presigned storage GET for large files"),
        (status = 304, description = "Not Modified"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Permission denied", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "File not found", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn get_content(
    State(state): State<AppState>,
    OptionalFlexAuth(ctx): OptionalFlexAuth,
    meta: RequestMeta,
    req_headers: HeaderMap,
    AppQuery(query): AppQuery<GetContentQuery>,
) -> Result<Response, ApiError> {
    serve_content_inner(state, ctx, meta, req_headers, query, false).await
}

/// Retrieve headers for file content without body.
/// Authentication is optional for `/public/...` files on both listeners and for `/internal/...`
/// files on the internal listener.
#[utoipa::path(
    head,
    path = "/v1/fs/content",
    operation_id = "fsHeadContent",
    tag = "fs",
    params(GetContentQuery),
    security((), ("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 200, description = "File headers"),
        (status = 304, description = "Not Modified"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Permission denied", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "File not found", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn head_content(
    State(state): State<AppState>,
    OptionalFlexAuth(ctx): OptionalFlexAuth,
    meta: RequestMeta,
    req_headers: HeaderMap,
    AppQuery(query): AppQuery<GetContentQuery>,
) -> Result<Response, ApiError> {
    serve_content_inner(state, ctx, meta, req_headers, query, true).await
}

async fn serve_content_inner(
    state: AppState,
    ctx: file_api_core::AuthContext,
    meta: RequestMeta,
    req_headers: HeaderMap,
    query: GetContentQuery,
    is_head: bool,
) -> Result<Response, ApiError> {
    let resolved = state
        .fs
        .resolve_download_by_path(&ctx, &query.path)
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id.clone(), Some(meta.instance.clone())))?;

    let is_anonymous_public = ctx.is_anonymous()
        && path_matches_dir_prefix(&resolved.dto.path, "/public")
        && resolved.dto.path != "/public";
    let cache_control = if is_anonymous_public {
        format!("public, max-age={}", state.config.public_cache_max_age_secs)
    } else {
        "private, max-age=300".to_owned()
    };

    let filename = query
        .filename
        .clone()
        .unwrap_or_else(|| resolved.dto.name.clone());
    serve_resolved_node(
        &state,
        &meta,
        resolved,
        &req_headers,
        ServeOptions {
            requested_disp: query.disposition.unwrap_or(ContentDisposition::Attachment),
            filename: &filename,
            same_origin: true,
            is_head,
            cache_control: &cache_control,
        },
    )
    .await
}

/// Generate a signed download URL (routed to isolated cache listener `:8081` or direct presigned GET).
/// Authentication is optional for `/public/...` files on both listeners and for `/internal/...`
/// files on the internal listener.
#[utoipa::path(
    post,
    path = "/v1/fs/download-url",
    operation_id = "fsCreateDownloadUrl",
    tag = "fs",
    request_body = DownloadUrlRequest,
    security((), ("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 200, description = "Signed download URL", body = DownloadUrlResponse),
        (status = 400, description = "Invalid path or directory", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Permission denied", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "File not found", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn create_download_url(
    State(state): State<AppState>,
    zone_ext: Option<Extension<NetworkZone>>,
    OptionalFlexAuth(ctx): OptionalFlexAuth,
    meta: RequestMeta,
    AppJson(req): AppJson<DownloadUrlRequest>,
) -> Result<Json<DownloadUrlResponse>, ApiError> {
    let zone = zone_ext
        .map(|Extension(z)| z)
        .or_else(|| ctx.zone())
        .unwrap_or(NetworkZone::External);
    let resp = state
        .fs
        .create_download_url(&ctx, req, state.config.download_base_url(zone))
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id, Some(meta.instance)))?;
    Ok(Json(resp))
}
