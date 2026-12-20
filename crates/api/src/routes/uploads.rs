//! Direct Presigned PUT upload session routes (`/v1/fs/uploads/*`).

use crate::error::ApiError;
use crate::extractors::{AppPath, FlexAuth, OptionalIdempotencyKey, RequestMeta};
use crate::idempotency::{run_idempotent_json, IdempotencyRequest, JsonMutationOutput};
use crate::state::AppState;
use api_types::{
    AppError, AuditOutcome, ProblemDetails, UploadCompleteRequest, UploadCompleteResponse,
    UploadId, UploadInitRequest, UploadInitResponse, UploadSessionDto,
};
use axum::body::Bytes;
use axum::extract::State;
use axum::response::Response;
use axum::Json;
use file_api_core::AuditEntry;
use http::StatusCode;

/// Initialize a direct Presigned PUT upload session targeting `staging/`.
#[utoipa::path(
    post,
    path = "/v1/fs/uploads",
    operation_id = "initUpload",
    tag = "uploads",
    request_body = UploadInitRequest,
    security(("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 201, description = "Upload session initialized with presigned PUT", body = UploadInitResponse),
        (status = 400, description = "Invalid request", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Permission denied or quota exceeded", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "Path conflict or idempotency key in progress", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 413, description = "Exceeds max single upload size", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "Idempotency payload mismatch", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 429, description = "Too many pending uploads", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn init_upload(
    State(state): State<AppState>,
    FlexAuth(ctx): FlexAuth,
    meta: RequestMeta,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    raw_body: Bytes,
) -> Result<Response, ApiError> {
    let req: UploadInitRequest = serde_json::from_slice(&raw_body).map_err(|err| {
        ApiError::with_context(
            AppError::bad_request(format!("invalid JSON body: {err}")),
            meta.request_id.clone(),
            Some(meta.instance.clone()),
        )
    })?;

    run_idempotent_json(
        &state,
        &ctx,
        &meta,
        IdempotencyRequest {
            method: "POST",
            path_template: "/v1/fs/uploads",
            key: idem_key.as_deref(),
            raw_body: &raw_body,
        },
        || async {
            let created = state.uploads.init(&ctx, req).await?;
            let body = serde_json::to_value(&created)
                .map_err(|e| AppError::internal(format!("serialize upload init: {e}")))?;
            Ok(JsonMutationOutput::new(StatusCode::CREATED, body))
        },
    )
    .await
}

/// Inspect an upload session owned by the caller (or any session for admins).
#[utoipa::path(
    get,
    path = "/v1/fs/uploads/{upload_id}",
    operation_id = "getUpload",
    tag = "uploads",
    params(("upload_id" = UploadId, Path, description = "Prefixed upload session identifier")),
    security(("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 200, description = "Upload session status", body = UploadSessionDto),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Upload session not found", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn get_upload(
    State(state): State<AppState>,
    FlexAuth(ctx): FlexAuth,
    meta: RequestMeta,
    AppPath(upload_id): AppPath<UploadId>,
) -> Result<Json<UploadSessionDto>, ApiError> {
    let dto = state
        .uploads
        .get(&ctx, upload_id)
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id, Some(meta.instance)))?;
    Ok(Json(dto))
}

/// Complete a staged Presigned PUT upload, promoting it atomically to `fs_nodes`.
#[utoipa::path(
    post,
    path = "/v1/fs/uploads/{upload_id}/complete",
    operation_id = "completeUpload",
    tag = "uploads",
    params(("upload_id" = UploadId, Path, description = "Prefixed upload session identifier")),
    request_body = UploadCompleteRequest,
    security(("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 200, description = "Upload completed", body = UploadCompleteResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Permission denied", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Upload session not found", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "Upload expired, closed, or staging object missing", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "Size/MIME/checksum mismatch", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn complete_upload(
    State(state): State<AppState>,
    FlexAuth(ctx): FlexAuth,
    meta: RequestMeta,
    AppPath(upload_id): AppPath<UploadId>,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    raw_body: Bytes,
) -> Result<Response, ApiError> {
    let req: UploadCompleteRequest = if raw_body.is_empty() {
        UploadCompleteRequest::default()
    } else {
        serde_json::from_slice(&raw_body).map_err(|err| {
            ApiError::with_context(
                AppError::bad_request(format!("invalid JSON body: {err}")),
                meta.request_id.clone(),
                Some(meta.instance.clone()),
            )
        })?
    };

    run_idempotent_json(
        &state,
        &ctx,
        &meta,
        IdempotencyRequest {
            method: "POST",
            path_template: "/v1/fs/uploads/{upload_id}/complete",
            key: idem_key.as_deref(),
            raw_body: &raw_body,
        },
        || async {
            let completed = state.uploads.complete(&ctx, upload_id, req).await?;
            let principal = ctx.require_authenticated()?;

            let _ = state
                .audit
                .record(AuditEntry {
                    actor_type: principal.actor_type,
                    actor_id: Some(principal.actor_id),
                    action: if completed.overwritten {
                        "fs.overwrite".to_owned()
                    } else {
                        "fs.upload".to_owned()
                    },
                    resource_type: "node".to_owned(),
                    resource_id: Some(completed.node.id.as_uuid()),
                    resource_path: Some(completed.node.path.clone()),
                    outcome: AuditOutcome::Success,
                    metadata: Some(serde_json::json!({
                        "upload_id": upload_id.to_string(),
                        "size_bytes": completed.node.size_bytes,
                        "content_type": completed.node.content_type,
                        "mode": "presigned_put",
                        "overwritten": completed.overwritten,
                    })),
                    request_id: meta.request_id.clone(),
                    ip: meta.ip.clone(),
                    user_agent: meta.user_agent.clone(),
                })
                .await;

            let body = serde_json::to_value(&completed)
                .map_err(|e| AppError::internal(format!("serialize complete upload: {e}")))?;
            Ok(JsonMutationOutput::new(StatusCode::OK, body))
        },
    )
    .await
}

/// Abort a pending upload session, release reserved quota, and enqueue staging cleanup.
#[utoipa::path(
    post,
    path = "/v1/fs/uploads/{upload_id}/abort",
    operation_id = "abortUpload",
    tag = "uploads",
    params(("upload_id" = UploadId, Path, description = "Prefixed upload session identifier")),
    security(("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 200, description = "Upload aborted", body = UploadSessionDto),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Upload session not found", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "Upload already completed or completing", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn abort_upload(
    State(state): State<AppState>,
    FlexAuth(ctx): FlexAuth,
    meta: RequestMeta,
    AppPath(upload_id): AppPath<UploadId>,
) -> Result<Json<UploadSessionDto>, ApiError> {
    let dto = state
        .uploads
        .abort(&ctx, upload_id)
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id, Some(meta.instance)))?;
    Ok(Json(dto))
}

/// Abort a pending upload session via DELETE.
#[utoipa::path(
    delete,
    path = "/v1/fs/uploads/{upload_id}",
    operation_id = "deleteUpload",
    tag = "uploads",
    params(("upload_id" = UploadId, Path, description = "Prefixed upload session identifier")),
    security(("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 200, description = "Upload aborted", body = UploadSessionDto),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Upload session not found", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "Upload already completed or completing", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn delete_upload(
    State(state): State<AppState>,
    FlexAuth(ctx): FlexAuth,
    meta: RequestMeta,
    AppPath(upload_id): AppPath<UploadId>,
) -> Result<Json<UploadSessionDto>, ApiError> {
    abort_upload(State(state), FlexAuth(ctx), meta, AppPath(upload_id)).await
}
