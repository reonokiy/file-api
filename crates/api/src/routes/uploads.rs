//! Direct Presigned PUT upload orchestration endpoints (`/v1/uploads/*`).

use crate::error::ApiError;
use crate::extractors::{AppPath, FlexAuth, OptionalIdempotencyKey, RequestMeta};
use crate::idempotency::{run_idempotent_json, IdempotencyRequest, JsonMutationOutput};
use crate::state::AppState;
use api_types::{
    AppError, FileDto, ProblemDetails, UploadCompleteRequest, UploadId, UploadInitRequest,
    UploadInitResponse, UploadSessionDto,
};
use axum::body::Bytes;
use axum::extract::State;
use axum::response::Response;
use axum::Json;
use file_api_core::{format_file_etag, scopes, AuditEntry};
use http::{header, HeaderValue, StatusCode};

/// Initialize a single Presigned PUT upload targeting `staging/{project}/{upload}`.
#[utoipa::path(
    post,
    path = "/v1/uploads",
    operation_id = "initUpload",
    tag = "uploads",
    request_body = UploadInitRequest,
    security(("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 201, description = "Upload session initialized with presigned PUT instructions", body = UploadInitResponse),
        (status = 400, description = "Invalid upload request", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Forbidden or quota exceeded", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "Path conflict or idempotency in progress", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "Idempotency payload mismatch", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 429, description = "Too many concurrent pending uploads", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 501, description = "Multipart upload reserved for V1", body = ProblemDetails, content_type = "application/problem+json")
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
            path_template: "/v1/uploads",
            key: idem_key.as_deref(),
            raw_body: &raw_body,
        },
        || async {
            let init = state.uploads.init(&ctx, req).await?;
            let _ = state
                .audit
                .record(AuditEntry {
                    project_id: Some(ctx.project_id()),
                    actor_type: ctx.actor_type(),
                    actor_id: Some(ctx.actor_id()),
                    action: "upload.init".to_owned(),
                    resource_type: "upload_session".to_owned(),
                    resource_id: Some(init.upload_id.as_uuid()),
                    request_id: meta.request_id.clone(),
                    ip: meta.ip.clone(),
                    user_agent: meta.user_agent.clone(),
                    diff: Some(serde_json::json!({ "file_id": init.file_id })),
                })
                .await;

            let body = serde_json::to_value(&init)
                .map_err(|e| AppError::internal(format!("serialize upload init: {e}")))?;
            Ok(JsonMutationOutput::new(StatusCode::CREATED, body))
        },
    )
    .await
}

/// Fetch status of an upload session.
#[utoipa::path(
    get,
    path = "/v1/uploads/{upload_id}",
    operation_id = "getUpload",
    tag = "uploads",
    params(("upload_id" = UploadId, Path, description = "Prefixed upload session identifier")),
    security(("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 200, description = "Upload session status", body = UploadSessionDto),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Forbidden", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Upload session not found", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn get_upload(
    State(state): State<AppState>,
    FlexAuth(ctx): FlexAuth,
    meta: RequestMeta,
    AppPath(upload_id): AppPath<UploadId>,
) -> Result<Json<UploadSessionDto>, ApiError> {
    let session = state
        .uploads
        .get(&ctx, upload_id)
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id, Some(meta.instance)))?;
    Ok(Json(session))
}

/// Verify staged object, promote to immutable object key, and mark file `ready`.
#[utoipa::path(
    post,
    path = "/v1/uploads/{upload_id}/complete",
    operation_id = "completeUpload",
    tag = "uploads",
    params(("upload_id" = UploadId, Path, description = "Prefixed upload session identifier")),
    request_body = UploadCompleteRequest,
    security(("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 200, description = "Committed ready file metadata", body = FileDto),
        (status = 400, description = "Invalid request", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Forbidden", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Upload session not found", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "Staging object missing, expired, or completing", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "Quota mismatch, policy violation, or checksum mismatch", body = ProblemDetails, content_type = "application/problem+json")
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
            path_template: "/v1/uploads/{upload_id}/complete",
            key: idem_key.as_deref(),
            raw_body: &raw_body,
        },
        || async {
            let file = state.uploads.complete(&ctx, upload_id, req).await?;
            let _ = state
                .audit
                .record(AuditEntry {
                    project_id: Some(ctx.project_id()),
                    actor_type: ctx.actor_type(),
                    actor_id: Some(ctx.actor_id()),
                    action: "upload.complete".to_owned(),
                    resource_type: "file".to_owned(),
                    resource_id: Some(file.id.as_uuid()),
                    request_id: meta.request_id.clone(),
                    ip: meta.ip.clone(),
                    user_agent: meta.user_agent.clone(),
                    diff: Some(serde_json::json!({
                        "upload_id": upload_id,
                        "size_bytes": file.size_bytes,
                    })),
                })
                .await;

            let etag_str = format_file_etag(file.id.as_uuid(), file.version);
            let body = serde_json::to_value(&file)
                .map_err(|e| AppError::internal(format!("serialize file: {e}")))?;
            let mut out = JsonMutationOutput::new(StatusCode::OK, body);
            if let Ok(etag) = HeaderValue::from_str(&etag_str) {
                out = out.with_header(header::ETAG, etag);
            }
            Ok(out)
        },
    )
    .await
}

/// Abort a pending upload session, release reserved quota, and schedule staging cleanup.
#[utoipa::path(
    delete,
    path = "/v1/uploads/{upload_id}",
    operation_id = "abortUpload",
    tag = "uploads",
    params(("upload_id" = UploadId, Path, description = "Prefixed upload session identifier")),
    security(("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 204, description = "Upload session aborted"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Forbidden", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Upload session not found", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "Upload already completed or completing", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn abort_upload(
    State(state): State<AppState>,
    FlexAuth(ctx): FlexAuth,
    meta: RequestMeta,
    AppPath(upload_id): AppPath<UploadId>,
) -> Result<StatusCode, ApiError> {
    let session = state
        .uploads
        .abort(&ctx, upload_id)
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id.clone(), Some(meta.instance.clone())))?;

    let _ = state
        .audit
        .record(AuditEntry {
            project_id: Some(ctx.project_id()),
            actor_type: ctx.actor_type(),
            actor_id: Some(ctx.actor_id()),
            action: "upload.abort".to_owned(),
            resource_type: "upload_session".to_owned(),
            resource_id: Some(session.id.as_uuid()),
            request_id: meta.request_id,
            ip: meta.ip,
            user_agent: meta.user_agent,
            diff: Some(serde_json::json!({ "status": session.status })),
        })
        .await;

    Ok(StatusCode::NO_CONTENT)
}

/// Reserved V1 multipart part presigning endpoint (always returns `501 not_implemented` in MVP).
#[utoipa::path(
    post,
    path = "/v1/uploads/{upload_id}/parts/presign",
    operation_id = "presignUploadParts",
    tag = "uploads",
    params(("upload_id" = UploadId, Path, description = "Prefixed upload session identifier")),
    security(("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 501, description = "Multipart uploads are reserved for V1", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Forbidden", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn presign_upload_parts(
    FlexAuth(ctx): FlexAuth,
    meta: RequestMeta,
    AppPath(_upload_id): AppPath<UploadId>,
) -> Result<Response, ApiError> {
    ctx.require_scope(scopes::FILES_WRITE).map_err(|e| {
        ApiError::with_context(e, meta.request_id.clone(), Some(meta.instance.clone()))
    })?;
    Err(ApiError::with_context(
        AppError::NotImplemented {
            message: "multipart upload part presigning is reserved for V1".to_owned(),
        },
        meta.request_id,
        Some(meta.instance),
    ))
}
