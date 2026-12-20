//! File metadata, proxy upload, async deletion (`202`), download URL generation,
//! and same-origin content delivery (`/v1/files/*`).

use crate::delivery::{serve_resolved_file, ServeOptions};
use crate::error::ApiError;
use crate::extractors::{AppJson, AppPath, AppQuery, FlexAuth, RequestMeta};
use crate::state::AppState;
use api_types::{
    AppError, BucketId, ContentDisposition, DownloadUrlRequest, DownloadUrlResponse, FileDto,
    FileId, FileStatus, PageResponse, PatchFileRequest, ProblemDetails,
};
use axum::extract::{Multipart, State};
use axum::response::{IntoResponse, Response};
use axum::Json;
use bytes::Bytes;
use file_api_core::{format_file_etag, AuditEntry, FileListParams, ProxyUploadRequest};
use http::{header, HeaderMap, HeaderValue, StatusCode};
use serde::Deserialize;
use std::str::FromStr;
use utoipa::IntoParams;

/// Flat query parameters for `GET /v1/files`.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ListFilesQuery {
    pub bucket_id: Option<String>,
    pub prefix: Option<String>,
    pub status: Option<FileStatus>,
    pub limit: Option<u32>,
    pub cursor: Option<String>,
}

/// List files with keyset pagination ordered by `(created_at DESC, id DESC)`.
#[utoipa::path(
    get,
    path = "/v1/files",
    operation_id = "listFiles",
    tag = "files",
    params(ListFilesQuery),
    security(("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 200, description = "Paginated files", body = PageResponse<FileDto>),
        (status = 400, description = "Invalid query parameter", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Forbidden", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn list_files(
    State(state): State<AppState>,
    FlexAuth(ctx): FlexAuth,
    meta: RequestMeta,
    AppQuery(query): AppQuery<ListFilesQuery>,
) -> Result<Json<PageResponse<FileDto>>, ApiError> {
    let bucket_id = match query.bucket_id.as_deref() {
        Some(raw) if !raw.is_empty() => Some(BucketId::from_str(raw).map_err(|e| {
            ApiError::with_context(
                AppError::bad_request(format!("invalid bucket_id: {e}")),
                meta.request_id.clone(),
                Some(meta.instance.clone()),
            )
        })?),
        _ => None,
    };

    let page = state
        .files
        .list(
            &ctx,
            FileListParams {
                bucket_id,
                prefix: query.prefix.filter(|s| !s.is_empty()),
                status: query.status,
                limit: query.limit,
                cursor: query.cursor,
            },
        )
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id, Some(meta.instance)))?;
    Ok(Json(page))
}

/// Optional server-proxied multipart upload (`<= PROXY_UPLOAD_MAX_BYTES`) with inline SHA-256 verification.
#[utoipa::path(
    post,
    path = "/v1/files/proxy",
    operation_id = "proxyUploadFile",
    tag = "files",
    security(("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 201, description = "File uploaded and verified inline", body = FileDto),
        (status = 400, description = "Invalid multipart payload", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Proxy uploads disabled, forbidden, or quota exceeded", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "Path conflict", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 413, description = "Payload exceeds PROXY_UPLOAD_MAX_BYTES", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "Checksum mismatch", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn proxy_upload(
    State(state): State<AppState>,
    FlexAuth(ctx): FlexAuth,
    meta: RequestMeta,
    mut multipart: Multipart,
) -> Result<Response, ApiError> {
    if !state.config.proxy_upload_enabled {
        return Err(ApiError::with_context(
            AppError::Forbidden {
                code: "proxy_upload_disabled",
                message: "proxy uploads are disabled on this server".to_owned(),
            },
            meta.request_id,
            Some(meta.instance),
        ));
    }

    let max_bytes = usize::try_from(state.config.proxy_upload_max_bytes).unwrap_or(usize::MAX);
    let mut bucket_id: Option<BucketId> = None;
    let mut path: Option<String> = None;
    let mut explicit_filename: Option<String> = None;
    let mut explicit_content_type: Option<String> = None;
    let mut expected_sha256: Option<String> = None;
    let mut ttl_seconds: Option<u64> = None;
    let mut metadata: Option<serde_json::Value> = None;
    let mut file_bytes: Option<Bytes> = None;
    let mut part_filename: Option<String> = None;
    let mut part_content_type: Option<String> = None;

    while let Some(mut field) = multipart.next_field().await.map_err(|err| {
        ApiError::with_context(
            AppError::bad_request(format!("invalid multipart form data: {err}")),
            meta.request_id.clone(),
            Some(meta.instance.clone()),
        )
    })? {
        let name = field.name().unwrap_or("").to_owned();
        match name.as_str() {
            "file" => {
                part_filename = field.file_name().map(ToOwned::to_owned);
                part_content_type = field.content_type().map(ToOwned::to_owned);
                let mut buf = Vec::new();
                while let Some(chunk) = field.chunk().await.map_err(|err| {
                    ApiError::with_context(
                        AppError::bad_request(format!("failed reading multipart file stream: {err}")),
                        meta.request_id.clone(),
                        Some(meta.instance.clone()),
                    )
                })? {
                    let next_len = buf.len().checked_add(chunk.len()).ok_or_else(|| {
                        ApiError::with_context(
                            AppError::payload_too_large("proxy upload exceeds maximum allowed size"),
                            meta.request_id.clone(),
                            Some(meta.instance.clone()),
                        )
                    })?;
                    if next_len > max_bytes {
                        return Err(ApiError::with_context(
                            AppError::payload_too_large(format!(
                                "proxy upload exceeds limit of {} bytes",
                                state.config.proxy_upload_max_bytes
                            )),
                            meta.request_id,
                            Some(meta.instance),
                        ));
                    }
                    buf.extend_from_slice(&chunk);
                }
                file_bytes = Some(Bytes::from(buf));
            }
            "bucket_id" => {
                let text = read_text_field(&mut field, &meta).await?;
                let parsed = BucketId::from_str(text.trim()).map_err(|e| {
                    ApiError::with_context(
                        AppError::bad_request(format!("invalid bucket_id: {e}")),
                        meta.request_id.clone(),
                        Some(meta.instance.clone()),
                    )
                })?;
                bucket_id = Some(parsed);
            }
            "path" => {
                let text = read_text_field(&mut field, &meta).await?;
                if !text.trim().is_empty() {
                    path = Some(text.trim().to_owned());
                }
            }
            "filename" => {
                let text = read_text_field(&mut field, &meta).await?;
                if !text.trim().is_empty() {
                    explicit_filename = Some(text.trim().to_owned());
                }
            }
            "content_type" => {
                let text = read_text_field(&mut field, &meta).await?;
                if !text.trim().is_empty() {
                    explicit_content_type = Some(text.trim().to_owned());
                }
            }
            "checksum_sha256" => {
                let text = read_text_field(&mut field, &meta).await?;
                if !text.trim().is_empty() {
                    expected_sha256 = Some(text.trim().to_owned());
                }
            }
            "ttl_seconds" => {
                let text = read_text_field(&mut field, &meta).await?;
                if !text.trim().is_empty() {
                    let parsed = text.trim().parse::<u64>().map_err(|_| {
                        ApiError::with_context(
                            AppError::bad_request("ttl_seconds must be a positive integer"),
                            meta.request_id.clone(),
                            Some(meta.instance.clone()),
                        )
                    })?;
                    ttl_seconds = Some(parsed);
                }
            }
            "metadata" => {
                let text = read_text_field(&mut field, &meta).await?;
                if !text.trim().is_empty() {
                    let parsed: serde_json::Value =
                        serde_json::from_str(&text).map_err(|err| {
                            ApiError::with_context(
                                AppError::bad_request(format!("metadata must be valid JSON: {err}")),
                                meta.request_id.clone(),
                                Some(meta.instance.clone()),
                            )
                        })?;
                    metadata = Some(parsed);
                }
            }
            _ => {
                // Ignore unknown multipart fields cleanly.
            }
        }
    }

    let bucket_id = bucket_id.ok_or_else(|| {
        ApiError::with_context(
            AppError::bad_request("multipart field 'bucket_id' is required"),
            meta.request_id.clone(),
            Some(meta.instance.clone()),
        )
    })?;
    let data = file_bytes.ok_or_else(|| {
        ApiError::with_context(
            AppError::bad_request("multipart field 'file' is required"),
            meta.request_id.clone(),
            Some(meta.instance.clone()),
        )
    })?;
    let filename = explicit_filename
        .or(part_filename)
        .unwrap_or_else(|| "upload".to_owned());
    let content_type = explicit_content_type
        .or(part_content_type)
        .unwrap_or_else(|| {
            mime_guess::from_path(&filename)
                .first_or_octet_stream()
                .essence_str()
                .to_owned()
        });

    let dto = state
        .uploads
        .proxy_upload(
            &ctx,
            ProxyUploadRequest {
                bucket_id,
                filename,
                path,
                content_type,
                data,
                expected_sha256,
                ttl_seconds,
                metadata,
            },
        )
        .await
        .map_err(|e| {
            ApiError::with_context(e, meta.request_id.clone(), Some(meta.instance.clone()))
        })?;

    let _ = state
        .audit
        .record(AuditEntry {
            project_id: Some(ctx.project_id()),
            actor_type: ctx.actor_type(),
            actor_id: Some(ctx.actor_id()),
            action: "file.proxy_upload".to_owned(),
            resource_type: "file".to_owned(),
            resource_id: Some(dto.id.as_uuid()),
            request_id: meta.request_id,
            ip: meta.ip,
            user_agent: meta.user_agent,
            diff: Some(serde_json::json!({
                "bucket_id": dto.bucket_id,
                "size_bytes": dto.size_bytes,
                "checksum_source": dto.checksum_source,
            })),
        })
        .await;

    let etag_str = format_file_etag(dto.id.as_uuid(), dto.version);
    let mut headers = HeaderMap::new();
    if let Ok(etag) = HeaderValue::from_str(&etag_str) {
        headers.insert(header::ETAG, etag);
    }
    if let Ok(loc) = HeaderValue::from_str(&format!("/v1/files/{}", dto.id)) {
        headers.insert(header::LOCATION, loc);
    }
    Ok((StatusCode::CREATED, headers, Json(dto)).into_response())
}

async fn read_text_field(
    field: &mut axum::extract::multipart::Field<'_>,
    meta: &RequestMeta,
) -> Result<String, ApiError> {
    let mut buf = Vec::new();
    while let Some(chunk) = field.chunk().await.map_err(|err| {
        ApiError::with_context(
            AppError::bad_request(format!("failed reading multipart field: {err}")),
            meta.request_id.clone(),
            Some(meta.instance.clone()),
        )
    })? {
        if buf.len().saturating_add(chunk.len()) > 64 * 1024 {
            return Err(ApiError::with_context(
                AppError::bad_request("multipart metadata field exceeds 64 KiB"),
                meta.request_id.clone(),
                Some(meta.instance.clone()),
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf).map_err(|_| {
        ApiError::with_context(
            AppError::bad_request("multipart metadata field must be valid UTF-8"),
            meta.request_id.clone(),
            Some(meta.instance.clone()),
        )
    })
}

/// Fetch file metadata with `If-None-Match` (`304 Not Modified`) support.
#[utoipa::path(
    get,
    path = "/v1/files/{file_id}",
    operation_id = "getFile",
    tag = "files",
    params(("file_id" = FileId, Path, description = "Prefixed file identifier")),
    security(("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 200, description = "File metadata", body = FileDto),
        (status = 304, description = "Not Modified"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Forbidden", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "File not found", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn get_file(
    State(state): State<AppState>,
    FlexAuth(ctx): FlexAuth,
    meta: RequestMeta,
    AppPath(file_id): AppPath<FileId>,
    req_headers: HeaderMap,
) -> Result<Response, ApiError> {
    let if_none_match = req_headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok());

    match state
        .files
        .get_if_none_match(&ctx, file_id, if_none_match)
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id, Some(meta.instance)))?
    {
        None => {
            let mut resp = Response::new(axum::body::Body::empty());
            *resp.status_mut() = StatusCode::NOT_MODIFIED;
            if let Some(inm) = if_none_match.and_then(|v| HeaderValue::from_str(v).ok()) {
                resp.headers_mut().insert(header::ETAG, inm);
            }
            Ok(resp)
        }
        Some((dto, etag)) => {
            let mut headers = HeaderMap::new();
            if let Ok(val) = HeaderValue::from_str(&etag) {
                headers.insert(header::ETAG, val);
            }
            Ok((StatusCode::OK, headers, Json(dto)).into_response())
        }
    }
}

/// Update mutable file metadata with `If-Match` optimistic concurrency.
/// Supplying a changed `visibility` returns `422 visibility_change_not_supported`.
#[utoipa::path(
    patch,
    path = "/v1/files/{file_id}",
    operation_id = "patchFile",
    tag = "files",
    params(("file_id" = FileId, Path, description = "Prefixed file identifier")),
    request_body = PatchFileRequest,
    security(("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 200, description = "Updated file metadata", body = FileDto),
        (status = 400, description = "Invalid input", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Forbidden", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "File not found", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 412, description = "If-Match ETag mismatch", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "Visibility change not supported in MVP", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn patch_file(
    State(state): State<AppState>,
    FlexAuth(ctx): FlexAuth,
    meta: RequestMeta,
    AppPath(file_id): AppPath<FileId>,
    req_headers: HeaderMap,
    AppJson(req): AppJson<PatchFileRequest>,
) -> Result<Response, ApiError> {
    let if_match = req_headers
        .get(header::IF_MATCH)
        .and_then(|v| v.to_str().ok());

    let (dto, etag) = state
        .files
        .patch(&ctx, file_id, if_match, req)
        .await
        .map_err(|e| {
            ApiError::with_context(e, meta.request_id.clone(), Some(meta.instance.clone()))
        })?;

    let _ = state
        .audit
        .record(AuditEntry {
            project_id: Some(ctx.project_id()),
            actor_type: ctx.actor_type(),
            actor_id: Some(ctx.actor_id()),
            action: "file.update".to_owned(),
            resource_type: "file".to_owned(),
            resource_id: Some(dto.id.as_uuid()),
            request_id: meta.request_id,
            ip: meta.ip,
            user_agent: meta.user_agent,
            diff: Some(serde_json::json!({ "version": dto.version, "filename": dto.filename })),
        })
        .await;

    let mut headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_str(&etag) {
        headers.insert(header::ETAG, val);
    }
    Ok((StatusCode::OK, headers, Json(dto)).into_response())
}

/// Soft-delete a ready file immediately (`status = deleting`), evict cache, and enqueue async hard deletion (`202 Accepted`).
#[utoipa::path(
    delete,
    path = "/v1/files/{file_id}",
    operation_id = "deleteFile",
    tag = "files",
    params(("file_id" = FileId, Path, description = "Prefixed file identifier")),
    security(("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 202, description = "Deletion accepted and queued", body = FileDto),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Forbidden", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "File not found", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "Pending upload must be aborted instead", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn delete_file(
    State(state): State<AppState>,
    FlexAuth(ctx): FlexAuth,
    meta: RequestMeta,
    AppPath(file_id): AppPath<FileId>,
) -> Result<Response, ApiError> {
    let dto = state
        .files
        .delete(&ctx, file_id)
        .await
        .map_err(|e| {
            ApiError::with_context(e, meta.request_id.clone(), Some(meta.instance.clone()))
        })?;

    let _ = state
        .audit
        .record(AuditEntry {
            project_id: Some(ctx.project_id()),
            actor_type: ctx.actor_type(),
            actor_id: Some(ctx.actor_id()),
            action: "file.delete".to_owned(),
            resource_type: "file".to_owned(),
            resource_id: Some(dto.id.as_uuid()),
            request_id: meta.request_id,
            ip: meta.ip,
            user_agent: meta.user_agent,
            diff: Some(serde_json::json!({ "status": dto.status })),
        })
        .await;

    Ok((StatusCode::ACCEPTED, Json(dto)).into_response())
}

/// Generate a time-limited download URL routed to the isolated cache listener (`delivery: cache`)
/// or directly to object storage (`delivery: direct`).
#[utoipa::path(
    post,
    path = "/v1/files/{file_id}/download-url",
    operation_id = "createDownloadUrl",
    tag = "files",
    params(("file_id" = FileId, Path, description = "Prefixed file identifier")),
    request_body = DownloadUrlRequest,
    security(("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 200, description = "Signed download URL", body = DownloadUrlResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Forbidden", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "File not found or not ready", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn create_download_url(
    State(state): State<AppState>,
    FlexAuth(ctx): FlexAuth,
    meta: RequestMeta,
    AppPath(file_id): AppPath<FileId>,
    AppJson(req): AppJson<DownloadUrlRequest>,
) -> Result<Json<DownloadUrlResponse>, ApiError> {
    let dl = state
        .files
        .create_download_url(&ctx, file_id, req)
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id, Some(meta.instance)))?;
    Ok(Json(dl))
}

/// Stream file content directly on the control plane (`GET /v1/files/{file_id}/content`).
///
/// Enforces AuthZ-before-cache and ALWAYS forces `Content-Disposition: attachment` on same-origin responses.
#[utoipa::path(
    get,
    path = "/v1/files/{file_id}/content",
    operation_id = "getFileContent",
    tag = "files",
    params(("file_id" = FileId, Path, description = "Prefixed file identifier")),
    security(("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 200, description = "File bytes (forced attachment)"),
        (status = 206, description = "Partial content"),
        (status = 302, description = "Redirect to direct object storage presigned GET"),
        (status = 304, description = "Not Modified"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Forbidden", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "File not found or not ready", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 416, description = "Range Not Satisfiable")
    )
)]
pub async fn get_file_content(
    State(state): State<AppState>,
    FlexAuth(ctx): FlexAuth,
    meta: RequestMeta,
    AppPath(file_id): AppPath<FileId>,
    req_headers: HeaderMap,
) -> Result<Response, ApiError> {
    let resolved = state
        .files
        .resolve_ready_file(&ctx, file_id)
        .await
        .map_err(|e| {
            ApiError::with_context(e, meta.request_id.clone(), Some(meta.instance.clone()))
        })?;
    let filename = resolved.dto.filename.clone();
    serve_resolved_file(
        &state,
        &meta,
        resolved,
        &req_headers,
        ServeOptions {
            requested_disp: ContentDisposition::Attachment,
            filename: &filename,
            same_origin: true,
            is_head: false,
        },
    )
    .await
}

/// Inspect file headers without transferring body (`HEAD /v1/files/{file_id}/content`).
#[utoipa::path(
    head,
    path = "/v1/files/{file_id}/content",
    operation_id = "headFileContent",
    tag = "files",
    params(("file_id" = FileId, Path, description = "Prefixed file identifier")),
    security(("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 200, description = "File headers (forced attachment)"),
        (status = 304, description = "Not Modified"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Forbidden", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "File not found or not ready", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn head_file_content(
    State(state): State<AppState>,
    FlexAuth(ctx): FlexAuth,
    meta: RequestMeta,
    AppPath(file_id): AppPath<FileId>,
    req_headers: HeaderMap,
) -> Result<Response, ApiError> {
    let resolved = state
        .files
        .resolve_ready_file(&ctx, file_id)
        .await
        .map_err(|e| {
            ApiError::with_context(e, meta.request_id.clone(), Some(meta.instance.clone()))
        })?;
    let filename = resolved.dto.filename.clone();
    serve_resolved_file(
        &state,
        &meta,
        resolved,
        &req_headers,
        ServeOptions {
            requested_disp: ContentDisposition::Attachment,
            filename: &filename,
            same_origin: true,
            is_head: true,
        },
    )
    .await
}
