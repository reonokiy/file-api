//! Logical bucket CRUD endpoints (`/v1/buckets`, `/v1/buckets/{bucket_id}`).

use crate::error::ApiError;
use crate::extractors::{AppJson, AppPath, AppQuery, FlexAuth, OptionalIdempotencyKey, RequestMeta};
use crate::idempotency::{run_idempotent_json, IdempotencyRequest, JsonMutationOutput};
use crate::state::AppState;
use api_types::{
    AppError, BucketDto, BucketId, CreateBucketRequest, PageResponse, PatchBucketRequest,
    ProblemDetails,
};
use axum::body::Bytes;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::Json;
use file_api_core::AuditEntry;
use http::{header, HeaderMap, HeaderValue, StatusCode};
use serde::Deserialize;
use utoipa::IntoParams;

/// Flat query parameters for `GET /v1/buckets`.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ListBucketsQuery {
    pub limit: Option<u32>,
    pub cursor: Option<String>,
}

/// List logical buckets accessible to the caller.
#[utoipa::path(
    get,
    path = "/v1/buckets",
    operation_id = "listBuckets",
    tag = "buckets",
    params(ListBucketsQuery),
    security(("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 200, description = "Paginated buckets", body = PageResponse<BucketDto>),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Forbidden", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn list_buckets(
    State(state): State<AppState>,
    FlexAuth(ctx): FlexAuth,
    meta: RequestMeta,
    AppQuery(query): AppQuery<ListBucketsQuery>,
) -> Result<Json<PageResponse<BucketDto>>, ApiError> {
    let page = state
        .buckets
        .list(&ctx, query.limit, query.cursor.as_deref())
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id, Some(meta.instance)))?;
    Ok(Json(page))
}

/// Create a logical bucket (supports `Idempotency-Key`).
#[utoipa::path(
    post,
    path = "/v1/buckets",
    operation_id = "createBucket",
    tag = "buckets",
    request_body = CreateBucketRequest,
    security(("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 201, description = "Created bucket", body = BucketDto),
        (status = 400, description = "Invalid input", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Forbidden", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "Bucket already exists or idempotency in progress", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "Idempotency payload mismatch", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn create_bucket(
    State(state): State<AppState>,
    FlexAuth(ctx): FlexAuth,
    meta: RequestMeta,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    raw_body: Bytes,
) -> Result<Response, ApiError> {
    let req: CreateBucketRequest = serde_json::from_slice(&raw_body).map_err(|err| {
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
            path_template: "/v1/buckets",
            key: idem_key.as_deref(),
            raw_body: &raw_body,
        },
        || async {
            let record = state.buckets.create(&ctx, req).await?;
            let _ = state
                .audit
                .record(AuditEntry {
                    project_id: Some(ctx.project_id()),
                    actor_type: ctx.actor_type(),
                    actor_id: Some(ctx.actor_id()),
                    action: "bucket.create".to_owned(),
                    resource_type: "bucket".to_owned(),
                    resource_id: Some(record.dto.id.as_uuid()),
                    request_id: meta.request_id.clone(),
                    ip: meta.ip.clone(),
                    user_agent: meta.user_agent.clone(),
                    diff: Some(serde_json::json!({ "name": record.dto.name, "visibility": record.dto.visibility })),
                })
                .await;

            let body = serde_json::to_value(&record.dto)
                .map_err(|e| AppError::internal(format!("serialize bucket: {e}")))?;
            let mut out = JsonMutationOutput::new(StatusCode::CREATED, body);
            if let Ok(etag) = HeaderValue::from_str(&record.etag) {
                out = out.with_header(header::ETAG, etag);
            }
            if let Ok(loc) = HeaderValue::from_str(&format!("/v1/buckets/{}", record.dto.id)) {
                out = out.with_header(header::LOCATION, loc);
            }
            Ok(out)
        },
    )
    .await
}

/// Fetch a single logical bucket and its strong `ETag`.
#[utoipa::path(
    get,
    path = "/v1/buckets/{bucket_id}",
    operation_id = "getBucket",
    tag = "buckets",
    params(("bucket_id" = BucketId, Path, description = "Prefixed bucket identifier")),
    security(("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 200, description = "Bucket details", body = BucketDto),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Forbidden", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Not found", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn get_bucket(
    State(state): State<AppState>,
    FlexAuth(ctx): FlexAuth,
    meta: RequestMeta,
    AppPath(bucket_id): AppPath<BucketId>,
) -> Result<Response, ApiError> {
    let record = state
        .buckets
        .get(&ctx, bucket_id)
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id, Some(meta.instance)))?;
    let mut headers = HeaderMap::new();
    if let Ok(etag) = HeaderValue::from_str(&record.etag) {
        headers.insert(header::ETAG, etag);
    }
    Ok((StatusCode::OK, headers, Json(record.dto)).into_response())
}

/// Update logical bucket policies with optional `If-Match` optimistic concurrency.
#[utoipa::path(
    patch,
    path = "/v1/buckets/{bucket_id}",
    operation_id = "patchBucket",
    tag = "buckets",
    params(("bucket_id" = BucketId, Path, description = "Prefixed bucket identifier")),
    request_body = PatchBucketRequest,
    security(("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 200, description = "Updated bucket", body = BucketDto),
        (status = 400, description = "Invalid input", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Forbidden", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Not found", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 412, description = "If-Match ETag mismatch", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn patch_bucket(
    State(state): State<AppState>,
    FlexAuth(ctx): FlexAuth,
    meta: RequestMeta,
    AppPath(bucket_id): AppPath<BucketId>,
    req_headers: HeaderMap,
    AppJson(req): AppJson<PatchBucketRequest>,
) -> Result<Response, ApiError> {
    let if_match = req_headers
        .get(header::IF_MATCH)
        .and_then(|v| v.to_str().ok());

    let record = state
        .buckets
        .patch(&ctx, bucket_id, if_match, req)
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id.clone(), Some(meta.instance.clone())))?;

    let _ = state
        .audit
        .record(AuditEntry {
            project_id: Some(ctx.project_id()),
            actor_type: ctx.actor_type(),
            actor_id: Some(ctx.actor_id()),
            action: "bucket.update".to_owned(),
            resource_type: "bucket".to_owned(),
            resource_id: Some(record.dto.id.as_uuid()),
            request_id: meta.request_id,
            ip: meta.ip,
            user_agent: meta.user_agent,
            diff: Some(serde_json::json!({ "version": record.dto.version })),
        })
        .await;

    let mut headers = HeaderMap::new();
    if let Ok(etag) = HeaderValue::from_str(&record.etag) {
        headers.insert(header::ETAG, etag);
    }
    Ok((StatusCode::OK, headers, Json(record.dto)).into_response())
}

/// Delete an empty logical bucket.
#[utoipa::path(
    delete,
    path = "/v1/buckets/{bucket_id}",
    operation_id = "deleteBucket",
    tag = "buckets",
    params(("bucket_id" = BucketId, Path, description = "Prefixed bucket identifier")),
    security(("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 204, description = "Bucket deleted"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Forbidden", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Not found", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "Bucket is not empty", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn delete_bucket(
    State(state): State<AppState>,
    FlexAuth(ctx): FlexAuth,
    meta: RequestMeta,
    AppPath(bucket_id): AppPath<BucketId>,
) -> Result<StatusCode, ApiError> {
    state
        .buckets
        .delete(&ctx, bucket_id)
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id.clone(), Some(meta.instance.clone())))?;

    let _ = state
        .audit
        .record(AuditEntry {
            project_id: Some(ctx.project_id()),
            actor_type: ctx.actor_type(),
            actor_id: Some(ctx.actor_id()),
            action: "bucket.delete".to_owned(),
            resource_type: "bucket".to_owned(),
            resource_id: Some(bucket_id.as_uuid()),
            request_id: meta.request_id,
            ip: meta.ip,
            user_agent: meta.user_agent,
            diff: None,
        })
        .await;

    Ok(StatusCode::NO_CONTENT)
}
