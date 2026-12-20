//! Scoped project API key management endpoints (`/v1/api-keys`, `/v1/api-keys/{key_id}`).

use crate::error::ApiError;
use crate::extractors::{AppJson, AppPath, AppQuery, FlexAuth, OptionalIdempotencyKey, RequestMeta};
use crate::idempotency::{run_idempotent_json, IdempotencyRequest, JsonMutationOutput};
use crate::state::AppState;
use api_types::{
    ApiKeyDto, ApiKeyId, AppError, CreateApiKeyRequest, CreateApiKeyResponse, PageResponse,
    PatchApiKeyRequest, ProblemDetails,
};
use axum::body::Bytes;
use axum::extract::State;
use axum::response::Response;
use axum::Json;
use file_api_core::AuditEntry;
use http::StatusCode;
use serde::Deserialize;
use utoipa::IntoParams;

/// Flat query parameters for `GET /v1/api-keys`.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ListApiKeysQuery {
    pub limit: Option<u32>,
    pub cursor: Option<String>,
}

/// List project API keys (never returns secret hashes or plaintext secrets).
#[utoipa::path(
    get,
    path = "/v1/api-keys",
    operation_id = "listApiKeys",
    tag = "api-keys",
    params(ListApiKeysQuery),
    security(("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 200, description = "Paginated API keys", body = PageResponse<ApiKeyDto>),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Forbidden", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn list_api_keys(
    State(state): State<AppState>,
    FlexAuth(ctx): FlexAuth,
    meta: RequestMeta,
    AppQuery(query): AppQuery<ListApiKeysQuery>,
) -> Result<Json<PageResponse<ApiKeyDto>>, ApiError> {
    let page = state
        .api_keys
        .list(&ctx, query.limit, query.cursor.as_deref())
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id, Some(meta.instance)))?;
    Ok(Json(page))
}

/// Create a scoped API key. Plaintext `secret` is returned once in this response.
#[utoipa::path(
    post,
    path = "/v1/api-keys",
    operation_id = "createApiKey",
    tag = "api-keys",
    request_body = CreateApiKeyRequest,
    security(("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 201, description = "Created API key with one-time plaintext secret", body = CreateApiKeyResponse),
        (status = 400, description = "Invalid input", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Forbidden", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "Idempotency key in progress", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "Idempotency payload mismatch", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn create_api_key(
    State(state): State<AppState>,
    FlexAuth(ctx): FlexAuth,
    meta: RequestMeta,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    raw_body: Bytes,
) -> Result<Response, ApiError> {
    let req: CreateApiKeyRequest = serde_json::from_slice(&raw_body).map_err(|err| {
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
            path_template: "/v1/api-keys",
            key: idem_key.as_deref(),
            raw_body: &raw_body,
        },
        || async {
            let created = state.api_keys.create(&ctx, req).await?;
            // Audit log records metadata ONLY — never the plaintext secret.
            let _ = state
                .audit
                .record(AuditEntry {
                    project_id: Some(ctx.project_id()),
                    actor_type: ctx.actor_type(),
                    actor_id: Some(ctx.actor_id()),
                    action: "api_key.create".to_owned(),
                    resource_type: "api_key".to_owned(),
                    resource_id: Some(created.api_key.id.as_uuid()),
                    request_id: meta.request_id.clone(),
                    ip: meta.ip.clone(),
                    user_agent: meta.user_agent.clone(),
                    diff: Some(serde_json::json!({
                        "name": created.api_key.name,
                        "prefix": created.api_key.prefix,
                        "environment": created.api_key.environment,
                        "scopes": created.api_key.scopes,
                    })),
                })
                .await;

            let body = serde_json::to_value(&created)
                .map_err(|e| AppError::internal(format!("serialize api key: {e}")))?;
            Ok(JsonMutationOutput::new(StatusCode::CREATED, body))
        },
    )
    .await
}

/// Fetch metadata for a single API key.
#[utoipa::path(
    get,
    path = "/v1/api-keys/{key_id}",
    operation_id = "getApiKey",
    tag = "api-keys",
    params(("key_id" = ApiKeyId, Path, description = "Prefixed API key identifier")),
    security(("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 200, description = "API key metadata", body = ApiKeyDto),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Forbidden", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Not found", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn get_api_key(
    State(state): State<AppState>,
    FlexAuth(ctx): FlexAuth,
    meta: RequestMeta,
    AppPath(key_id): AppPath<ApiKeyId>,
) -> Result<Json<ApiKeyDto>, ApiError> {
    let dto = state
        .api_keys
        .get(&ctx, key_id)
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id, Some(meta.instance)))?;
    Ok(Json(dto))
}

/// Update mutable API key attributes (`name`, `scopes`, `allowed_bucket_ids`, `allowed_prefixes`, `expires_at`).
#[utoipa::path(
    patch,
    path = "/v1/api-keys/{key_id}",
    operation_id = "patchApiKey",
    tag = "api-keys",
    params(("key_id" = ApiKeyId, Path, description = "Prefixed API key identifier")),
    request_body = PatchApiKeyRequest,
    security(("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 200, description = "Updated API key metadata", body = ApiKeyDto),
        (status = 400, description = "Invalid input", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Forbidden", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Not found", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn patch_api_key(
    State(state): State<AppState>,
    FlexAuth(ctx): FlexAuth,
    meta: RequestMeta,
    AppPath(key_id): AppPath<ApiKeyId>,
    AppJson(req): AppJson<PatchApiKeyRequest>,
) -> Result<Json<ApiKeyDto>, ApiError> {
    let dto = state
        .api_keys
        .patch(&ctx, key_id, req)
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id.clone(), Some(meta.instance.clone())))?;

    let _ = state
        .audit
        .record(AuditEntry {
            project_id: Some(ctx.project_id()),
            actor_type: ctx.actor_type(),
            actor_id: Some(ctx.actor_id()),
            action: "api_key.update".to_owned(),
            resource_type: "api_key".to_owned(),
            resource_id: Some(dto.id.as_uuid()),
            request_id: meta.request_id,
            ip: meta.ip,
            user_agent: meta.user_agent,
            diff: Some(serde_json::json!({ "name": dto.name, "scopes": dto.scopes })),
        })
        .await;

    Ok(Json(dto))
}

/// Revoke an API key immediately (idempotent).
#[utoipa::path(
    delete,
    path = "/v1/api-keys/{key_id}",
    operation_id = "revokeApiKey",
    tag = "api-keys",
    params(("key_id" = ApiKeyId, Path, description = "Prefixed API key identifier")),
    security(("apiKeyAuth" = []), ("adminSession" = [])),
    responses(
        (status = 204, description = "API key revoked"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Forbidden", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Not found", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn revoke_api_key(
    State(state): State<AppState>,
    FlexAuth(ctx): FlexAuth,
    meta: RequestMeta,
    AppPath(key_id): AppPath<ApiKeyId>,
) -> Result<StatusCode, ApiError> {
    let dto = state
        .api_keys
        .revoke(&ctx, key_id)
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id.clone(), Some(meta.instance.clone())))?;

    let _ = state
        .audit
        .record(AuditEntry {
            project_id: Some(ctx.project_id()),
            actor_type: ctx.actor_type(),
            actor_id: Some(ctx.actor_id()),
            action: "api_key.revoke".to_owned(),
            resource_type: "api_key".to_owned(),
            resource_id: Some(dto.id.as_uuid()),
            request_id: meta.request_id,
            ip: meta.ip,
            user_agent: meta.user_agent,
            diff: Some(serde_json::json!({ "prefix": dto.prefix })),
        })
        .await;

    Ok(StatusCode::NO_CONTENT)
}
