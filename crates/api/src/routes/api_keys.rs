//! User-owned API key management endpoints (`/v1/api-keys`, `/v1/api-keys/{key_id}`).
//! Accessible to both `admin` and `member` sessions; each caller can manage only their own keys.

use crate::error::ApiError;
use crate::extractors::{
    AppPath, AppQuery, OptionalIdempotencyKey, RequestMeta, SessionAuth, SessionCsrfAuth,
};
use crate::idempotency::{run_idempotent_json, IdempotencyRequest, JsonMutationOutput};
use crate::state::AppState;
use api_types::{
    ActorType, ApiKeyDto, ApiKeyId, AppError, AuditOutcome, CreateApiKeyRequest,
    CreateApiKeyResponse, PageResponse, ProblemDetails,
};
use axum::body::Bytes;
use axum::extract::State;
use axum::response::Response;
use axum::Json;
use file_api_core::{AuditEntry, AuthContext};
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

/// List the authenticated user's own API keys.
#[utoipa::path(
    get,
    path = "/v1/api-keys",
    operation_id = "listApiKeys",
    tag = "api-keys",
    params(ListApiKeysQuery),
    security(("adminSession" = [])),
    responses(
        (status = 200, description = "Paginated user API keys", body = PageResponse<ApiKeyDto>),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Session required", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn list_api_keys(
    State(state): State<AppState>,
    SessionAuth(principal): SessionAuth,
    meta: RequestMeta,
    AppQuery(query): AppQuery<ListApiKeysQuery>,
) -> Result<Json<PageResponse<ApiKeyDto>>, ApiError> {
    let ctx = AuthContext::Session(principal);
    let page = state
        .api_keys
        .list(&ctx, query.limit, query.cursor.as_deref())
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id, Some(meta.instance)))?;
    Ok(Json(page))
}

/// Create a scoped API key owned by the authenticated user.
/// Effective permission is always intersected with the owning user's permissions.
#[utoipa::path(
    post,
    path = "/v1/api-keys",
    operation_id = "createApiKey",
    tag = "api-keys",
    request_body = CreateApiKeyRequest,
    security(("adminSession" = [])),
    responses(
        (status = 201, description = "Created API key with one-time plaintext secret", body = CreateApiKeyResponse),
        (status = 400, description = "Invalid input", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Session required or invalid CSRF token", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 409, description = "Idempotency key in progress", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 422, description = "Idempotency payload mismatch", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn create_api_key(
    State(state): State<AppState>,
    SessionCsrfAuth(principal): SessionCsrfAuth,
    meta: RequestMeta,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    raw_body: Bytes,
) -> Result<Response, ApiError> {
    let actor_user_id = principal.user_id;
    let ctx = AuthContext::Session(principal);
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
            let _ = state
                .audit
                .record(AuditEntry {
                    actor_type: ActorType::User,
                    actor_id: Some(actor_user_id),
                    action: "api_key.create".to_owned(),
                    resource_type: "api_key".to_owned(),
                    resource_id: Some(created.api_key.id.as_uuid()),
                    resource_path: None,
                    outcome: AuditOutcome::Success,
                    metadata: Some(serde_json::json!({
                        "name": created.api_key.name,
                        "prefix": created.api_key.prefix,
                        "environment": created.api_key.environment,
                        "permission": created.api_key.permission,
                        "allowed_prefixes": created.api_key.allowed_prefixes,
                    })),
                    request_id: meta.request_id.clone(),
                    ip: meta.ip.clone(),
                    user_agent: meta.user_agent.clone(),
                })
                .await;

            let body = serde_json::to_value(&created)
                .map_err(|e| AppError::internal(format!("serialize api key: {e}")))?;
            Ok(JsonMutationOutput::new(StatusCode::CREATED, body))
        },
    )
    .await
}

/// Revoke one of the authenticated user's own API keys (idempotent).
#[utoipa::path(
    delete,
    path = "/v1/api-keys/{key_id}",
    operation_id = "revokeApiKey",
    tag = "api-keys",
    params(("key_id" = ApiKeyId, Path, description = "Prefixed API key identifier")),
    security(("adminSession" = [])),
    responses(
        (status = 204, description = "API key revoked"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Session required or invalid CSRF token", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "API key not found", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn revoke_api_key(
    State(state): State<AppState>,
    SessionCsrfAuth(principal): SessionCsrfAuth,
    meta: RequestMeta,
    AppPath(key_id): AppPath<ApiKeyId>,
) -> Result<StatusCode, ApiError> {
    let actor_user_id = principal.user_id;
    let ctx = AuthContext::Session(principal);
    let dto = state
        .api_keys
        .revoke(&ctx, key_id)
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id.clone(), Some(meta.instance.clone())))?;

    let _ = state
        .audit
        .record(AuditEntry {
            actor_type: ActorType::User,
            actor_id: Some(actor_user_id),
            action: "api_key.revoke".to_owned(),
            resource_type: "api_key".to_owned(),
            resource_id: Some(dto.id.as_uuid()),
            resource_path: None,
            outcome: AuditOutcome::Success,
            metadata: Some(serde_json::json!({ "prefix": dto.prefix })),
            request_id: meta.request_id,
            ip: meta.ip,
            user_agent: meta.user_agent,
        })
        .await;

    Ok(StatusCode::NO_CONTENT)
}
