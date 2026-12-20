//! Admin-only control-plane endpoints (`adminSession` cookie + CSRF on mutating requests).
//! Machine API keys are strictly rejected on all `/v1/admin/*` routes.

use crate::error::ApiError;
use crate::extractors::{
    AdminSessionAuth, AdminSessionCsrfAuth, AppJson, AppQuery, RequestMeta,
};
use crate::state::{AppState, SESSION_COOKIE_NAME};
use api_types::{
    ActorType, AdminLoginRequest, AdminMeResponse, AdminUsageResponse, AuditLogDto, JobDto,
    JobStatus, PageResponse, ProblemDetails,
};
use axum::extract::State;
use axum::http::header::SET_COOKIE;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use axum_extra::extract::CookieJar;
use chrono::Utc;
use file_api_core::{AuditEntry, AuthContext};
use serde::Deserialize;
use std::str::FromStr;
use utoipa::IntoParams;
use uuid::Uuid;

/// Flat query parameters for `GET /v1/admin/audit-logs`.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AuditLogsQuery {
    pub limit: Option<u32>,
    pub cursor: Option<String>,
    pub resource_type: Option<String>,
    pub resource_id: Option<String>,
}

/// Flat query parameters for `GET /v1/admin/jobs`.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct JobsQuery {
    pub status: Option<JobStatus>,
    pub queue: Option<String>,
    pub limit: Option<u32>,
    pub cursor: Option<String>,
}

/// Authenticate with email and password to start an HttpOnly admin session.
#[utoipa::path(
    post,
    path = "/v1/admin/auth/login",
    operation_id = "adminLogin",
    tag = "admin",
    request_body = AdminLoginRequest,
    responses(
        (status = 200, description = "Authenticated admin session", body = AdminMeResponse),
        (status = 400, description = "Malformed request", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Invalid credentials", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "No project membership", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn login(
    State(state): State<AppState>,
    meta: RequestMeta,
    AppJson(req): AppJson<AdminLoginRequest>,
) -> Result<Response, ApiError> {
    let (me, raw_token, expires_at) = state
        .auth
        .login(&req, meta.ip.as_deref(), meta.user_agent.as_deref())
        .await
        .map_err(|err| {
            ApiError::with_context(err, meta.request_id.clone(), Some(meta.instance.clone()))
        })?;

    let max_age_secs = (expires_at - Utc::now()).num_seconds().max(0);
    let cookie_val = format_session_cookie(&raw_token, max_age_secs, state.config.cookie_secure);

    let _ = state
        .audit
        .record(AuditEntry {
            project_id: Some(me.project_id.as_uuid()),
            actor_type: ActorType::User,
            actor_id: Some(me.user_id.as_uuid()),
            action: "admin.login".to_owned(),
            resource_type: "session".to_owned(),
            resource_id: None,
            request_id: meta.request_id.clone(),
            ip: meta.ip.clone(),
            user_agent: meta.user_agent.clone(),
            diff: None,
        })
        .await;

    let mut headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_str(&cookie_val) {
        headers.insert(SET_COOKIE, val);
    }

    Ok((StatusCode::OK, headers, Json(me)).into_response())
}

/// Revoke the active admin session and clear the session cookie.
#[utoipa::path(
    post,
    path = "/v1/admin/auth/logout",
    operation_id = "adminLogout",
    tag = "admin",
    security(("adminSession" = [])),
    responses(
        (status = 204, description = "Logged out"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Invalid CSRF token or API key rejected", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn logout(
    State(state): State<AppState>,
    AdminSessionCsrfAuth(principal): AdminSessionCsrfAuth,
    meta: RequestMeta,
    request_headers: HeaderMap,
) -> Result<Response, ApiError> {
    let jar = CookieJar::from_headers(&request_headers);
    if let Some(cookie) = jar.get(SESSION_COOKIE_NAME) {
        let _ = state.auth.logout(cookie.value()).await;
    }

    let _ = state
        .audit
        .record(AuditEntry {
            project_id: Some(principal.project_id),
            actor_type: ActorType::User,
            actor_id: Some(principal.user_id),
            action: "admin.logout".to_owned(),
            resource_type: "session".to_owned(),
            resource_id: Some(principal.session_id),
            request_id: meta.request_id,
            ip: meta.ip,
            user_agent: meta.user_agent,
            diff: None,
        })
        .await;

    let clear_val = format_session_cookie("", 0, state.config.cookie_secure);

    let mut headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_str(&clear_val) {
        headers.insert(SET_COOKIE, val);
    }

    Ok((StatusCode::NO_CONTENT, headers).into_response())
}

/// Return the currently authenticated admin user, active project, role, and CSRF token.
#[utoipa::path(
    get,
    path = "/v1/admin/me",
    operation_id = "adminMe",
    tag = "admin",
    security(("adminSession" = [])),
    responses(
        (status = 200, description = "Current admin session", body = AdminMeResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "API keys rejected", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn me(
    State(state): State<AppState>,
    AdminSessionAuth(principal): AdminSessionAuth,
) -> Json<AdminMeResponse> {
    Json(state.auth.me(&principal))
}

/// Return project quota utilization, cache statistics, bucket count, and active API key count.
#[utoipa::path(
    get,
    path = "/v1/admin/usage",
    operation_id = "getAdminUsage",
    tag = "admin",
    security(("adminSession" = [])),
    responses(
        (status = 200, description = "Project usage and cache stats", body = AdminUsageResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "API keys rejected", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn usage(
    State(state): State<AppState>,
    AdminSessionAuth(principal): AdminSessionAuth,
    meta: RequestMeta,
) -> Result<Json<AdminUsageResponse>, ApiError> {
    let ctx = AuthContext::AdminSession(principal);
    let data = state.admin.usage(&ctx).await.map_err(|err| {
        ApiError::with_context(err, meta.request_id, Some(meta.instance))
    })?;
    Ok(Json(data))
}

/// List project audit logs using cursor pagination (admin session only).
#[utoipa::path(
    get,
    path = "/v1/admin/audit-logs",
    operation_id = "listAuditLogs",
    tag = "admin",
    params(AuditLogsQuery),
    security(("adminSession" = [])),
    responses(
        (status = 200, description = "Audit log page", body = PageResponse<AuditLogDto>),
        (status = 400, description = "Invalid query", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "API keys rejected", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn list_audit_logs(
    State(state): State<AppState>,
    AdminSessionAuth(principal): AdminSessionAuth,
    meta: RequestMeta,
    AppQuery(query): AppQuery<AuditLogsQuery>,
) -> Result<Json<PageResponse<AuditLogDto>>, ApiError> {
    let resource_id = match query.resource_id.as_deref() {
        Some(raw) if !raw.is_empty() => Some(Uuid::from_str(raw).map_err(|_| {
            ApiError::with_context(
                api_types::AppError::bad_request("resource_id must be a valid UUID"),
                meta.request_id.clone(),
                Some(meta.instance.clone()),
            )
        })?),
        _ => None,
    };

    let ctx = AuthContext::AdminSession(principal);
    let page = state
        .audit
        .list(
            &ctx,
            query.limit,
            query.cursor.as_deref(),
            query.resource_type.as_deref().filter(|s| !s.is_empty()),
            resource_id,
        )
        .await
        .map_err(|err| ApiError::with_context(err, meta.request_id, Some(meta.instance)))?;
    Ok(Json(page))
}

/// List background worker jobs using cursor pagination (admin session only).
#[utoipa::path(
    get,
    path = "/v1/admin/jobs",
    operation_id = "listJobs",
    tag = "admin",
    params(JobsQuery),
    security(("adminSession" = [])),
    responses(
        (status = 200, description = "Background job page", body = PageResponse<JobDto>),
        (status = 400, description = "Invalid query", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "API keys rejected", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn list_jobs(
    State(state): State<AppState>,
    AdminSessionAuth(principal): AdminSessionAuth,
    meta: RequestMeta,
    AppQuery(query): AppQuery<JobsQuery>,
) -> Result<Json<PageResponse<JobDto>>, ApiError> {
    let ctx = AuthContext::AdminSession(principal);
    let page = state
        .admin
        .list_jobs(
            &ctx,
            query.status,
            query.queue.as_deref().filter(|s| !s.is_empty()),
            query.limit,
            query.cursor.as_deref(),
        )
        .await
        .map_err(|err| ApiError::with_context(err, meta.request_id, Some(meta.instance)))?;
    Ok(Json(page))
}

fn format_session_cookie(token: &str, max_age_secs: i64, secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    format!(
        "{SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age_secs}{secure_attr}"
    )
}
