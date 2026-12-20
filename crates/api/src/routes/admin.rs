//! Admin-only control-plane endpoints (OIDC-only login -> `adminSession` cookie + CSRF).
//! Machine API keys are strictly rejected on all `/v1/admin/*` routes.

use crate::error::ApiError;
use crate::extractors::{AdminSessionAuth, AdminSessionCsrfAuth, AppQuery, RequestMeta};
use crate::state::{AppState, OIDC_BIND_COOKIE_NAME, SESSION_COOKIE_NAME};
use api_types::{
    ActorType, AdminLogoutResponse, AdminMeResponse, AdminUsageResponse, AppError, AuditLogDto,
    JobDto, JobStatus, OidcConfigResponse, PageResponse, ProblemDetails,
};
use axum::extract::State;
use axum::http::header::{LOCATION, SET_COOKIE};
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

/// Flat query parameters for `GET /v1/admin/auth/oidc/start`.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct OidcStartQuery {
    pub redirect: Option<String>,
}

/// Flat query parameters for `GET /v1/admin/auth/oidc/callback`.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct OidcCallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
}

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

/// Return public OIDC login button metadata (whether enabled, provider name, authorize URL).
#[utoipa::path(
    get,
    path = "/v1/admin/auth/oidc/config",
    operation_id = "adminOidcConfig",
    tag = "admin",
    responses(
        (status = 200, description = "OIDC login configuration", body = OidcConfigResponse)
    )
)]
pub async fn oidc_config(State(state): State<AppState>) -> Json<OidcConfigResponse> {
    Json(state.oidc.config_response())
}

/// Begin OIDC Authorization Code + PKCE (`S256`) login and redirect the browser to the IdP.
#[utoipa::path(
    get,
    path = "/v1/admin/auth/oidc/start",
    operation_id = "adminOidcStart",
    tag = "admin",
    params(OidcStartQuery),
    responses(
        (status = 302, description = "Redirect to OIDC identity provider"),
        (status = 502, description = "Upstream IdP discovery error", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "OIDC not configured", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn oidc_start(
    State(state): State<AppState>,
    meta: RequestMeta,
    AppQuery(query): AppQuery<OidcStartQuery>,
) -> Result<Response, ApiError> {
    let started = state
        .oidc
        .start_login(query.redirect.as_deref())
        .await
        .map_err(|err| ApiError::with_context(err, meta.request_id, Some(meta.instance)))?;

    let mut headers = HeaderMap::new();
    let bind_cookie = format_oidc_bind_cookie(
        &started.browser_binding,
        started.max_age_secs,
        state.config.cookie_secure,
    );
    if let Ok(val) = HeaderValue::from_str(&bind_cookie) {
        headers.append(SET_COOKIE, val);
    }
    if let Ok(loc) = HeaderValue::from_str(&started.authorization_url) {
        headers.insert(LOCATION, loc);
    }

    Ok((StatusCode::FOUND, headers).into_response())
}

/// Complete the OIDC Authorization Code callback, issue an HttpOnly session cookie, and redirect back to Admin UI.
#[utoipa::path(
    get,
    path = "/v1/admin/auth/oidc/callback",
    operation_id = "adminOidcCallback",
    tag = "admin",
    params(OidcCallbackQuery),
    responses(
        (status = 302, description = "Redirect back to Admin UI (success or ?error=<code>)")
    )
)]
pub async fn oidc_callback(
    State(state): State<AppState>,
    meta: RequestMeta,
    request_headers: HeaderMap,
    AppQuery(query): AppQuery<OidcCallbackQuery>,
) -> Response {
    let clear_bind = format_oidc_bind_cookie("", 0, state.config.cookie_secure);
    let admin_base = state.config.public_admin_base_url.trim_end_matches('/');

    if let Some(idp_error) = query.error.as_deref().filter(|s| !s.is_empty()) {
        tracing::warn!(idp_error, "OIDC IdP returned error on callback");
        return redirect_with_cookies(
            &format!("{admin_base}/login?error=idp_error"),
            &[clear_bind],
        );
    }

    let jar = CookieJar::from_headers(&request_headers);
    let browser_binding = jar.get(OIDC_BIND_COOKIE_NAME).map(|c| c.value().to_owned());

    let code = query.code.as_deref().unwrap_or("");
    let state_param = query.state.as_deref().unwrap_or("");

    match state
        .oidc
        .complete_callback(
            code,
            state_param,
            browser_binding.as_deref(),
            meta.ip.as_deref(),
            meta.user_agent.as_deref(),
        )
        .await
    {
        Ok(res) => {
            let max_age_secs = (res.expires_at - Utc::now()).num_seconds().max(0);
            let session_cookie =
                format_session_cookie(&res.session_token, max_age_secs, state.config.cookie_secure);

            let _ = state
                .audit
                .record(AuditEntry {
                    project_id: Some(res.me.project_id.as_uuid()),
                    actor_type: ActorType::User,
                    actor_id: Some(res.me.user_id.as_uuid()),
                    action: "admin.login".to_owned(),
                    resource_type: "session".to_owned(),
                    resource_id: None,
                    request_id: meta.request_id,
                    ip: meta.ip,
                    user_agent: meta.user_agent,
                    diff: Some(serde_json::json!({
                        "method": "oidc",
                        "issuer": res.issuer,
                        "subject": res.subject,
                    })),
                })
                .await;

            redirect_with_cookies(
                &format!("{admin_base}{}", res.redirect_to),
                &[clear_bind, session_cookie],
            )
        }
        Err(err) => {
            let error_code = match &err {
                AppError::Forbidden { .. } => {
                    let _ = state
                        .audit
                        .record(AuditEntry {
                            project_id: None,
                            actor_type: ActorType::System,
                            actor_id: None,
                            action: "admin.login_denied".to_owned(),
                            resource_type: "session".to_owned(),
                            resource_id: None,
                            request_id: meta.request_id,
                            ip: meta.ip,
                            user_agent: meta.user_agent,
                            diff: Some(serde_json::json!({
                                "method": "oidc",
                                "reason": err.error_code(),
                            })),
                        })
                        .await;
                    "access_denied"
                }
                AppError::Unauthorized { message }
                    if message.contains("invalid_oidc_state")
                        || message.contains("invalid_oidc_binding") =>
                {
                    "invalid_state"
                }
                _ => "auth_failed",
            };
            tracing::warn!(error_code, error = %err, "OIDC callback failed");
            redirect_with_cookies(
                &format!("{admin_base}/login?error={error_code}"),
                &[clear_bind],
            )
        }
    }
}

/// Revoke the active admin session, clear the session cookie, and optionally return the IdP end-session URL.
#[utoipa::path(
    post,
    path = "/v1/admin/auth/logout",
    operation_id = "adminLogout",
    tag = "admin",
    security(("adminSession" = [])),
    responses(
        (status = 200, description = "Logged out", body = AdminLogoutResponse),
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

    let post_logout = format!(
        "{}/login",
        state.config.public_admin_base_url.trim_end_matches('/')
    );
    let end_session_url = state.oidc.end_session_url(&post_logout).await;
    let clear_val = format_session_cookie("", 0, state.config.cookie_secure);

    let mut headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_str(&clear_val) {
        headers.insert(SET_COOKIE, val);
    }

    Ok((StatusCode::OK, headers, Json(AdminLogoutResponse { end_session_url })).into_response())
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
                AppError::bad_request("resource_id must be a valid UUID"),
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

fn format_oidc_bind_cookie(token: &str, max_age_secs: i64, secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    format!(
        "{OIDC_BIND_COOKIE_NAME}={token}; HttpOnly; SameSite=Lax; Path=/v1/admin/auth/oidc; Max-Age={max_age_secs}{secure_attr}"
    )
}

fn redirect_with_cookies(location: &str, cookies: &[String]) -> Response {
    let mut headers = HeaderMap::new();
    for cookie in cookies {
        if let Ok(val) = HeaderValue::from_str(cookie) {
            headers.append(SET_COOKIE, val);
        }
    }
    if let Ok(loc) = HeaderValue::from_str(location) {
        headers.insert(LOCATION, loc);
    }
    (StatusCode::FOUND, headers).into_response()
}
