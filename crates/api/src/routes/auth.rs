//! OIDC-only authentication and session endpoints (`/v1/auth/*`) for both `admin` and `member`.

use crate::error::ApiError;
use crate::extractors::{AppQuery, RequestMeta, SessionAuth, SessionCsrfAuth};
use crate::state::{AppState, OIDC_BIND_COOKIE_NAME, SESSION_COOKIE_NAME};
use api_types::{
    ActorType, AppError, AuditOutcome, AuthMeResponse, LogoutResponse, NetworkZone,
    OidcConfigResponse, ProblemDetails,
};
use axum::extract::State;
use axum::http::header::{LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use axum_extra::extract::CookieJar;
use chrono::Utc;
use file_api_core::AuditEntry;
use serde::Deserialize;
use utoipa::IntoParams;

/// Flat query parameters for `GET /v1/auth/oidc/start`.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct OidcStartQuery {
    pub redirect: Option<String>,
}

/// Flat query parameters for `GET /v1/auth/oidc/callback`.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct OidcCallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
}

/// Return public OIDC login configuration (enabled flag, provider name, authorize URL).
#[utoipa::path(
    get,
    path = "/v1/auth/oidc/config",
    operation_id = "authOidcConfig",
    tag = "auth",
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
    path = "/v1/auth/oidc/start",
    operation_id = "authOidcStart",
    tag = "auth",
    params(OidcStartQuery),
    responses(
        (status = 302, description = "Redirect to OIDC identity provider"),
        (status = 502, description = "Upstream IdP discovery error", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 503, description = "OIDC not configured", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn oidc_start(
    State(state): State<AppState>,
    zone_ext: Option<Extension<NetworkZone>>,
    meta: RequestMeta,
    AppQuery(query): AppQuery<OidcStartQuery>,
) -> Result<Response, ApiError> {
    let zone = zone_ext
        .map(|Extension(z)| z)
        .unwrap_or(NetworkZone::External);
    let started = state
        .oidc
        .start_login(query.redirect.as_deref(), zone)
        .await
        .map_err(|err| ApiError::with_context(err, meta.request_id, Some(meta.instance)))?;

    let mut headers = HeaderMap::new();
    let bind_cookie = format_oidc_bind_cookie(
        &started.browser_binding,
        started.max_age_secs,
        state.config.cookie_secure_for_zone(zone),
    );
    if let Ok(val) = HeaderValue::from_str(&bind_cookie) {
        headers.append(SET_COOKIE, val);
    }
    if let Ok(loc) = HeaderValue::from_str(&started.authorization_url) {
        headers.insert(LOCATION, loc);
    }

    Ok((StatusCode::FOUND, headers).into_response())
}

/// Complete the OIDC callback, issue an HttpOnly session cookie, and redirect back to the UI.
#[utoipa::path(
    get,
    path = "/v1/auth/oidc/callback",
    operation_id = "authOidcCallback",
    tag = "auth",
    params(OidcCallbackQuery),
    responses(
        (status = 302, description = "Redirect back to UI (success or ?error=<code>)")
    )
)]
pub async fn oidc_callback(
    State(state): State<AppState>,
    zone_ext: Option<Extension<NetworkZone>>,
    meta: RequestMeta,
    request_headers: HeaderMap,
    AppQuery(query): AppQuery<OidcCallbackQuery>,
) -> Response {
    let zone = zone_ext
        .map(|Extension(z)| z)
        .unwrap_or(NetworkZone::External);
    let cookie_secure = state.config.cookie_secure_for_zone(zone);
    let clear_bind = format_oidc_bind_cookie("", 0, cookie_secure);
    let admin_base = state.config.admin_base_url(zone).trim_end_matches('/');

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
            zone,
            meta.ip.as_deref(),
            meta.user_agent.as_deref(),
        )
        .await
    {
        Ok(res) => {
            let max_age_secs = (res.expires_at - Utc::now()).num_seconds().max(0);
            let session_cookie =
                format_session_cookie(&res.session_token, max_age_secs, cookie_secure);

            let _ = state
                .audit
                .record(AuditEntry {
                    actor_type: ActorType::User,
                    actor_id: Some(res.me.user_id.as_uuid()),
                    action: "auth.login".to_owned(),
                    resource_type: "session".to_owned(),
                    resource_id: None,
                    resource_path: Some(res.me.home_path.clone()),
                    outcome: AuditOutcome::Success,
                    metadata: Some(serde_json::json!({
                        "method": "oidc",
                        "issuer": res.issuer,
                        "subject": res.subject,
                        "role": res.me.role,
                    })),
                    request_id: meta.request_id,
                    ip: meta.ip,
                    user_agent: meta.user_agent,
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
                            actor_type: ActorType::System,
                            actor_id: None,
                            action: "auth.login_denied".to_owned(),
                            resource_type: "session".to_owned(),
                            resource_id: None,
                            resource_path: None,
                            outcome: AuditOutcome::Denied,
                            metadata: Some(serde_json::json!({
                                "method": "oidc",
                                "reason": err.error_code(),
                            })),
                            request_id: meta.request_id,
                            ip: meta.ip,
                            user_agent: meta.user_agent,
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

/// Revoke the active session, clear the session cookie, and optionally return the IdP end-session URL.
#[utoipa::path(
    post,
    path = "/v1/auth/logout",
    operation_id = "authLogout",
    tag = "auth",
    security(("adminSession" = [])),
    responses(
        (status = 200, description = "Logged out", body = LogoutResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Invalid CSRF token or API key rejected", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn logout(
    State(state): State<AppState>,
    zone_ext: Option<Extension<NetworkZone>>,
    SessionCsrfAuth(principal): SessionCsrfAuth,
    meta: RequestMeta,
    request_headers: HeaderMap,
) -> Result<Response, ApiError> {
    let zone = zone_ext
        .map(|Extension(z)| z)
        .unwrap_or(NetworkZone::External);
    let jar = CookieJar::from_headers(&request_headers);
    if let Some(cookie) = jar.get(SESSION_COOKIE_NAME) {
        let _ = state.auth.logout(cookie.value()).await;
    }

    let _ = state
        .audit
        .record(AuditEntry {
            actor_type: ActorType::User,
            actor_id: Some(principal.user_id),
            action: "auth.logout".to_owned(),
            resource_type: "session".to_owned(),
            resource_id: Some(principal.session_id),
            resource_path: None,
            outcome: AuditOutcome::Success,
            metadata: None,
            request_id: meta.request_id,
            ip: meta.ip,
            user_agent: meta.user_agent,
        })
        .await;

    let post_logout = format!(
        "{}/login",
        state.config.admin_base_url(zone).trim_end_matches('/')
    );
    let end_session_url = state.oidc.end_session_url(&post_logout).await;
    let clear_val = format_session_cookie("", 0, state.config.cookie_secure_for_zone(zone));

    let mut headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_str(&clear_val) {
        headers.insert(SET_COOKIE, val);
    }

    Ok((StatusCode::OK, headers, Json(LogoutResponse { end_session_url })).into_response())
}

/// Return the currently authenticated user's profile, handle, home path, quota usage, and CSRF token.
#[utoipa::path(
    get,
    path = "/v1/auth/me",
    operation_id = "authMe",
    tag = "auth",
    security(("adminSession" = [])),
    responses(
        (status = 200, description = "Current authenticated session", body = AuthMeResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "API keys rejected", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn me(
    State(state): State<AppState>,
    zone_ext: Option<Extension<NetworkZone>>,
    SessionAuth(principal): SessionAuth,
) -> Json<AuthMeResponse> {
    let zone = zone_ext
        .map(|Extension(z)| z)
        .unwrap_or(NetworkZone::External);
    Json(state.auth.me(&principal, zone))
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
        "{OIDC_BIND_COOKIE_NAME}={token}; HttpOnly; SameSite=Lax; Path=/v1/auth/oidc; Max-Age={max_age_secs}{secure_attr}"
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
