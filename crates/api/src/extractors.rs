//! Typed Axum extractors enforcing strict auth separation, CSRF checks, and RFC 9457 rejections.

use crate::error::ApiError;
use crate::middleware::RequestIdExt;
use crate::state::{AppState, CSRF_HEADER_NAME, IDEMPOTENCY_KEY_HEADER, SESSION_COOKIE_NAME};
use api_types::{AppError, NetworkZone};
use axum::extract::rejection::{JsonRejection, PathRejection, QueryRejection};
use axum::extract::{FromRequest, FromRequestParts, Path, Query, Request};
use axum::Json;
use axum_extra::extract::CookieJar;
use file_api_core::{AuthContext, SessionPrincipal};
use http::header::AUTHORIZATION;
use http::request::Parts;
use http::Method;
use serde::de::DeserializeOwned;

/// Request correlation and client metadata extracted from headers/extensions.
#[derive(Debug, Clone)]
pub struct RequestMeta {
    pub request_id: Option<String>,
    pub instance: String,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
}

impl<S> FromRequestParts<S> for RequestMeta
where
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(extract_request_meta(parts))
    }
}

#[must_use]
pub fn extract_request_meta(parts: &Parts) -> RequestMeta {
    let request_id = parts.extensions.get::<RequestIdExt>().map(|r| r.0.clone());
    let instance = parts.uri.path().to_owned();
    let ip = parts
        .headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| {
            parts
                .headers
                .get("x-real-ip")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
        });
    let user_agent = parts
        .headers
        .get(http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);

    RequestMeta {
        request_id,
        instance,
        ip,
        user_agent,
    }
}

/// Optional `Idempotency-Key` header extractor.
#[derive(Debug, Clone)]
pub struct OptionalIdempotencyKey(pub Option<String>);

impl<S> FromRequestParts<S> for OptionalIdempotencyKey
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let meta = extract_request_meta(parts);
        let Some(raw) = parts.headers.get(IDEMPOTENCY_KEY_HEADER) else {
            return Ok(Self(None));
        };
        let value = raw
            .to_str()
            .map_err(|_| {
                ApiError::with_context(
                    AppError::bad_request("Idempotency-Key header must be valid ASCII/UTF-8"),
                    meta.request_id.clone(),
                    Some(meta.instance.clone()),
                )
            })?
            .trim();
        if value.is_empty() || value.len() > 255 {
            return Err(ApiError::with_context(
                AppError::bad_request("Idempotency-Key must be between 1 and 255 characters"),
                meta.request_id,
                Some(meta.instance),
            ));
        }
        Ok(Self(Some(value.to_owned())))
    }
}

/// Authenticated human session (`admin` or `member`). Rejects API keys.
#[derive(Debug, Clone)]
pub struct SessionAuth(pub SessionPrincipal);

impl FromRequestParts<AppState> for SessionAuth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let meta = extract_request_meta(parts);
        if parts.headers.get(AUTHORIZATION).is_some() {
            return Err(ApiError::with_context(
                AppError::Forbidden {
                    code: "session_required",
                    message: "API keys are not permitted to access this endpoint".to_owned(),
                },
                meta.request_id,
                Some(meta.instance),
            ));
        }
        let principal = load_session_from_cookie(parts, state, &meta).await?;
        Ok(Self(principal))
    }
}

/// Authenticated human session + constant-time `X-CSRF-Token` check.
#[derive(Debug, Clone)]
pub struct SessionCsrfAuth(pub SessionPrincipal);

impl FromRequestParts<AppState> for SessionCsrfAuth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let meta = extract_request_meta(parts);
        let SessionAuth(principal) = SessionAuth::from_request_parts(parts, state).await?;
        verify_csrf_header(parts, state, &principal, &meta)?;
        Ok(Self(principal))
    }
}

/// Strict Admin Session extractor (`Role::Admin` only) for read-only `/v1/admin/*` endpoints.
/// Unconditionally rejects Bearer API keys with `403 admin_session_required` and members with `403 insufficient_role`.
#[derive(Debug, Clone)]
pub struct AdminSessionAuth(pub SessionPrincipal);

impl FromRequestParts<AppState> for AdminSessionAuth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let meta = extract_request_meta(parts);
        if parts.headers.get(AUTHORIZATION).is_some() {
            return Err(ApiError::with_context(
                AppError::Forbidden {
                    code: "admin_session_required",
                    message: "API keys are not permitted to access admin endpoints".to_owned(),
                },
                meta.request_id,
                Some(meta.instance),
            ));
        }
        let principal = load_session_from_cookie(parts, state, &meta).await?;
        if !principal.role.is_admin() {
            return Err(ApiError::with_context(
                AppError::Forbidden {
                    code: "insufficient_role",
                    message: "admin role required".to_owned(),
                },
                meta.request_id,
                Some(meta.instance),
            ));
        }
        Ok(Self(principal))
    }
}

/// Strict Admin Session + constant-time `X-CSRF-Token` extractor for mutating `/v1/admin/*` routes.
#[derive(Debug, Clone)]
pub struct AdminSessionCsrfAuth(pub SessionPrincipal);

impl FromRequestParts<AppState> for AdminSessionCsrfAuth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let meta = extract_request_meta(parts);
        let AdminSessionAuth(principal) = AdminSessionAuth::from_request_parts(parts, state).await?;
        verify_csrf_header(parts, state, &principal, &meta)?;
        Ok(Self(principal))
    }
}

/// VFS extractor accepting either:
/// - `Authorization: Bearer fapi_...` (machine API key, no CSRF needed), OR
/// - `file_api_session` cookie (human session; requires `X-CSRF-Token` on mutating methods).
#[derive(Debug, Clone)]
pub struct FlexAuth(pub AuthContext);

impl FromRequestParts<AppState> for FlexAuth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let meta = extract_request_meta(parts);

        if let Some(auth_val) = parts.headers.get(AUTHORIZATION) {
            let principal = authenticate_bearer_header(auth_val, state, &meta).await?;
            return Ok(Self(AuthContext::ApiKey(principal)));
        }

        let principal = load_session_from_cookie(parts, state, &meta).await?;
        if is_mutating_method(&parts.method) {
            verify_csrf_header(parts, state, &principal, &meta)?;
        }

        Ok(Self(AuthContext::Session(principal)))
    }
}

/// Fail-closed VFS extractor for read/download-url routes:
/// - If `Authorization` header is present, authenticates as an API key (`401` on failure; never falls back).
/// - Else if `file_api_session` cookie is present, authenticates as a session (`401` on failure;
///   verifies `X-CSRF-Token` on mutating methods; never falls back).
/// - Else returns `AuthContext::Anonymous { zone }` using the listener's `NetworkZone` extension
///   (defaulting to `NetworkZone::External`).
#[derive(Debug, Clone)]
pub struct OptionalFlexAuth(pub AuthContext);

impl FromRequestParts<AppState> for OptionalFlexAuth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let meta = extract_request_meta(parts);

        if let Some(auth_val) = parts.headers.get(AUTHORIZATION) {
            let principal = authenticate_bearer_header(auth_val, state, &meta).await?;
            return Ok(Self(AuthContext::ApiKey(principal)));
        }

        let jar = CookieJar::from_headers(&parts.headers);
        if let Some(cookie) = jar.get(SESSION_COOKIE_NAME) {
            let token = cookie.value().to_owned();
            let principal = state
                .auth
                .authenticate_session(&token)
                .await
                .map_err(|err| {
                    ApiError::with_context(err, meta.request_id.clone(), Some(meta.instance.clone()))
                })?;
            if is_mutating_method(&parts.method) {
                verify_csrf_header(parts, state, &principal, &meta)?;
            }
            return Ok(Self(AuthContext::Session(principal)));
        }

        let zone = parts
            .extensions
            .get::<NetworkZone>()
            .copied()
            .unwrap_or(NetworkZone::External);
        Ok(Self(AuthContext::Anonymous { zone }))
    }
}

async fn authenticate_bearer_header(
    auth_val: &http::HeaderValue,
    state: &AppState,
    meta: &RequestMeta,
) -> Result<file_api_core::ApiKeyPrincipal, ApiError> {
    let raw = auth_val.to_str().map_err(|_| {
        ApiError::with_context(
            AppError::unauthorized("invalid Authorization header"),
            meta.request_id.clone(),
            Some(meta.instance.clone()),
        )
    })?;
    let token = raw.strip_prefix("Bearer ").map(str::trim).ok_or_else(|| {
        ApiError::with_context(
            AppError::unauthorized("expected 'Authorization: Bearer <api_key>'"),
            meta.request_id.clone(),
            Some(meta.instance.clone()),
        )
    })?;
    state
        .auth
        .authenticate_api_key(token)
        .await
        .map_err(|err| ApiError::with_context(err, meta.request_id.clone(), Some(meta.instance.clone())))
}

async fn load_session_from_cookie(
    parts: &Parts,
    state: &AppState,
    meta: &RequestMeta,
) -> Result<SessionPrincipal, ApiError> {
    let jar = CookieJar::from_headers(&parts.headers);
    let token = jar
        .get(SESSION_COOKIE_NAME)
        .map(|c| c.value().to_owned())
        .ok_or_else(|| {
            ApiError::with_context(
                AppError::unauthorized("authentication required"),
                meta.request_id.clone(),
                Some(meta.instance.clone()),
            )
        })?;
    state
        .auth
        .authenticate_session(&token)
        .await
        .map_err(|err| ApiError::with_context(err, meta.request_id.clone(), Some(meta.instance.clone())))
}

fn verify_csrf_header(
    parts: &Parts,
    state: &AppState,
    principal: &SessionPrincipal,
    meta: &RequestMeta,
) -> Result<(), ApiError> {
    let csrf = parts
        .headers
        .get(CSRF_HEADER_NAME)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    state
        .auth
        .verify_csrf(principal, csrf)
        .map_err(|err| ApiError::with_context(err, meta.request_id.clone(), Some(meta.instance.clone())))
}

fn is_mutating_method(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

/// JSON body extractor returning RFC 9457 `application/problem+json` on syntax/schema errors.
pub struct AppJson<T>(pub T);

impl<S, T> FromRequest<S> for AppJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let request_id = req.extensions().get::<RequestIdExt>().map(|r| r.0.clone());
        let instance = req.uri().path().to_owned();
        Json::<T>::from_request(req, state)
            .await
            .map(|Json(val)| Self(val))
            .map_err(|err: JsonRejection| {
                let app_err = match err {
                    JsonRejection::MissingJsonContentType(_) => {
                        AppError::unsupported_media_type("Content-Type must be application/json")
                    }
                    JsonRejection::BytesRejection(_) => {
                        AppError::payload_too_large("request body exceeds maximum allowed size")
                    }
                    other => AppError::bad_request(other.body_text()),
                };
                ApiError::with_context(app_err, request_id, Some(instance))
            })
    }
}

/// Path extractor returning RFC 9457 `application/problem+json` on malformed path IDs.
pub struct AppPath<T>(pub T);

impl<S, T> FromRequestParts<S> for AppPath<T>
where
    T: DeserializeOwned + Send,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let meta = extract_request_meta(parts);
        Path::<T>::from_request_parts(parts, state)
            .await
            .map(|Path(val)| Self(val))
            .map_err(|err: PathRejection| {
                ApiError::with_context(
                    AppError::bad_request(err.body_text()),
                    meta.request_id,
                    Some(meta.instance),
                )
            })
    }
}

/// Query extractor returning RFC 9457 `application/problem+json` on malformed query parameters.
pub struct AppQuery<T>(pub T);

impl<S, T> FromRequestParts<S> for AppQuery<T>
where
    T: DeserializeOwned + Send,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let meta = extract_request_meta(parts);
        Query::<T>::from_request_parts(parts, state)
            .await
            .map(|Query(val)| Self(val))
            .map_err(|err: QueryRejection| {
                ApiError::with_context(
                    AppError::bad_request(err.body_text()),
                    meta.request_id,
                    Some(meta.instance),
                )
            })
    }
}
