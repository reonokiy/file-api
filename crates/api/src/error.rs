//! RFC 9457 `application/problem+json` response conversion for API errors.

use api_types::{AppError, ProblemDetails};
use axum::response::{IntoResponse, Response};
use http::{header, HeaderValue, StatusCode};

/// Content type mandated by RFC 9457 for problem detail responses.
pub const PROBLEM_JSON_CONTENT_TYPE: &str = "application/problem+json";

/// HTTP-ready wrapper around [`AppError`] carrying optional request correlation context.
#[derive(Debug, Clone)]
pub struct ApiError {
    pub inner: AppError,
    pub request_id: Option<String>,
    pub instance: Option<String>,
}

impl ApiError {
    #[must_use]
    pub fn new(inner: AppError) -> Self {
        Self {
            inner,
            request_id: None,
            instance: None,
        }
    }

    #[must_use]
    pub fn with_context(
        inner: AppError,
        request_id: Option<String>,
        instance: Option<String>,
    ) -> Self {
        Self {
            inner,
            request_id,
            instance,
        }
    }

    #[must_use]
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(AppError::bad_request(message))
    }

    #[must_use]
    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(AppError::unauthorized(message))
    }

    #[must_use]
    pub fn forbidden(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(AppError::Forbidden {
            code,
            message: message.into(),
        })
    }

    #[must_use]
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(AppError::not_found(message))
    }
}

impl From<AppError> for ApiError {
    fn from(inner: AppError) -> Self {
        Self::new(inner)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = self.inner.http_status();
        let retry_after = self.inner.retry_after_seconds();
        let problem = self.inner.to_problem_details(self.request_id, self.instance);
        let mut resp = problem_into_response(status, &problem);
        if let Some(secs) = retry_after {
            if let Ok(val) = HeaderValue::from_str(&secs.to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, val);
            }
        }
        resp
    }
}

/// Builds an RFC 9457 `application/problem+json` response directly.
#[must_use]
pub fn problem_response(
    status: StatusCode,
    code: &str,
    title: &str,
    detail: impl Into<String>,
    retryable: bool,
    request_id: Option<String>,
    instance: Option<String>,
) -> Response {
    let problem = ProblemDetails {
        type_uri: format!("https://errors.file-api.dev/{code}"),
        title: title.to_owned(),
        status: status.as_u16(),
        detail: Some(detail.into()),
        instance,
        code: code.to_owned(),
        retryable,
        request_id,
        errors: Vec::new(),
    };
    problem_into_response(status, &problem)
}

fn problem_into_response(status: StatusCode, problem: &ProblemDetails) -> Response {
    let body = serde_json::to_vec(problem).unwrap_or_else(|_| {
        br#"{"type":"https://errors.file-api.dev/internal_error","title":"Internal Server Error","status":500,"code":"internal_error","retryable":false}"#.to_vec()
    });
    let mut resp = Response::new(axum::body::Body::from(body));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(PROBLEM_JSON_CONTENT_TYPE),
    );
    if let Some(ref rid) = problem.request_id {
        if let Ok(val) = HeaderValue::from_str(rid) {
            resp.headers_mut()
                .insert(header::HeaderName::from_static("x-request-id"), val);
        }
    }
    resp
}
