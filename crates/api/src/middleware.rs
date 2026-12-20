//! Cross-cutting HTTP middleware: `X-Request-Id`, redacted tracing spans, CORS,
//! sensitive header marking, panic catching, and response security headers.

use crate::error::problem_response;
use crate::state::{CSRF_HEADER_NAME, IDEMPOTENCY_KEY_HEADER, REQUEST_ID_HEADER};
use api_types::RequestId;
use axum::body::Body;
use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use cache::http::{HEADER_CSP_SANDBOX, HEADER_REFERRER_POLICY, HEADER_X_CONTENT_TYPE_OPTIONS};
use http::header::{self, HeaderName, HeaderValue};
use http::{Method, StatusCode};
use std::any::Any;
use std::iter::once;
use std::time::Duration;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::cors::CorsLayer;
use tower_http::sensitive_headers::SetSensitiveHeadersLayer;
use tower_http::trace::TraceLayer;
use tracing::{info_span, Span};

const MAX_REQUEST_ID_LEN: usize = 128;

/// Request extension holding the validated or generated `X-Request-Id`.
#[derive(Debug, Clone)]
pub struct RequestIdExt(pub String);

/// Validates an incoming `X-Request-Id` header or generates a fresh `req_<uuidv7>`,
/// attaches it to request extensions, and echoes it on the response.
pub async fn request_id_middleware(mut req: Request, next: Next) -> Response {
    let request_id = req
        .headers()
        .get(REQUEST_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .filter(|s| is_valid_request_id(s))
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| RequestId::new_v7().to_string());

    req.extensions_mut().insert(RequestIdExt(request_id.clone()));

    let mut resp = next.run(req).await;
    if let Ok(val) = HeaderValue::from_str(&request_id) {
        resp.headers_mut()
            .insert(HeaderName::from_static(REQUEST_ID_HEADER), val);
    }
    resp
}

fn is_valid_request_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_REQUEST_ID_LEN
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Builds a `SetSensitiveHeadersLayer` redacting credentials from Tower/tracing output.
#[must_use]
pub fn sensitive_headers_layer() -> SetSensitiveHeadersLayer {
    SetSensitiveHeadersLayer::new([
        header::AUTHORIZATION,
        header::COOKIE,
        header::SET_COOKIE,
        HeaderName::from_static(CSRF_HEADER_NAME),
    ])
}

/// Concrete redacted HTTP `TraceLayer` type alias.
pub type RedactedTraceLayer = TraceLayer<
    tower_http::classify::SharedClassifier<tower_http::classify::ServerErrorsAsFailures>,
    fn(&Request<Body>) -> Span,
    fn(&Request<Body>, &Span),
    fn(&Response<Body>, Duration, &Span),
>;

fn make_redacted_span(req: &Request<Body>) -> Span {
    let request_id = req
        .extensions()
        .get::<RequestIdExt>()
        .map_or("", |r| r.0.as_str());
    // Deliberately log path ONLY — never query string (protects sig / X-Amz-Signature)
    // and never Authorization / Cookie / X-CSRF-Token headers.
    info_span!(
        "http_request",
        method = %req.method(),
        path = %req.uri().path(),
        request_id = %request_id,
    )
}

fn on_redacted_request(_req: &Request<Body>, _span: &Span) {
    tracing::debug!("request started");
}

fn on_redacted_response(res: &Response<Body>, latency: Duration, _span: &Span) {
    tracing::info!(
        status = res.status().as_u16(),
        latency_ms = latency.as_millis() as u64,
        "request completed"
    );
}

/// Builds a `TraceLayer` that records `method`, `path` (NEVER query strings or headers!),
/// `request_id`, response `status`, and latency.
#[must_use]
pub fn redacted_trace_layer() -> RedactedTraceLayer {
    TraceLayer::new_for_http()
        .make_span_with(make_redacted_span as fn(&Request<Body>) -> Span)
        .on_request(on_redacted_request as fn(&Request<Body>, &Span))
        .on_response(on_redacted_response as fn(&Response<Body>, Duration, &Span))
}

/// Converts panics inside handlers into clean RFC 9457 `500 internal_error` responses.
#[must_use]
pub fn catch_panic_layer() -> CatchPanicLayer<fn(Box<dyn Any + Send + 'static>) -> Response> {
    CatchPanicLayer::custom(handle_panic)
}

fn handle_panic(_err: Box<dyn Any + Send + 'static>) -> Response {
    tracing::error!("request handler panicked");
    problem_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal_error",
        "Internal Server Error",
        "an unexpected internal error occurred",
        false,
        None,
        None,
    )
}

/// Builds the control-plane CORS layer honoring configured origins with credential support.
pub fn build_cors_layer(allowed_origins: &[String]) -> CorsLayer {
    let origins: Vec<HeaderValue> = allowed_origins
        .iter()
        .filter_map(|origin| HeaderValue::from_str(origin).ok())
        .collect();

    CorsLayer::new()
        .allow_origin(origins)
        .allow_credentials(true)
        .allow_methods([
            Method::GET,
            Method::HEAD,
            Method::POST,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            header::CONTENT_TYPE,
            header::AUTHORIZATION,
            header::IF_MATCH,
            header::IF_NONE_MATCH,
            header::RANGE,
            HeaderName::from_static(CSRF_HEADER_NAME),
            HeaderName::from_static(IDEMPOTENCY_KEY_HEADER),
            HeaderName::from_static(REQUEST_ID_HEADER),
        ])
        .expose_headers([
            header::ETAG,
            header::CONTENT_DISPOSITION,
            header::CONTENT_RANGE,
            header::ACCEPT_RANGES,
            header::RETRY_AFTER,
            HeaderName::from_static(REQUEST_ID_HEADER),
            HeaderName::from_static("ratelimit"),
            HeaderName::from_static("ratelimit-policy"),
        ])
        .max_age(Duration::from_secs(3600))
}

/// Injects XSS-hardening headers required on file content and redirect responses.
pub fn apply_file_security_headers(headers: &mut http::HeaderMap) {
    headers.insert(
        HeaderName::from_static(HEADER_X_CONTENT_TYPE_OPTIONS.0),
        HeaderValue::from_static(HEADER_X_CONTENT_TYPE_OPTIONS.1),
    );
    headers.insert(
        HeaderName::from_static(HEADER_CSP_SANDBOX.0),
        HeaderValue::from_static(HEADER_CSP_SANDBOX.1),
    );
    headers.insert(
        HeaderName::from_static(HEADER_REFERRER_POLICY.0),
        HeaderValue::from_static(HEADER_REFERRER_POLICY.1),
    );
}

/// Convenience helper for wrapping a single header name in an iterator when building layers.
#[allow(dead_code)]
pub fn single_header(name: HeaderName) -> impl Iterator<Item = HeaderName> {
    once(name)
}
