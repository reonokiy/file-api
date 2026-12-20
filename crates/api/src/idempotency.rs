//! HTTP `Idempotency-Key` helper wrapping mutating JSON endpoints.

use crate::error::ApiError;
use crate::extractors::RequestMeta;
use crate::state::AppState;
use api_types::AppError;
use axum::body::Body;
use axum::response::Response;
use file_api_core::{AuthContext, IdempotencyOutcome, IdempotencyService, StoredIdempotencyResponse};
use http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use std::future::Future;

/// Result returned by an idempotent mutation handler.
pub struct JsonMutationOutput {
    pub status: StatusCode,
    pub body: serde_json::Value,
    pub headers: HeaderMap,
}

impl JsonMutationOutput {
    #[must_use]
    pub fn new(status: StatusCode, body: serde_json::Value) -> Self {
        Self {
            status,
            body,
            headers: HeaderMap::new(),
        }
    }

    #[must_use]
    pub fn with_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.insert(name, value);
        self
    }

    fn into_response(self, replayed: bool) -> Response {
        let bytes = serde_json::to_vec(&self.body).unwrap_or_default();
        let mut resp = Response::new(Body::from(bytes));
        *resp.status_mut() = self.status;
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        for (name, val) in self.headers {
            if let Some(name) = name {
                resp.headers_mut().insert(name, val);
            }
        }
        if replayed {
            resp.headers_mut().insert(
                HeaderName::from_static("idempotency-replayed"),
                HeaderValue::from_static("true"),
            );
        }
        resp
    }
}

/// Scope metadata for an idempotent JSON mutation.
#[derive(Debug, Clone, Copy)]
pub struct IdempotencyRequest<'a> {
    pub method: &'a str,
    pub path_template: &'a str,
    pub key: Option<&'a str>,
    pub raw_body: &'a [u8],
}

/// Runs a mutating JSON endpoint with optional 24-hour `Idempotency-Key` claim/replay semantics.
pub async fn run_idempotent_json<F, Fut>(
    state: &AppState,
    ctx: &AuthContext,
    meta: &RequestMeta,
    req_scope: IdempotencyRequest<'_>,
    op: F,
) -> Result<Response, ApiError>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<JsonMutationOutput, ApiError>>,
{
    let Some(key) = req_scope.key else {
        return Ok(op().await?.into_response(false));
    };

    let actor_scope = ctx.actor_scope_key().ok_or_else(|| {
        ApiError::with_context(
            AppError::unauthorized("authentication required"),
            meta.request_id.clone(),
            Some(meta.instance.clone()),
        )
    })?;
    let method = req_scope.method;
    let path_template = req_scope.path_template;
    let raw_body = req_scope.raw_body;

    let outcome = state
        .idempotency
        .claim(&actor_scope, method, path_template, key, raw_body)
        .await
        .map_err(|e| {
            ApiError::with_context(e, meta.request_id.clone(), Some(meta.instance.clone()))
        })?;

    match outcome {
        IdempotencyOutcome::Proceed => {}
        IdempotencyOutcome::Replay {
            status_code,
            body,
            headers,
        } => {
            let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::OK);
            let mut out = JsonMutationOutput::new(status, body.unwrap_or(serde_json::Value::Null));
            if let Some(serde_json::Value::Object(map)) = headers {
                for (k, v) in map {
                    if let (Ok(name), Some(val_str)) =
                        (HeaderName::from_bytes(k.as_bytes()), v.as_str())
                    {
                        if let Ok(val) = HeaderValue::from_str(val_str) {
                            out.headers.insert(name, val);
                        }
                    }
                }
            }
            return Ok(out.into_response(true));
        }
        other => {
            if let Err(err) = IdempotencyService::check_outcome_error(&other) {
                return Err(ApiError::with_context(
                    err,
                    meta.request_id.clone(),
                    Some(meta.instance.clone()),
                ));
            }
            return Err(ApiError::with_context(
                AppError::internal("unexpected idempotency outcome"),
                meta.request_id.clone(),
                Some(meta.instance.clone()),
            ));
        }
    }

    match op().await {
        Ok(out) => {
            let stored_headers = serialize_safe_headers(&out.headers);
            let snapshot = StoredIdempotencyResponse {
                status_code: out.status.as_u16(),
                body: Some(&out.body),
                headers: stored_headers.as_ref(),
            };
            if let Err(err) = state
                .idempotency
                .store(&actor_scope, method, path_template, key, snapshot)
                .await
            {
                tracing::warn!(error = %err, "failed to store idempotency response");
            }
            Ok(out.into_response(false))
        }
        Err(api_err) => {
            if let Err(rel_err) = state
                .idempotency
                .release(&actor_scope, method, path_template, key)
                .await
            {
                tracing::warn!(error = %rel_err, "failed to release idempotency slot");
            }
            Err(ApiError::with_context(
                api_err.inner,
                meta.request_id.clone(),
                Some(meta.instance.clone()),
            ))
        }
    }
}

fn serialize_safe_headers(headers: &HeaderMap) -> Option<serde_json::Value> {
    let mut map = serde_json::Map::new();
    for key in [header::ETAG, header::LOCATION] {
        if let Some(val) = headers.get(&key).and_then(|v| v.to_str().ok()) {
            map.insert(
                key.as_str().to_owned(),
                serde_json::Value::String(val.to_owned()),
            );
        }
    }
    if map.is_empty() {
        None
    } else {
        Some(serde_json::Value::Object(map))
    }
}
