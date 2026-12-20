//! Shared cached-vs-direct file serving pipeline used by `/v1/files/{file_id}/content`
//! and the isolated download listener (`:8081/c/{file_id}`).

use crate::error::ApiError;
use crate::extractors::RequestMeta;
use crate::middleware::apply_file_security_headers;
use crate::state::AppState;
use api_types::{AppError, ContentDisposition, Visibility};
use axum::body::Body;
use axum::response::Response;
use cache::{parse_range_header, CacheError, RangeResult};
use file_api_core::{
    build_content_disposition, effective_disposition, weak_etag_matches, ResolvedFile,
};
use http::{header, HeaderMap, HeaderValue, StatusCode};
use std::sync::Arc;
use storage::StorageError;

/// Delivery behavior flags for [`serve_resolved_file`].
#[derive(Debug, Clone, Copy)]
pub struct ServeOptions<'a> {
    pub requested_disp: ContentDisposition,
    pub filename: &'a str,
    pub same_origin: bool,
    pub is_head: bool,
}

/// Serves an already-authorized `ready` file with:
/// - `If-None-Match` -> `304 Not Modified`
/// - `HEAD` -> `200 OK` headers with empty body
/// - `size > cache.max_object_bytes()` or download permit saturated -> `302` redirect to B2 presigned GET
/// - `Range` single-range -> `206 Partial Content` / `416 Range Not Satisfiable`
/// - Mandatory security headers (`nosniff`, `CSP: default-src 'none'; sandbox`, `Referrer-Policy: no-referrer`)
pub async fn serve_resolved_file(
    state: &AppState,
    meta: &RequestMeta,
    resolved: ResolvedFile,
    request_headers: &HeaderMap,
    opts: ServeOptions<'_>,
) -> Result<Response, ApiError> {
    let eff_disp =
        effective_disposition(opts.requested_disp, &resolved.dto.content_type, opts.same_origin);
    let content_disposition = build_content_disposition(eff_disp, opts.filename);
    let cache_control = if opts.same_origin {
        "private, max-age=300"
    } else {
        match resolved.visibility {
            Visibility::Public => "public, max-age=31536000, immutable",
            Visibility::Private => "private, max-age=300",
        }
    };

    // Conditional GET (`If-None-Match`) -> 304 Not Modified.
    if let Some(inm) = request_headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
    {
        if weak_etag_matches(inm, &resolved.etag) {
            let mut resp = Response::new(Body::empty());
            *resp.status_mut() = StatusCode::NOT_MODIFIED;
            apply_base_headers(
                resp.headers_mut(),
                &resolved.etag,
                &resolved.dto.content_type,
                &content_disposition,
                cache_control,
            );
            return Ok(resp);
        }
    }

    // HEAD returns complete headers with no body and avoids origin fetch.
    if opts.is_head {
        let mut resp = Response::new(Body::empty());
        *resp.status_mut() = StatusCode::OK;
        apply_base_headers(
            resp.headers_mut(),
            &resolved.etag,
            &resolved.dto.content_type,
            &content_disposition,
            cache_control,
        );
        if let Ok(len_val) = HeaderValue::from_str(&resolved.dto.size_bytes.to_string()) {
            resp.headers_mut().insert(header::CONTENT_LENGTH, len_val);
        }
        return Ok(resp);
    }

    // Large objects bypass cache completely via 302 redirect to presigned storage GET.
    if resolved.dto.size_bytes > state.cache.max_object_bytes() as u64 {
        return redirect_to_presigned_get(state, meta, &resolved, eff_disp, opts.filename).await;
    }

    // Acquire bounded concurrency permit; redirect to storage on backpressure.
    let _guard = match state.cache.acquire_download_permit() {
        Ok(guard) => guard,
        Err(CacheError::Overloaded) => {
            tracing::warn!(
                file_id = %resolved.dto.id,
                "download semaphore saturated; redirecting to direct storage presign"
            );
            return redirect_to_presigned_get(state, meta, &resolved, eff_disp, opts.filename)
                .await;
        }
        Err(err) => {
            tracing::warn!(error = %err, "cache permit unavailable; redirecting to direct storage");
            return redirect_to_presigned_get(state, meta, &resolved, eff_disp, opts.filename)
                .await;
        }
    };

    let storage = Arc::clone(&state.storage);
    let bucket_ref = resolved.storage_bucket_ref.clone();
    let object_key = resolved.object_key.clone();
    let version_id = resolved.storage_version_id.clone();

    let bytes = state
        .cache
        .get_or_fetch(
            resolved.cache_key(),
            Box::new(move || {
                Box::pin(async move {
                    storage
                        .read_bytes(&bucket_ref, &object_key, version_id.as_deref())
                        .await
                        .map_err(|err| match err {
                            StorageError::NotFound(msg) => CacheError::FetchFailed(format!("not_found:{msg}")),
                            other => CacheError::FetchFailed(other.to_string()),
                        })
                })
            }),
        )
        .await
        .map_err(|err| {
            let app_err = match &err {
                CacheError::FetchFailed(msg) if msg.starts_with("not_found:") => {
                    AppError::not_found("file object not found in storage")
                }
                CacheError::Overloaded => AppError::ServiceUnavailable {
                    message: "download capacity temporarily saturated".to_owned(),
                    retry_after_seconds: Some(2),
                },
                _ => {
                    tracing::error!(error = %err, file_id = %resolved.dto.id, "cached file fetch failed");
                    AppError::UpstreamError {
                        message: "failed to retrieve file content".to_owned(),
                        retryable: true,
                    }
                }
            };
            ApiError::with_context(app_err, meta.request_id.clone(), Some(meta.instance.clone()))
        })?;

    let total_len = bytes.len();
    let range_header = request_headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok());

    let (status, body_bytes, content_range) = match range_header
        .map(|h| parse_range_header(h, total_len))
        .unwrap_or(RangeResult::Ignore)
    {
        RangeResult::Satisfiable { start, end } => {
            let sliced = bytes.slice(start..=end);
            (
                StatusCode::PARTIAL_CONTENT,
                sliced,
                Some(format!("bytes {start}-{end}/{total_len}")),
            )
        }
        RangeResult::Unsatisfiable => {
            let mut resp = Response::new(Body::empty());
            *resp.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
            apply_base_headers(
                resp.headers_mut(),
                &resolved.etag,
                &resolved.dto.content_type,
                &content_disposition,
                cache_control,
            );
            if let Ok(val) = HeaderValue::from_str(&format!("bytes */{total_len}")) {
                resp.headers_mut().insert(header::CONTENT_RANGE, val);
            }
            return Ok(resp);
        }
        RangeResult::Ignore => (StatusCode::OK, bytes, None),
    };

    let len = body_bytes.len();
    let mut resp = Response::new(Body::from(body_bytes));
    *resp.status_mut() = status;
    apply_base_headers(
        resp.headers_mut(),
        &resolved.etag,
        &resolved.dto.content_type,
        &content_disposition,
        cache_control,
    );
    if let Ok(len_val) = HeaderValue::from_str(&len.to_string()) {
        resp.headers_mut().insert(header::CONTENT_LENGTH, len_val);
    }
    if let Some(cr) = content_range {
        if let Ok(cr_val) = HeaderValue::from_str(&cr) {
            resp.headers_mut().insert(header::CONTENT_RANGE, cr_val);
        }
    }
    Ok(resp)
}

async fn redirect_to_presigned_get(
    state: &AppState,
    meta: &RequestMeta,
    resolved: &ResolvedFile,
    disp: ContentDisposition,
    filename: &str,
) -> Result<Response, ApiError> {
    let dl = state
        .files
        .presign_direct_download(resolved, disp, filename, state.config.download_url_ttl())
        .await
        .map_err(|err| {
            ApiError::with_context(err, meta.request_id.clone(), Some(meta.instance.clone()))
        })?;

    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = StatusCode::FOUND;
    if let Ok(loc) = HeaderValue::from_str(&dl.url) {
        resp.headers_mut().insert(header::LOCATION, loc);
    }
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    apply_file_security_headers(resp.headers_mut());
    Ok(resp)
}

fn apply_base_headers(
    headers: &mut HeaderMap,
    etag: &str,
    content_type: &str,
    content_disposition: &str,
    cache_control: &str,
) {
    if let Ok(val) = HeaderValue::from_str(etag) {
        headers.insert(header::ETAG, val);
    }
    if let Ok(val) = HeaderValue::from_str(content_type) {
        headers.insert(header::CONTENT_TYPE, val);
    }
    if let Ok(val) = HeaderValue::from_str(content_disposition) {
        headers.insert(header::CONTENT_DISPOSITION, val);
    }
    if let Ok(val) = HeaderValue::from_str(cache_control) {
        headers.insert(header::CACHE_CONTROL, val);
    }
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    apply_file_security_headers(headers);
}
