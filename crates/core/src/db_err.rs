//! Small internal helpers for error mapping, object key layout, and pagination bounds.

use api_types::{AppError, Visibility};
use chrono::{DateTime, Utc};
use storage::StorageError;
use uuid::Uuid;

pub const DEFAULT_PAGE_LIMIT: u32 = 50;
pub const MAX_PAGE_LIMIT: u32 = 100;

/// Extracts the PostgreSQL SQLSTATE code from a `sqlx::Error`, if present.
#[must_use]
pub fn pg_error_code(err: &sqlx::Error) -> Option<std::borrow::Cow<'_, str>> {
    match err {
        sqlx::Error::Database(db_err) => db_err.code(),
        _ => None,
    }
}

/// Maps a `sqlx::Error` into an opaque internal `AppError` while logging details.
pub fn map_db_err(err: sqlx::Error, context: &str) -> AppError {
    tracing::error!(error = %err, context = context, "database error");
    AppError::internal(format!("database error during {context}"))
}

/// Maps a `storage::StorageError` into an `AppError`, preserving retryability.
pub fn map_storage_err(err: StorageError, context: &str) -> AppError {
    match err {
        StorageError::NotFound(msg) => AppError::not_found(format!("{context}: {msg}")),
        StorageError::Unsupported(msg) => AppError::NotImplemented {
            message: format!("{context}: {msg}"),
        },
        StorageError::InvalidInput(msg) => AppError::bad_request(format!("{context}: {msg}")),
        StorageError::RateLimited(_) | StorageError::Temporary(_) => {
            tracing::warn!(error = %err, context = context, "transient storage error");
            AppError::UpstreamError {
                message: format!("temporary object storage failure during {context}"),
                retryable: true,
            }
        }
        other => {
            tracing::error!(error = %other, context = context, "storage error");
            AppError::UpstreamError {
                message: format!("object storage failure during {context}"),
                retryable: false,
            }
        }
    }
}

/// Clamps a requested pagination limit into `[1, MAX_PAGE_LIMIT]`.
#[must_use]
pub fn clamp_limit(limit: Option<u32>) -> u32 {
    limit.unwrap_or(DEFAULT_PAGE_LIMIT).clamp(1, MAX_PAGE_LIMIT)
}

/// Builds the staging upload key: `staging/{project_uuid}/{upload_uuid}`.
#[must_use]
pub fn build_staging_key(project_id: Uuid, upload_id: Uuid) -> String {
    format!("staging/{project_id}/{upload_id}")
}

/// Builds the immutable object key: `priv|pub/{project_uuid}/{bucket_uuid}/{yyyy}/{mm}/{file_uuid}`.
#[must_use]
pub fn build_object_key(
    visibility: Visibility,
    project_id: Uuid,
    bucket_id: Uuid,
    file_id: Uuid,
    now: DateTime<Utc>,
) -> String {
    let vis = match visibility {
        Visibility::Private => "priv",
        Visibility::Public => "pub",
    };
    let year = now.format("%Y");
    let month = now.format("%m");
    format!("{vis}/{project_id}/{bucket_id}/{year}/{month}/{file_id}")
}

/// Safe conversion from non-negative SQL `bigint` to `u64`.
#[must_use]
pub fn i64_to_u64(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

/// Checked conversion from `u64` to SQL `bigint`.
pub fn u64_to_i64(v: u64, field: &str) -> Result<i64, AppError> {
    i64::try_from(v).map_err(|_| AppError::bad_request(format!("{field} exceeds supported range")))
}
