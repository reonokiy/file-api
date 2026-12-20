//! Object storage trait contract, Apache OpenDAL S3 backend, and in-memory test fake.
//!
//! Uses a dual-`Operator` design (`storage_op` on `internal_endpoint` + `presign_op` on
//! `public_endpoint`) so SigV4 `Host` headers match both server-side and browser-facing URLs.

mod memory;
mod opendal_store;

pub use memory::MemoryStorage;
pub use opendal_store::OpenDalStorage;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures::{Stream, StreamExt};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::time::Duration;
use thiserror::Error;

/// Error returned by [`ObjectStorage`] operations.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("object not found: {0}")]
    NotFound(String),

    #[error("storage permission denied: {0}")]
    PermissionDenied(String),

    #[error("storage precondition failed: {0}")]
    PreconditionFailed(String),

    #[error("storage rate limited: {0}")]
    RateLimited(String),

    #[error("temporary storage error: {0}")]
    Temporary(String),

    #[error("invalid storage input: {0}")]
    InvalidInput(String),

    #[error("unsupported storage operation: {0}")]
    Unsupported(String),

    #[error("internal storage error: {0}")]
    Internal(String),
}

impl StorageError {
    /// Returns true if the failure is transient and safe to retry.
    #[must_use]
    pub const fn is_temporary(&self) -> bool {
        matches!(self, Self::RateLimited(_) | Self::Temporary(_))
    }
}

/// Configuration for the dual-Operator S3-compatible storage backend (Backblaze B2 / RustFS).
#[derive(Debug, Clone)]
pub struct StorageConfig {
    /// Internal endpoint used by `storage_op` for server-side requests (e.g. `http://s3:9000`).
    pub internal_endpoint: String,
    /// Public endpoint used by `presign_op` for client-facing SigV4 URLs (e.g. `http://localhost:9000`).
    pub public_endpoint: String,
    /// S3 region name (e.g. `us-west-004`).
    pub region: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    /// `true` for RustFS / path-style endpoints; `false` for virtual-hosted-style endpoints.
    pub force_path_style: bool,
    /// Default physical bucket reference when not overridden per logical bucket.
    pub default_bucket: String,
    /// Metadata request timeout in seconds.
    pub timeout_secs: u64,
    /// Streaming IO timeout in seconds.
    pub io_timeout_secs: u64,
    /// Maximum retries for temporary errors in `storage_op`.
    pub max_retries: u32,
}

/// Presigned HTTP request generated locally by `presign_op`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresignedRequest {
    pub method: String,
    pub url: String,
    /// Signed headers to send on the request. Never includes `Content-Length`.
    pub headers: BTreeMap<String, String>,
    pub expires_at: DateTime<Utc>,
}

/// Object metadata returned by `stat` or `put_bytes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectMeta {
    pub content_length: u64,
    pub content_type: Option<String>,
    pub etag: Option<String>,
    pub version_id: Option<String>,
    pub last_modified: Option<DateTime<Utc>>,
}

/// Storage abstraction implemented by Apache OpenDAL `services::S3` and [`MemoryStorage`].
#[async_trait]
pub trait ObjectStorage: Send + Sync {
    /// Generates a presigned `PUT` request bound to `content_type` (stripping `Content-Length`).
    async fn presign_put(
        &self,
        bucket: &str,
        key: &str,
        content_type: &str,
        ttl: Duration,
    ) -> Result<PresignedRequest, StorageError>;

    /// Generates a presigned `GET` request, optionally pinned to `version_id` and `content_disposition`.
    async fn presign_get(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
        content_disposition: Option<&str>,
        ttl: Duration,
    ) -> Result<PresignedRequest, StorageError>;

    /// Fetches object metadata via HEAD/stat.
    async fn stat(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
    ) -> Result<ObjectMeta, StorageError>;

    /// Server-side same-bucket copy (does not return VersionId; callers must `stat` afterwards).
    async fn copy(&self, bucket: &str, src_key: &str, dst_key: &str) -> Result<(), StorageError>;

    /// Writes bytes directly through `storage_op` and returns committed object metadata.
    async fn put_bytes(
        &self,
        bucket: &str,
        key: &str,
        content_type: &str,
        data: Bytes,
    ) -> Result<ObjectMeta, StorageError>;

    /// Reads object bytes (optionally pinned to `version_id`) through `storage_op`.
    async fn read_bytes(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
    ) -> Result<Bytes, StorageError>;

    /// Lists and deletes all versions and delete markers matching exact `key`.
    /// Returns the number of versions/delete markers removed.
    async fn hard_delete_all_versions(&self, bucket: &str, key: &str) -> Result<u64, StorageError>;

    /// Performs a lightweight connectivity check against `bucket`.
    async fn health_check(&self, bucket: &str) -> Result<(), StorageError>;
}

/// Removes any `Content-Length` header (case-insensitive) from presigned request headers.
///
/// Browsers forbid setting `Content-Length` manually via `fetch`.
pub fn strip_content_length(headers: &mut BTreeMap<String, String>) {
    headers.retain(|name, _| !name.eq_ignore_ascii_case("content-length"));
}

/// Computes the lowercase hexadecimal SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

/// Validates a logical object key (non-empty, no NUL bytes, no leading `/`, no `..` segment).
pub fn validate_storage_key(key: &str) -> Result<(), StorageError> {
    if key.is_empty() {
        return Err(StorageError::InvalidInput("storage key must not be empty".to_owned()));
    }
    if key.contains('\0') {
        return Err(StorageError::InvalidInput(
            "storage key must not contain NUL bytes".to_owned(),
        ));
    }
    if key.starts_with('/') {
        return Err(StorageError::InvalidInput(
            "storage key must not start with '/'".to_owned(),
        ));
    }
    if key.split('/').any(|seg| seg == "..") {
        return Err(StorageError::InvalidInput(
            "storage key must not contain '..' path segments".to_owned(),
        ));
    }
    Ok(())
}

/// Validates a physical S3 bucket name is non-empty and free of whitespace or path separators.
pub fn validate_bucket_name(bucket: &str) -> Result<(), StorageError> {
    if bucket.is_empty() || bucket.contains('/') || bucket.chars().any(char::is_whitespace) {
        return Err(StorageError::InvalidInput(format!(
            "invalid bucket name: '{bucket}'"
        )));
    }
    Ok(())
}

/// Collects a byte stream into memory up to `max_bytes` while computing its lowercase SHA-256 hex digest.
///
/// Returns [`StorageError::InvalidInput`] as soon as the stream exceeds `max_bytes`.
pub async fn collect_capped_stream<S, E>(
    mut stream: S,
    max_bytes: usize,
) -> Result<(Bytes, String), StorageError>
where
    S: Stream<Item = Result<Bytes, E>> + Unpin,
    E: std::fmt::Display,
{
    let mut hasher = Sha256::new();
    let mut buf = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|err| StorageError::Internal(format!("stream read failed: {err}")))?;
        let new_len = buf.len().checked_add(chunk.len()).ok_or_else(|| {
            StorageError::InvalidInput(format!("upload exceeds maximum size of {max_bytes} bytes"))
        })?;
        if new_len > max_bytes {
            return Err(StorageError::InvalidInput(format!(
                "upload exceeds maximum size of {max_bytes} bytes"
            )));
        }
        hasher.update(&chunk);
        buf.extend_from_slice(&chunk);
    }
    let digest = hex::encode(hasher.finalize());
    Ok((Bytes::from(buf), digest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::stream;

    #[test]
    fn strip_content_length_is_case_insensitive_and_preserves_signed_headers() {
        let mut headers = BTreeMap::new();
        headers.insert("Content-Length".to_owned(), "42".to_owned());
        headers.insert("content-length".to_owned(), "42".to_owned());
        headers.insert("CONTENT-LENGTH".to_owned(), "42".to_owned());
        headers.insert("content-type".to_owned(), "image/png".to_owned());
        headers.insert("host".to_owned(), "localhost:9000".to_owned());

        strip_content_length(&mut headers);

        assert_eq!(headers.len(), 2);
        assert_eq!(headers.get("content-type").map(String::as_str), Some("image/png"));
        assert_eq!(headers.get("host").map(String::as_str), Some("localhost:9000"));
    }

    #[test]
    fn sha256_hex_matches_known_vector() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"hello world"),
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
    }

    #[test]
    fn validate_storage_key_rejects_traversal_and_empty() {
        assert!(validate_storage_key("").is_err());
        assert!(validate_storage_key("/leading").is_err());
        assert!(validate_storage_key("a/../b").is_err());
        assert!(validate_storage_key("a\0b").is_err());
        assert!(validate_storage_key("staging/proj/upload").is_ok());
        assert!(validate_storage_key("foo..bar").is_ok());
    }

    #[tokio::test]
    async fn collect_capped_stream_hashes_and_enforces_limit() {
        let ok_stream = stream::iter([
            Ok::<Bytes, &str>(Bytes::from_static(b"hello ")),
            Ok::<Bytes, &str>(Bytes::from_static(b"world")),
        ]);
        let (bytes, hash) = collect_capped_stream(ok_stream, 11).await.unwrap();
        assert_eq!(bytes, Bytes::from_static(b"hello world"));
        assert_eq!(hash, sha256_hex(b"hello world"));

        let too_big = stream::iter([
            Ok::<Bytes, &str>(Bytes::from_static(b"12345")),
            Ok::<Bytes, &str>(Bytes::from_static(b"67890")),
        ]);
        let err = collect_capped_stream(too_big, 9).await.unwrap_err();
        assert!(matches!(err, StorageError::InvalidInput(_)));
    }
}
