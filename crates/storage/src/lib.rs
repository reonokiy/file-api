//! Object storage trait contract and OpenDAL S3 backend stub.
//!
//! Concrete dual-`Operator` (`storage_op` + `presign_op`) implementation lives in Wave 2.

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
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

/// Storage abstraction implemented by Apache OpenDAL `services::S3` and test fakes.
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

/// Placeholder stub for the Apache OpenDAL `services::S3` dual-Operator backend.
#[derive(Debug, Clone, Default)]
pub struct OpenDalStorage {
    _private: (),
}

impl OpenDalStorage {
    /// Creates an unimplemented stub instance for Wave 1 workspace compilation.
    #[must_use]
    pub const fn new_stub() -> Self {
        Self { _private: () }
    }
}

#[async_trait]
impl ObjectStorage for OpenDalStorage {
    async fn presign_put(
        &self,
        _bucket: &str,
        _key: &str,
        _content_type: &str,
        _ttl: Duration,
    ) -> Result<PresignedRequest, StorageError> {
        Err(StorageError::Unsupported(
            "OpenDalStorage::presign_put is not implemented yet".to_owned(),
        ))
    }

    async fn presign_get(
        &self,
        _bucket: &str,
        _key: &str,
        _version_id: Option<&str>,
        _content_disposition: Option<&str>,
        _ttl: Duration,
    ) -> Result<PresignedRequest, StorageError> {
        Err(StorageError::Unsupported(
            "OpenDalStorage::presign_get is not implemented yet".to_owned(),
        ))
    }

    async fn stat(
        &self,
        _bucket: &str,
        _key: &str,
        _version_id: Option<&str>,
    ) -> Result<ObjectMeta, StorageError> {
        Err(StorageError::Unsupported(
            "OpenDalStorage::stat is not implemented yet".to_owned(),
        ))
    }

    async fn copy(&self, _bucket: &str, _src_key: &str, _dst_key: &str) -> Result<(), StorageError> {
        Err(StorageError::Unsupported(
            "OpenDalStorage::copy is not implemented yet".to_owned(),
        ))
    }

    async fn put_bytes(
        &self,
        _bucket: &str,
        _key: &str,
        _content_type: &str,
        _data: Bytes,
    ) -> Result<ObjectMeta, StorageError> {
        Err(StorageError::Unsupported(
            "OpenDalStorage::put_bytes is not implemented yet".to_owned(),
        ))
    }

    async fn read_bytes(
        &self,
        _bucket: &str,
        _key: &str,
        _version_id: Option<&str>,
    ) -> Result<Bytes, StorageError> {
        Err(StorageError::Unsupported(
            "OpenDalStorage::read_bytes is not implemented yet".to_owned(),
        ))
    }

    async fn hard_delete_all_versions(&self, _bucket: &str, _key: &str) -> Result<u64, StorageError> {
        Err(StorageError::Unsupported(
            "OpenDalStorage::hard_delete_all_versions is not implemented yet".to_owned(),
        ))
    }

    async fn health_check(&self, _bucket: &str) -> Result<(), StorageError> {
        Err(StorageError::Unsupported(
            "OpenDalStorage::health_check is not implemented yet".to_owned(),
        ))
    }
}
