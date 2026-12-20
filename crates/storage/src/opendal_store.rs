//! Apache OpenDAL `services::S3` dual-Operator storage adapter for Backblaze B2 and RustFS.

use crate::{
    strip_content_length, validate_bucket_name, validate_storage_key, ObjectMeta, ObjectStorage,
    PresignedRequest, StorageConfig, StorageError,
};
use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures::TryStreamExt;
use opendal::layers::{PrometheusClientLayer, RetryLayer, TimeoutLayer};
use opendal::services::S3;
use opendal::raw::PresignedRequest as OpendalPresignedRequest;
use opendal::{ErrorKind, Metadata, Operator};
use prometheus_client::registry::Registry;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};
use std::time::Duration;

#[derive(Clone)]
struct BucketOperators {
    storage_op: Operator,
    presign_op: Operator,
}

struct OpenDalInner {
    config: StorageConfig,
    prometheus_layer: Option<PrometheusClientLayer>,
    buckets: RwLock<HashMap<String, BucketOperators>>,
}

/// Dual-`Operator` S3-compatible storage backend built on Apache OpenDAL `services::S3`.
///
/// - `storage_op` connects to `internal_endpoint` with `TimeoutLayer` **inside** `RetryLayer`
///   and an optional outer `PrometheusClientLayer`.
/// - `presign_op` connects to `public_endpoint` without retry/timeout layers (pure local SigV4).
#[derive(Clone, Default)]
pub struct OpenDalStorage {
    inner: Option<Arc<OpenDalInner>>,
}

impl std::fmt::Debug for OpenDalStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.inner {
            Some(inner) => f
                .debug_struct("OpenDalStorage")
                .field("internal_endpoint", &inner.config.internal_endpoint)
                .field("public_endpoint", &inner.config.public_endpoint)
                .field("region", &inner.config.region)
                .field("force_path_style", &inner.config.force_path_style)
                .field("default_bucket", &inner.config.default_bucket)
                .field("prometheus_enabled", &inner.prometheus_layer.is_some())
                .finish(),
            None => f.debug_struct("OpenDalStorage").field("stub", &true).finish(),
        }
    }
}

impl OpenDalStorage {
    /// Creates a live dual-`Operator` backend without Prometheus metrics registration.
    pub fn new(config: StorageConfig) -> Result<Self, StorageError> {
        Self::build(config, None)
    }

    /// Creates a live dual-`Operator` backend and registers OpenDAL metrics in `registry`.
    pub fn with_prometheus_registry(
        config: StorageConfig,
        registry: &mut Registry,
    ) -> Result<Self, StorageError> {
        let layer = PrometheusClientLayer::builder().register(registry);
        Self::build(config, Some(layer))
    }

    /// Creates a live dual-`Operator` backend using a pre-registered [`PrometheusClientLayer`].
    pub fn with_prometheus_layer(
        config: StorageConfig,
        layer: PrometheusClientLayer,
    ) -> Result<Self, StorageError> {
        Self::build(config, Some(layer))
    }

    /// Creates an unimplemented stub instance kept for backwards compatibility with Wave 1 callers.
    #[must_use]
    pub const fn new_stub() -> Self {
        Self { inner: None }
    }

    /// Returns the active [`StorageConfig`], or `None` for stub instances.
    #[must_use]
    pub fn config(&self) -> Option<&StorageConfig> {
        self.inner.as_ref().map(|i| &i.config)
    }

    /// Returns the server-side `storage_op` for `bucket` (building and caching it on first use).
    pub fn storage_operator(&self, bucket: &str) -> Result<Operator, StorageError> {
        Ok(self.operators_for(bucket)?.storage_op)
    }

    /// Returns the client-facing `presign_op` for `bucket` (building and caching it on first use).
    pub fn presign_operator(&self, bucket: &str) -> Result<Operator, StorageError> {
        Ok(self.operators_for(bucket)?.presign_op)
    }

    fn build(
        config: StorageConfig,
        prometheus_layer: Option<PrometheusClientLayer>,
    ) -> Result<Self, StorageError> {
        validate_config(&config)?;
        let default_ops =
            build_bucket_operators(&config, &config.default_bucket, prometheus_layer.clone())?;
        let mut buckets = HashMap::new();
        buckets.insert(config.default_bucket.clone(), default_ops);

        Ok(Self {
            inner: Some(Arc::new(OpenDalInner {
                config,
                prometheus_layer,
                buckets: RwLock::new(buckets),
            })),
        })
    }

    fn inner(&self) -> Result<&OpenDalInner, StorageError> {
        self.inner.as_deref().ok_or_else(|| {
            StorageError::Unsupported("OpenDalStorage stub is not configured".to_owned())
        })
    }

    fn operators_for(&self, bucket: &str) -> Result<BucketOperators, StorageError> {
        validate_bucket_name(bucket)?;
        let inner = self.inner()?;
        if let Some(ops) = inner
            .buckets
            .read()
            .map_err(|_| StorageError::Internal("storage operator cache lock poisoned".to_owned()))?
            .get(bucket)
            .cloned()
        {
            return Ok(ops);
        }

        let ops = build_bucket_operators(&inner.config, bucket, inner.prometheus_layer.clone())?;
        let mut map = inner
            .buckets
            .write()
            .map_err(|_| StorageError::Internal("storage operator cache lock poisoned".to_owned()))?;
        Ok(map.entry(bucket.to_owned()).or_insert(ops).clone())
    }
}

fn validate_config(cfg: &StorageConfig) -> Result<(), StorageError> {
    validate_endpoint("internal_endpoint", &cfg.internal_endpoint)?;
    validate_endpoint("public_endpoint", &cfg.public_endpoint)?;
    if cfg.region.trim().is_empty() {
        return Err(StorageError::InvalidInput("region must not be empty".to_owned()));
    }
    if cfg.access_key_id.trim().is_empty() {
        return Err(StorageError::InvalidInput(
            "access_key_id must not be empty".to_owned(),
        ));
    }
    if cfg.secret_access_key.trim().is_empty() {
        return Err(StorageError::InvalidInput(
            "secret_access_key must not be empty".to_owned(),
        ));
    }
    validate_bucket_name(&cfg.default_bucket)?;
    Ok(())
}

fn validate_endpoint(field: &str, value: &str) -> Result<(), StorageError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(StorageError::InvalidInput(format!("{field} must not be empty")));
    }
    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
        return Err(StorageError::InvalidInput(format!(
            "{field} must start with http:// or https://"
        )));
    }
    Ok(())
}

fn build_s3_builder(cfg: &StorageConfig, bucket: &str, endpoint: &str) -> S3 {
    // Always disable AWS env/file config loading and EC2 IMDS so host metadata cannot hijack B2 credentials.
    // Intentionally do NOT set checksum_algorithm; Backblaze B2 S3 rejects x-amz-checksum-* headers.
    let mut builder = S3::default()
        .bucket(bucket)
        .region(&cfg.region)
        .endpoint(endpoint)
        .access_key_id(&cfg.access_key_id)
        .secret_access_key(&cfg.secret_access_key)
        .disable_config_load()
        .disable_ec2_metadata();

    if !cfg.force_path_style {
        builder = builder.enable_virtual_host_style();
    }
    builder
}

fn build_bucket_operators(
    cfg: &StorageConfig,
    bucket: &str,
    prometheus_layer: Option<PrometheusClientLayer>,
) -> Result<BucketOperators, StorageError> {
    let storage_builder = build_s3_builder(cfg, bucket, &cfg.internal_endpoint);
    let presign_builder = build_s3_builder(cfg, bucket, &cfg.public_endpoint);

    // OpenDAL `Operator::layer` wraps outward (`apply_layers` folds in order), so applying
    // `TimeoutLayer` first places it INSIDE `RetryLayer` (each retry gets its own timeout).
    let mut storage_op = Operator::new(storage_builder)
        .map_err(map_opendal_err)?
        .layer(
            TimeoutLayer::new()
                .with_timeout(Duration::from_secs(cfg.timeout_secs.max(1)))
                .with_io_timeout(Duration::from_secs(cfg.io_timeout_secs.max(1))),
        )
        .layer(
            RetryLayer::new()
                .with_jitter()
                .with_max_times(cfg.max_retries as usize),
        );

    if let Some(layer) = prometheus_layer {
        storage_op = storage_op.layer(layer);
    }

    // Pure CPU SigV4 presigning: intentionally no retry or timeout layers.
    let presign_op = Operator::new(presign_builder).map_err(map_opendal_err)?;

    Ok(BucketOperators {
        storage_op,
        presign_op,
    })
}

fn validate_ttl(ttl: Duration) -> Result<(), StorageError> {
    if ttl.is_zero() {
        return Err(StorageError::InvalidInput(
            "presign TTL must be greater than zero".to_owned(),
        ));
    }
    Ok(())
}

fn convert_presigned(
    req: OpendalPresignedRequest,
    ttl: Duration,
    strip_cl: bool,
) -> Result<PresignedRequest, StorageError> {
    let mut headers = BTreeMap::new();
    for (name, value) in req.header() {
        let val = value.to_str().map_err(|err| {
            StorageError::Internal(format!("non-UTF-8 presigned header '{name}': {err}"))
        })?;
        headers.insert(name.as_str().to_owned(), val.to_owned());
    }
    if strip_cl {
        strip_content_length(&mut headers);
    }

    let delta = chrono::Duration::from_std(ttl)
        .map_err(|err| StorageError::InvalidInput(format!("invalid presign TTL: {err}")))?;

    Ok(PresignedRequest {
        method: req.method().as_str().to_owned(),
        url: req.uri().to_string(),
        headers,
        expires_at: Utc::now() + delta,
    })
}

fn metadata_to_object_meta(meta: &Metadata) -> ObjectMeta {
    let last_modified = meta.last_modified().and_then(|ts| {
        let jiff_ts = ts.into_inner();
        let nanos = u32::try_from(jiff_ts.subsec_nanosecond()).ok()?;
        DateTime::<Utc>::from_timestamp(jiff_ts.as_second(), nanos)
    });

    ObjectMeta {
        content_length: meta.content_length(),
        content_type: meta.content_type().map(str::to_owned),
        etag: meta.etag().map(str::to_owned),
        version_id: meta.version().map(str::to_owned),
        last_modified,
    }
}

fn map_opendal_err(err: opendal::Error) -> StorageError {
    let msg = err.to_string();
    match err.kind() {
        ErrorKind::NotFound => StorageError::NotFound(msg),
        ErrorKind::PermissionDenied => StorageError::PermissionDenied(msg),
        ErrorKind::ConditionNotMatch | ErrorKind::AlreadyExists | ErrorKind::Conflict => {
            StorageError::PreconditionFailed(msg)
        }
        ErrorKind::RateLimited => StorageError::RateLimited(msg),
        ErrorKind::ConfigInvalid
        | ErrorKind::IsADirectory
        | ErrorKind::NotADirectory
        | ErrorKind::RangeNotSatisfied
        | ErrorKind::IsSameFile
        | ErrorKind::ChecksumMismatch => StorageError::InvalidInput(msg),
        ErrorKind::Unsupported => StorageError::Unsupported(msg),
        _ if err.is_temporary() => StorageError::Temporary(msg),
        _ => StorageError::Internal(msg),
    }
}

#[async_trait]
impl ObjectStorage for OpenDalStorage {
    async fn presign_put(
        &self,
        bucket: &str,
        key: &str,
        content_type: &str,
        ttl: Duration,
    ) -> Result<PresignedRequest, StorageError> {
        validate_storage_key(key)?;
        validate_ttl(ttl)?;
        if content_type.trim().is_empty() {
            return Err(StorageError::InvalidInput(
                "content_type must not be empty".to_owned(),
            ));
        }

        let ops = self.operators_for(bucket)?;
        let req = ops
            .presign_op
            .presign_write_with(key, ttl)
            .content_type(content_type)
            .await
            .map_err(map_opendal_err)?;
        convert_presigned(req, ttl, true)
    }

    async fn presign_get(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
        content_disposition: Option<&str>,
        ttl: Duration,
    ) -> Result<PresignedRequest, StorageError> {
        validate_storage_key(key)?;
        validate_ttl(ttl)?;

        let ops = self.operators_for(bucket)?;
        let mut req_builder = ops.presign_op.presign_read_with(key, ttl);
        if let Some(vid) = version_id {
            req_builder = req_builder.version(vid);
        }
        // MVP intentionally never exposes arbitrary override_content_type.
        if let Some(disp) = content_disposition {
            req_builder = req_builder.override_content_disposition(disp);
        }
        let req = req_builder.await.map_err(map_opendal_err)?;
        convert_presigned(req, ttl, false)
    }

    async fn stat(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
    ) -> Result<ObjectMeta, StorageError> {
        validate_storage_key(key)?;
        let ops = self.operators_for(bucket)?;
        let mut req_builder = ops.storage_op.stat_with(key);
        if let Some(vid) = version_id {
            req_builder = req_builder.version(vid);
        }
        let meta = req_builder.await.map_err(map_opendal_err)?;
        Ok(metadata_to_object_meta(&meta))
    }

    async fn copy(&self, bucket: &str, src_key: &str, dst_key: &str) -> Result<(), StorageError> {
        validate_storage_key(src_key)?;
        validate_storage_key(dst_key)?;
        let ops = self.operators_for(bucket)?;
        // Note: S3 CopyObject does not reliably return VersionId; callers must `stat(dst_key)`.
        ops.storage_op
            .copy(src_key, dst_key)
            .await
            .map(|_| ())
            .map_err(map_opendal_err)
    }

    async fn put_bytes(
        &self,
        bucket: &str,
        key: &str,
        content_type: &str,
        data: Bytes,
    ) -> Result<ObjectMeta, StorageError> {
        validate_storage_key(key)?;
        let data_len = data.len() as u64;
        let ops = self.operators_for(bucket)?;
        let meta = ops
            .storage_op
            .write_with(key, data)
            .content_type(content_type)
            .await
            .map_err(map_opendal_err)?;
        let mut obj_meta = metadata_to_object_meta(&meta);
        if obj_meta.content_length == 0 && data_len > 0 {
            obj_meta.content_length = data_len;
        }
        if obj_meta.content_type.is_none() && !content_type.is_empty() {
            obj_meta.content_type = Some(content_type.to_owned());
        }
        Ok(obj_meta)
    }

    async fn read_bytes(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
    ) -> Result<Bytes, StorageError> {
        validate_storage_key(key)?;
        let ops = self.operators_for(bucket)?;
        let mut req_builder = ops.storage_op.read_with(key);
        if let Some(vid) = version_id {
            req_builder = req_builder.version(vid);
        }
        let buf = req_builder.await.map_err(map_opendal_err)?;
        Ok(buf.to_bytes())
    }

    async fn hard_delete_all_versions(&self, bucket: &str, key: &str) -> Result<u64, StorageError> {
        validate_storage_key(key)?;
        let ops = self.operators_for(bucket)?;

        let mut lister = match ops
            .storage_op
            .lister_with(key)
            .versions(true)
            .deleted(true)
            .await
        {
            Ok(l) => l,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(0),
            Err(err) => return Err(map_opendal_err(err)),
        };

        let mut targets: Vec<Option<String>> = Vec::new();
        loop {
            match lister.try_next().await {
                Ok(Some(entry)) => {
                    // Strict exact equality prevents deleting sibling keys sharing a prefix
                    // (e.g. `foo` must never delete `foo-2` or `foo/bar`).
                    if entry.path() != key {
                        continue;
                    }
                    targets.push(entry.metadata().version().map(str::to_owned));
                }
                Ok(None) => break,
                Err(err) if err.kind() == ErrorKind::NotFound => break,
                Err(err) => return Err(map_opendal_err(err)),
            }
        }

        let mut deleted_count = 0u64;
        for version_id in targets {
            let res = match version_id.as_deref() {
                Some(vid) => ops.storage_op.delete_with(key).version(vid).await,
                None => ops.storage_op.delete(key).await,
            };
            match res {
                Ok(()) => deleted_count += 1,
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => return Err(map_opendal_err(err)),
            }
        }

        Ok(deleted_count)
    }

    async fn health_check(&self, bucket: &str) -> Result<(), StorageError> {
        let ops = self.operators_for(bucket)?;
        match ops.storage_op.check().await {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(map_opendal_err(err)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_config(force_path_style: bool) -> StorageConfig {
        StorageConfig {
            internal_endpoint: "http://s3:9000".to_owned(),
            public_endpoint: "http://localhost:9000".to_owned(),
            region: "us-west-004".to_owned(),
            access_key_id: "test-key-id".to_owned(),
            secret_access_key: "test-secret-key".to_owned(),
            force_path_style,
            default_bucket: "fapi-dev-us-west-004-priv".to_owned(),
            timeout_secs: 10,
            io_timeout_secs: 60,
            max_retries: 3,
        }
    }

    #[tokio::test]
    async fn opendal_builds_dual_operators_and_presigns_against_public_endpoint() {
        let mut registry = Registry::default();
        let store =
            OpenDalStorage::with_prometheus_registry(dummy_config(true), &mut registry).unwrap();

        let put = store
            .presign_put(
                "fapi-dev-us-west-004-priv",
                "staging/proj-1/upl-1",
                "image/png",
                Duration::from_secs(300),
            )
            .await
            .unwrap();
        assert_eq!(put.method, "PUT");
        assert!(put.url.starts_with("http://localhost:9000/fapi-dev-us-west-004-priv/staging/proj-1/upl-1"));
        assert!(!put.headers.keys().any(|k| k.eq_ignore_ascii_case("content-length")));
        assert_eq!(put.headers.get("content-type").map(String::as_str), Some("image/png"));
        assert!(!put.url.contains("x-amz-checksum-"));

        let get = store
            .presign_get(
                "fapi-dev-us-west-004-priv",
                "priv/proj-1/bkt-1/2026/12/file-1",
                Some("v123"),
                Some("attachment; filename=\"test.png\""),
                Duration::from_secs(120),
            )
            .await
            .unwrap();
        assert_eq!(get.method, "GET");
        assert!(get.url.starts_with("http://localhost:9000/"));
        assert!(get.url.contains("versionId=v123"));
        assert!(get.url.contains("response-content-disposition="));

        // Secondary bucket is lazily built and cached.
        let secondary = store
            .presign_get(
                "fapi-dev-us-west-004-pub",
                "pub/proj-1/bkt-2/2026/12/file-2",
                None,
                None,
                Duration::from_secs(60),
            )
            .await
            .unwrap();
        assert!(secondary.url.contains("fapi-dev-us-west-004-pub"));
    }

    #[tokio::test]
    async fn opendal_supports_virtual_host_style_when_force_path_style_false() {
        let store = OpenDalStorage::new(dummy_config(false)).unwrap();
        let put = store
            .presign_put(
                "fapi-dev-us-west-004-priv",
                "staging/p/u",
                "application/pdf",
                Duration::from_secs(60),
            )
            .await
            .unwrap();
        assert!(
            put.url
                .starts_with("http://fapi-dev-us-west-004-priv.localhost:9000/staging/p/u"),
            "unexpected virtual-host URL: {}",
            put.url
        );
    }

    #[test]
    fn opendal_rejects_invalid_config() {
        let mut cfg = dummy_config(true);
        cfg.internal_endpoint = "s3:9000".to_owned();
        assert!(matches!(OpenDalStorage::new(cfg), Err(StorageError::InvalidInput(_))));

        let mut cfg = dummy_config(true);
        cfg.public_endpoint = String::new();
        assert!(matches!(OpenDalStorage::new(cfg), Err(StorageError::InvalidInput(_))));

        let mut cfg = dummy_config(true);
        cfg.region = "  ".to_owned();
        assert!(matches!(OpenDalStorage::new(cfg), Err(StorageError::InvalidInput(_))));

        let mut cfg = dummy_config(true);
        cfg.access_key_id = String::new();
        assert!(matches!(OpenDalStorage::new(cfg), Err(StorageError::InvalidInput(_))));

        let mut cfg = dummy_config(true);
        cfg.secret_access_key = String::new();
        assert!(matches!(OpenDalStorage::new(cfg), Err(StorageError::InvalidInput(_))));

        let mut cfg = dummy_config(true);
        cfg.default_bucket = "bad/bucket".to_owned();
        assert!(matches!(OpenDalStorage::new(cfg), Err(StorageError::InvalidInput(_))));
    }

    #[tokio::test]
    async fn opendal_stub_returns_unsupported() {
        let stub = OpenDalStorage::new_stub();
        assert!(matches!(
            stub.health_check("bucket").await,
            Err(StorageError::Unsupported(_))
        ));
    }
}
