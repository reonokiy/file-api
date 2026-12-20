//! In-memory versioned [`ObjectStorage`] implementation for unit and integration tests.

use crate::{
    sha256_hex, strip_content_length, validate_bucket_name, validate_storage_key, ObjectMeta,
    ObjectStorage, PresignedRequest, StorageError,
};
use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

#[derive(Debug, Clone)]
enum StoredEntry {
    Object {
        version_id: String,
        content_type: String,
        etag: String,
        data: Bytes,
        last_modified: DateTime<Utc>,
    },
    DeleteMarker {
        version_id: String,
    },
}

impl StoredEntry {
    fn meta(&self) -> Option<ObjectMeta> {
        match self {
            Self::Object {
                version_id,
                content_type,
                etag,
                data,
                last_modified,
            } => Some(ObjectMeta {
                content_length: data.len() as u64,
                content_type: Some(content_type.clone()),
                etag: Some(etag.clone()),
                version_id: Some(version_id.clone()),
                last_modified: Some(*last_modified),
            }),
            Self::DeleteMarker { .. } => None,
        }
    }

    fn version_id(&self) -> &str {
        match self {
            Self::Object { version_id, .. } | Self::DeleteMarker { version_id } => version_id,
        }
    }
}

#[derive(Default)]
struct MemoryInner {
    next_version: AtomicU64,
    healthy: AtomicBool,
    buckets: RwLock<HashMap<String, BTreeMap<String, Vec<StoredEntry>>>>,
}

/// Thread-safe, versioned in-memory object store supporting copy, delete markers,
/// prefix-safe hard deletion, and deterministic presign stubs.
#[derive(Clone)]
pub struct MemoryStorage {
    inner: Arc<MemoryInner>,
}

impl Default for MemoryStorage {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for MemoryStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryStorage")
            .field("healthy", &self.inner.healthy.load(Ordering::Relaxed))
            .finish()
    }
}

impl MemoryStorage {
    /// Creates an empty, healthy in-memory object store.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(MemoryInner {
                next_version: AtomicU64::new(1),
                healthy: AtomicBool::new(true),
                buckets: RwLock::new(HashMap::new()),
            }),
        }
    }

    /// Controls whether [`ObjectStorage::health_check`] succeeds or returns a temporary error.
    pub fn set_healthy(&self, healthy: bool) {
        self.inner.healthy.store(healthy, Ordering::Relaxed);
    }

    /// Appends a synthetic S3 delete marker for `key` (useful for testing hard-delete cleanup).
    pub fn insert_delete_marker(&self, bucket: &str, key: &str) -> Result<String, StorageError> {
        validate_bucket_name(bucket)?;
        validate_storage_key(key)?;
        let vid = self.next_version_id();
        let mut buckets = self
            .inner
            .buckets
            .write()
            .map_err(|_| StorageError::Internal("memory storage lock poisoned".to_owned()))?;
        buckets
            .entry(bucket.to_owned())
            .or_default()
            .entry(key.to_owned())
            .or_default()
            .push(StoredEntry::DeleteMarker {
                version_id: vid.clone(),
            });
        Ok(vid)
    }

    /// Returns the total number of retained versions and delete markers for exact `key`.
    #[must_use]
    pub fn version_count(&self, bucket: &str, key: &str) -> usize {
        self.inner
            .buckets
            .read()
            .ok()
            .and_then(|buckets| buckets.get(bucket).and_then(|b| b.get(key)).map(Vec::len))
            .unwrap_or(0)
    }

    /// Returns `true` if exact `key` currently has a non-delete-marker latest version.
    #[must_use]
    pub fn object_exists(&self, bucket: &str, key: &str) -> bool {
        self.inner
            .buckets
            .read()
            .ok()
            .and_then(|buckets| {
                buckets
                    .get(bucket)
                    .and_then(|b| b.get(key))
                    .and_then(|versions| versions.last())
                    .map(|entry| matches!(entry, StoredEntry::Object { .. }))
            })
            .unwrap_or(false)
    }

    fn next_version_id(&self) -> String {
        let seq = self.inner.next_version.fetch_add(1, Ordering::Relaxed);
        format!("mem-v{seq}")
    }

    fn find_entry(
        buckets: &HashMap<String, BTreeMap<String, Vec<StoredEntry>>>,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
    ) -> Result<StoredEntry, StorageError> {
        let versions = buckets
            .get(bucket)
            .and_then(|b| b.get(key))
            .ok_or_else(|| StorageError::NotFound(format!("{bucket}/{key}")))?;

        let entry = match version_id {
            Some(vid) => versions
                .iter()
                .find(|e| e.version_id() == vid)
                .ok_or_else(|| StorageError::NotFound(format!("{bucket}/{key}@{vid}")))?,
            None => versions
                .last()
                .ok_or_else(|| StorageError::NotFound(format!("{bucket}/{key}")))?,
        };

        match entry {
            StoredEntry::Object { .. } => Ok(entry.clone()),
            StoredEntry::DeleteMarker { .. } => {
                Err(StorageError::NotFound(format!("{bucket}/{key}")))
            }
        }
    }
}

#[async_trait]
impl ObjectStorage for MemoryStorage {
    async fn presign_put(
        &self,
        bucket: &str,
        key: &str,
        content_type: &str,
        ttl: Duration,
    ) -> Result<PresignedRequest, StorageError> {
        validate_bucket_name(bucket)?;
        validate_storage_key(key)?;
        if ttl.is_zero() {
            return Err(StorageError::InvalidInput(
                "presign TTL must be greater than zero".to_owned(),
            ));
        }

        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_owned(), content_type.to_owned());
        // Mirror OpenDalStorage behavior by stripping Content-Length even if present.
        headers.insert("content-length".to_owned(), "0".to_owned());
        strip_content_length(&mut headers);

        let delta = chrono::Duration::from_std(ttl)
            .map_err(|err| StorageError::InvalidInput(format!("invalid presign TTL: {err}")))?;

        Ok(PresignedRequest {
            method: "PUT".to_owned(),
            url: format!(
                "https://memory.local/{bucket}/{key}?X-Amz-Expires={}&X-Amz-Signature=memory-put",
                ttl.as_secs()
            ),
            headers,
            expires_at: Utc::now() + delta,
        })
    }

    async fn presign_get(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
        content_disposition: Option<&str>,
        ttl: Duration,
    ) -> Result<PresignedRequest, StorageError> {
        validate_bucket_name(bucket)?;
        validate_storage_key(key)?;
        if ttl.is_zero() {
            return Err(StorageError::InvalidInput(
                "presign TTL must be greater than zero".to_owned(),
            ));
        }

        let mut query = vec![
            format!("X-Amz-Expires={}", ttl.as_secs()),
            "X-Amz-Signature=memory-get".to_owned(),
        ];
        if let Some(vid) = version_id {
            query.push(format!("versionId={}", percent_encode_query(vid)));
        }
        if let Some(disp) = content_disposition {
            query.push(format!(
                "response-content-disposition={}",
                percent_encode_query(disp)
            ));
        }

        let delta = chrono::Duration::from_std(ttl)
            .map_err(|err| StorageError::InvalidInput(format!("invalid presign TTL: {err}")))?;

        Ok(PresignedRequest {
            method: "GET".to_owned(),
            url: format!("https://memory.local/{bucket}/{key}?{}", query.join("&")),
            headers: BTreeMap::new(),
            expires_at: Utc::now() + delta,
        })
    }

    async fn stat(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
    ) -> Result<ObjectMeta, StorageError> {
        validate_bucket_name(bucket)?;
        validate_storage_key(key)?;
        let buckets = self
            .inner
            .buckets
            .read()
            .map_err(|_| StorageError::Internal("memory storage lock poisoned".to_owned()))?;
        let entry = Self::find_entry(&buckets, bucket, key, version_id)?;
        entry
            .meta()
            .ok_or_else(|| StorageError::NotFound(format!("{bucket}/{key}")))
    }

    async fn copy(&self, bucket: &str, src_key: &str, dst_key: &str) -> Result<(), StorageError> {
        validate_bucket_name(bucket)?;
        validate_storage_key(src_key)?;
        validate_storage_key(dst_key)?;
        let mut buckets = self
            .inner
            .buckets
            .write()
            .map_err(|_| StorageError::Internal("memory storage lock poisoned".to_owned()))?;
        let src = Self::find_entry(&buckets, bucket, src_key, None)?;
        let StoredEntry::Object {
            content_type,
            etag,
            data,
            ..
        } = src
        else {
            return Err(StorageError::NotFound(format!("{bucket}/{src_key}")));
        };

        let new_entry = StoredEntry::Object {
            version_id: self.next_version_id(),
            content_type,
            etag,
            data,
            last_modified: Utc::now(),
        };
        buckets
            .entry(bucket.to_owned())
            .or_default()
            .entry(dst_key.to_owned())
            .or_default()
            .push(new_entry);
        Ok(())
    }

    async fn put_bytes(
        &self,
        bucket: &str,
        key: &str,
        content_type: &str,
        data: Bytes,
    ) -> Result<ObjectMeta, StorageError> {
        validate_bucket_name(bucket)?;
        validate_storage_key(key)?;
        let etag = format!("\"{}\"", &sha256_hex(&data)[..32]);
        let version_id = self.next_version_id();
        let last_modified = Utc::now();
        let entry = StoredEntry::Object {
            version_id: version_id.clone(),
            content_type: content_type.to_owned(),
            etag: etag.clone(),
            data: data.clone(),
            last_modified,
        };

        let mut buckets = self
            .inner
            .buckets
            .write()
            .map_err(|_| StorageError::Internal("memory storage lock poisoned".to_owned()))?;
        buckets
            .entry(bucket.to_owned())
            .or_default()
            .entry(key.to_owned())
            .or_default()
            .push(entry);

        Ok(ObjectMeta {
            content_length: data.len() as u64,
            content_type: Some(content_type.to_owned()),
            etag: Some(etag),
            version_id: Some(version_id),
            last_modified: Some(last_modified),
        })
    }

    async fn read_bytes(
        &self,
        bucket: &str,
        key: &str,
        version_id: Option<&str>,
    ) -> Result<Bytes, StorageError> {
        validate_bucket_name(bucket)?;
        validate_storage_key(key)?;
        let buckets = self
            .inner
            .buckets
            .read()
            .map_err(|_| StorageError::Internal("memory storage lock poisoned".to_owned()))?;
        match Self::find_entry(&buckets, bucket, key, version_id)? {
            StoredEntry::Object { data, .. } => Ok(data),
            StoredEntry::DeleteMarker { .. } => {
                Err(StorageError::NotFound(format!("{bucket}/{key}")))
            }
        }
    }

    async fn hard_delete_all_versions(&self, bucket: &str, key: &str) -> Result<u64, StorageError> {
        validate_bucket_name(bucket)?;
        validate_storage_key(key)?;
        let mut buckets = self
            .inner
            .buckets
            .write()
            .map_err(|_| StorageError::Internal("memory storage lock poisoned".to_owned()))?;
        let Some(entries) = buckets.get_mut(bucket) else {
            return Ok(0);
        };
        // Exact BTreeMap key lookup enforces `entry.path() == key` semantics:
        // sibling keys like `foo-2` or `foo/bar` are never touched.
        Ok(entries.remove(key).map_or(0, |v| v.len() as u64))
    }

    async fn health_check(&self, bucket: &str) -> Result<(), StorageError> {
        validate_bucket_name(bucket)?;
        if self.inner.healthy.load(Ordering::Relaxed) {
            Ok(())
        } else {
            Err(StorageError::Temporary(format!(
                "memory storage marked unhealthy for bucket '{bucket}'"
            )))
        }
    }
}

fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{byte:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn memory_storage_versions_copy_and_pinning() {
        let store = MemoryStorage::new();
        let bkt = "test-bucket";

        let m1 = store
            .put_bytes(bkt, "staging/p/u", "text/plain", Bytes::from_static(b"v1"))
            .await
            .unwrap();
        let m2 = store
            .put_bytes(bkt, "staging/p/u", "text/plain", Bytes::from_static(b"v2-longer"))
            .await
            .unwrap();
        assert_ne!(m1.version_id, m2.version_id);
        assert_eq!(store.version_count(bkt, "staging/p/u"), 2);

        assert_eq!(
            store
                .read_bytes(bkt, "staging/p/u", m1.version_id.as_deref())
                .await
                .unwrap(),
            Bytes::from_static(b"v1")
        );
        assert_eq!(
            store.read_bytes(bkt, "staging/p/u", None).await.unwrap(),
            Bytes::from_static(b"v2-longer")
        );

        store
            .copy(bkt, "staging/p/u", "priv/p/b/2026/12/f1")
            .await
            .unwrap();
        let copied = store
            .stat(bkt, "priv/p/b/2026/12/f1", None)
            .await
            .unwrap();
        assert_eq!(copied.content_length, 9);
        assert_eq!(copied.content_type.as_deref(), Some("text/plain"));
        assert!(copied.version_id.is_some());
    }

    #[tokio::test]
    async fn memory_storage_hard_delete_removes_versions_and_markers_without_prefix_collateral() {
        let store = MemoryStorage::new();
        let bkt = "test-bucket";

        let v1 = store
            .put_bytes(bkt, "foo", "application/octet-stream", Bytes::from_static(b"one"))
            .await
            .unwrap()
            .version_id
            .unwrap();
        store
            .put_bytes(bkt, "foo", "application/octet-stream", Bytes::from_static(b"two"))
            .await
            .unwrap();
        store.insert_delete_marker(bkt, "foo").unwrap();

        // Sibling keys sharing prefix `foo` must survive.
        store
            .put_bytes(bkt, "foo-2", "text/plain", Bytes::from_static(b"sibling-dash"))
            .await
            .unwrap();
        store
            .put_bytes(bkt, "foo/bar", "text/plain", Bytes::from_static(b"sibling-slash"))
            .await
            .unwrap();

        // Latest read on `foo` sees delete marker -> NotFound, while pinned v1 still exists.
        assert!(matches!(
            store.stat(bkt, "foo", None).await,
            Err(StorageError::NotFound(_))
        ));
        assert_eq!(
            store.read_bytes(bkt, "foo", Some(&v1)).await.unwrap(),
            Bytes::from_static(b"one")
        );

        let removed = store.hard_delete_all_versions(bkt, "foo").await.unwrap();
        assert_eq!(removed, 3);
        assert_eq!(store.version_count(bkt, "foo"), 0);
        // Idempotent second call.
        assert_eq!(store.hard_delete_all_versions(bkt, "foo").await.unwrap(), 0);
        // Siblings untouched.
        assert!(store.object_exists(bkt, "foo-2"));
        assert!(store.object_exists(bkt, "foo/bar"));
    }

    #[tokio::test]
    async fn memory_storage_presign_and_health_check() {
        let store = MemoryStorage::new();
        let put = store
            .presign_put("bkt", "staging/1/2", "image/webp", Duration::from_secs(60))
            .await
            .unwrap();
        assert_eq!(put.method, "PUT");
        assert!(!put.headers.contains_key("content-length"));
        assert_eq!(put.headers.get("content-type").map(String::as_str), Some("image/webp"));

        let get = store
            .presign_get(
                "bkt",
                "pub/1/2",
                Some("mem-v1"),
                Some("inline; filename=\"a.webp\""),
                Duration::from_secs(60),
            )
            .await
            .unwrap();
        assert_eq!(get.method, "GET");
        assert!(get.url.contains("versionId=mem-v1"));
        assert!(get.url.contains("response-content-disposition="));

        store.health_check("bkt").await.unwrap();
        store.set_healthy(false);
        assert!(store.health_check("bkt").await.unwrap_err().is_temporary());
    }
}
