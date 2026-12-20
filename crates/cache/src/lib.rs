//! Small-file hybrid cache trait contract and `foyer` backend stub.
//!
//! Concrete `foyer::HybridCache` implementation lives in Wave 2.

use async_trait::async_trait;
use bytes::Bytes;
use futures::future::BoxFuture;
use std::path::PathBuf;
use thiserror::Error;
use tokio::sync::OwnedSemaphorePermit;
use uuid::Uuid;

/// Error returned by [`SmallFileCache`] operations.
#[derive(Debug, Error)]
pub enum CacheError {
    #[error("cache download concurrency limit reached")]
    Overloaded,

    #[error("cache origin fetch failed: {0}")]
    FetchFailed(String),

    #[error("cache storage error: {0}")]
    Storage(String),

    #[error("cache is closed")]
    Closed,

    #[error("internal cache error: {0}")]
    Internal(String),
}

/// Immutable cache key tying each cached payload to a specific file ID and object version.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub file_id: Uuid,
    pub version_id: Option<String>,
}

impl CacheKey {
    #[must_use]
    pub fn new(file_id: Uuid, version_id: Option<String>) -> Self {
        Self {
            file_id,
            version_id,
        }
    }

    /// Approximate byte weight of the key itself.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        16 + self.version_id.as_deref().map_or(0, str::len)
    }
}

/// Configuration for the `foyer::HybridCache` small-file tier.
#[derive(Debug, Clone)]
pub struct CacheConfig {
    pub dir: PathBuf,
    pub memory_bytes: usize,
    pub disk_bytes: usize,
    pub max_object_bytes: usize,
    pub file_size_bytes: usize,
    /// Must stay `false` on Docker overlay2 / dev filesystems; set `true` only on ext4/xfs/NVMe.
    pub direct_io: bool,
    pub max_inflight_downloads: usize,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            dir: PathBuf::from("/var/lib/file-api/cache"),
            memory_bytes: 512 * 1024 * 1024,
            disk_bytes: 20 * 1024 * 1024 * 1024,
            max_object_bytes: 4 * 1024 * 1024,
            file_size_bytes: 64 * 1024 * 1024,
            direct_io: false,
            max_inflight_downloads: 256,
        }
    }
}

/// RAII permit bounding concurrent in-flight small-file cached downloads.
#[derive(Debug)]
pub struct DownloadGuard {
    _permit: Option<OwnedSemaphorePermit>,
}

impl DownloadGuard {
    #[must_use]
    pub const fn new(permit: OwnedSemaphorePermit) -> Self {
        Self {
            _permit: Some(permit),
        }
    }

    /// Creates a no-op guard for stub/test implementations.
    #[must_use]
    pub const fn noop() -> Self {
        Self { _permit: None }
    }
}

/// Snapshot of cache hit/miss and backpressure counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheStats {
    pub hits: u64,
    pub misses: u64,
    pub inflight_downloads: usize,
    pub max_inflight_downloads: usize,
}

/// Hybrid memory + disk cache abstraction for immutable small objects (`<= max_object_bytes`).
#[async_trait]
pub trait SmallFileCache: Send + Sync {
    /// Returns cached bytes for `key`, coalescing concurrent misses via singleflight.
    async fn get_or_fetch(
        &self,
        key: CacheKey,
        fetcher: Box<dyn FnOnce() -> BoxFuture<'static, Result<Bytes, CacheError>> + Send>,
    ) -> Result<Bytes, CacheError>;

    /// Evicts `key` from memory and disk tiers (best effort).
    async fn remove(&self, key: &CacheKey);

    /// Flushes and closes the cache cleanly during graceful shutdown.
    async fn close(&self) -> Result<(), CacheError>;

    /// Acquires a bounded download permit, returning [`CacheError::Overloaded`] when saturated.
    fn acquire_download_permit(&self) -> Result<DownloadGuard, CacheError>;

    /// Maximum object size eligible for caching in bytes.
    fn max_object_bytes(&self) -> usize;

    /// Returns a point-in-time snapshot of cache counters.
    fn stats(&self) -> CacheStats {
        CacheStats {
            max_inflight_downloads: 0,
            ..CacheStats::default()
        }
    }
}

/// Placeholder stub for the `foyer::HybridCache` implementation.
#[derive(Debug, Clone)]
pub struct FoyerSmallFileCache {
    config: CacheConfig,
}

impl FoyerSmallFileCache {
    /// Creates an unimplemented stub instance for Wave 1 workspace compilation.
    #[must_use]
    pub const fn new_stub(config: CacheConfig) -> Self {
        Self { config }
    }

    #[must_use]
    pub const fn config(&self) -> &CacheConfig {
        &self.config
    }
}

#[async_trait]
impl SmallFileCache for FoyerSmallFileCache {
    async fn get_or_fetch(
        &self,
        _key: CacheKey,
        fetcher: Box<dyn FnOnce() -> BoxFuture<'static, Result<Bytes, CacheError>> + Send>,
    ) -> Result<Bytes, CacheError> {
        fetcher().await
    }

    async fn remove(&self, _key: &CacheKey) {}

    async fn close(&self) -> Result<(), CacheError> {
        Ok(())
    }

    fn acquire_download_permit(&self) -> Result<DownloadGuard, CacheError> {
        Ok(DownloadGuard::noop())
    }

    fn max_object_bytes(&self) -> usize {
        self.config.max_object_bytes
    }

    fn stats(&self) -> CacheStats {
        CacheStats {
            hits: 0,
            misses: 0,
            inflight_downloads: 0,
            max_inflight_downloads: self.config.max_inflight_downloads,
        }
    }
}
