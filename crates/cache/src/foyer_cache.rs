//! `foyer 0.22.6` hybrid memory + disk cache backend and no-op fallback.
//!
//! Note: `foyer 0.22.6` unified disk caching into [`BlockEngineConfig`] (replacing the older
//! `Engine::Mixed` enum). `FsDeviceBuilder` uses buffered I/O via `PsyncIoEngineConfig` when
//! `direct_io` is `false` (required for Docker `overlay2` and tmpfs test directories).

use crate::{CacheConfig, CacheError, CacheKey, CacheStats, DownloadGuard, SmallFileCache};
use async_trait::async_trait;
use bytes::Bytes;
use foyer::{
    BlockEngineConfig, Code, Compression, DeviceBuilder, Event, EventListener, FsDeviceBuilder,
    HybridCache, HybridCacheBuilder, HybridCachePolicy, HybridCacheProperties, Key, Location,
    PsyncIoEngineConfig, RecoverMode, Source, Statistics, StorageFilter, StorageFilterCondition,
    StorageFilterResult, Value,
};
use futures::future::BoxFuture;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::Semaphore;
use uuid::Uuid;

const PAGE_BYTES: usize = 4096;
const MAX_VERSION_ID_LEN: usize = 1024;
const MAX_KEY_OVERHEAD_BYTES: usize = 16 + 1 + 4 + MAX_VERSION_ID_LEN;
const DEFAULT_BUFFER_POOL_BYTES: usize = 16 * 1024 * 1024;

impl Code for CacheKey {
    fn encode(&self, writer: &mut impl Write) -> foyer::Result<()> {
        writer
            .write_all(self.file_id.as_bytes())
            .map_err(foyer::Error::io_error)?;
        match &self.version_id {
            None => writer.write_all(&[0u8]).map_err(foyer::Error::io_error)?,
            Some(vid) => {
                let bytes = vid.as_bytes();
                let len = u32::try_from(bytes.len()).map_err(|_| {
                    foyer::Error::io_error(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "cache key version_id exceeds u32::MAX",
                    ))
                })?;
                writer.write_all(&[1u8]).map_err(foyer::Error::io_error)?;
                writer
                    .write_all(&len.to_le_bytes())
                    .map_err(foyer::Error::io_error)?;
                writer.write_all(bytes).map_err(foyer::Error::io_error)?;
            }
        }
        Ok(())
    }

    fn decode(reader: &mut impl Read) -> foyer::Result<Self> {
        let mut id_bytes = [0u8; 16];
        reader
            .read_exact(&mut id_bytes)
            .map_err(foyer::Error::io_error)?;
        let mut tag = [0u8; 1];
        reader.read_exact(&mut tag).map_err(foyer::Error::io_error)?;
        let version_id = match tag[0] {
            0 => None,
            1 => {
                let mut len_bytes = [0u8; 4];
                reader
                    .read_exact(&mut len_bytes)
                    .map_err(foyer::Error::io_error)?;
                let len = u32::from_le_bytes(len_bytes) as usize;
                if len > MAX_VERSION_ID_LEN {
                    return Err(foyer::Error::io_error(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "cache key version_id exceeds safety limit",
                    )));
                }
                let mut buf = vec![0u8; len];
                reader.read_exact(&mut buf).map_err(foyer::Error::io_error)?;
                let s = String::from_utf8(buf).map_err(|err| {
                    foyer::Error::io_error(io::Error::new(io::ErrorKind::InvalidData, err))
                })?;
                Some(s)
            }
            _ => {
                return Err(foyer::Error::io_error(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid cache key version_id tag",
                )));
            }
        };
        Ok(Self {
            file_id: Uuid::from_bytes(id_bytes),
            version_id,
        })
    }

    fn estimated_size(&self) -> usize {
        self.encoded_len()
    }
}

#[derive(Debug, Default)]
struct CacheCounters {
    hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
}

struct EvictionListener {
    counters: Arc<CacheCounters>,
}

impl EventListener for EvictionListener {
    type Key = CacheKey;
    type Value = Bytes;

    fn on_leave(&self, reason: Event, _key: &Self::Key, _value: &Self::Value)
    where
        Self::Key: Key,
        Self::Value: Value,
    {
        if matches!(reason, Event::Evict) {
            self.counters.evictions.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[derive(Debug)]
struct MaxEntrySizeCondition {
    max_encoded_bytes: usize,
}

impl StorageFilterCondition for MaxEntrySizeCondition {
    fn filter(
        &self,
        _stats: &Arc<Statistics>,
        _hash: u64,
        estimated_size: usize,
    ) -> StorageFilterResult {
        if estimated_size <= self.max_encoded_bytes {
            StorageFilterResult::Admit
        } else {
            StorageFilterResult::Reject
        }
    }
}

const fn align_down_page(value: usize) -> usize {
    value - (value % PAGE_BYTES)
}

const fn align_up_page(value: usize) -> usize {
    let rem = value % PAGE_BYTES;
    if rem == 0 {
        value
    } else {
        value.saturating_add(PAGE_BYTES - rem)
    }
}

/// Hybrid memory + disk cache backed by `foyer 0.22.6` [`HybridCache`].
#[derive(Clone)]
pub struct FoyerSmallFileCache {
    config: CacheConfig,
    cache: Option<HybridCache<CacheKey, Bytes>>,
    counters: Arc<CacheCounters>,
    download_semaphore: Arc<Semaphore>,
    closed: Arc<AtomicBool>,
}

impl std::fmt::Debug for FoyerSmallFileCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FoyerSmallFileCache")
            .field("config", &self.config)
            .field("stub", &self.cache.is_none())
            .field("closed", &self.closed.load(Ordering::Relaxed))
            .finish()
    }
}

impl FoyerSmallFileCache {
    /// Opens (or recovers with [`RecoverMode::Quiet`]) a `foyer::HybridCache` at `config.dir`.
    pub async fn open(config: CacheConfig) -> Result<Self, CacheError> {
        let memory_bytes = config.memory_bytes.max(1);
        let max_object_bytes = config.max_object_bytes;
        let max_inflight = config.max_inflight_downloads.max(1);
        let counters = Arc::new(CacheCounters::default());

        let base = HybridCacheBuilder::new()
            .with_name("file_api_small_files")
            .with_policy(HybridCachePolicy::WriteOnEviction)
            .with_flush_on_close(true)
            .with_event_listener(Arc::new(EvictionListener {
                counters: counters.clone(),
            }))
            .memory(memory_bytes)
            .with_weighter(|k: &CacheKey, v: &Bytes| k.encoded_len().saturating_add(v.len()))
            .with_filter(move |_k: &CacheKey, v: &Bytes| v.len() <= max_object_bytes)
            .storage();

        let disk_bytes = align_down_page(config.disk_bytes);
        let cache = if disk_bytes >= PAGE_BYTES {
            tokio::fs::create_dir_all(&config.dir)
                .await
                .map_err(|err| CacheError::Storage(format!("create cache dir failed: {err}")))?;

            let mut device_builder = FsDeviceBuilder::new(&config.dir).with_capacity(disk_bytes);
            #[cfg(target_os = "linux")]
            {
                device_builder = device_builder.with_direct(config.direct_io);
            }
            let device = device_builder
                .build()
                .map_err(|err| CacheError::Storage(format!("build cache device failed: {err}")))?;

            // Keep block size far larger than max_object_bytes in production (e.g. 64 MiB),
            // while clamping cleanly for small disk capacities in unit tests.
            let max_block = if disk_bytes >= PAGE_BYTES * 2 {
                align_down_page(disk_bytes / 2).max(PAGE_BYTES)
            } else {
                PAGE_BYTES
            };
            let desired_block = align_up_page(config.file_size_bytes.max(PAGE_BYTES));
            let block_size = desired_block.min(max_block);
            let buffer_pool_size = DEFAULT_BUFFER_POOL_BYTES.min(disk_bytes).max(block_size);
            let submit_threshold = DEFAULT_BUFFER_POOL_BYTES.min(disk_bytes).max(block_size);

            let engine_config = BlockEngineConfig::new(device)
                .with_block_size(block_size)
                .with_buffer_pool_size(buffer_pool_size)
                .with_submit_queue_size_threshold(submit_threshold)
                .with_admission_filter(StorageFilter::new().with_condition(MaxEntrySizeCondition {
                    max_encoded_bytes: max_object_bytes.saturating_add(MAX_KEY_OVERHEAD_BYTES),
                }));

            base.with_io_engine_config(PsyncIoEngineConfig::new())
                .with_engine_config(engine_config)
                .with_recover_mode(RecoverMode::Quiet)
                .with_compression(Compression::None)
                .build()
                .await
                .map_err(|err| CacheError::Storage(format!("open foyer cache failed: {err}")))?
        } else {
            base.with_recover_mode(RecoverMode::Quiet)
                .with_compression(Compression::None)
                .build()
                .await
                .map_err(|err| CacheError::Storage(format!("open memory-only foyer cache failed: {err}")))?
        };

        Ok(Self {
            config,
            cache: Some(cache),
            counters,
            download_semaphore: Arc::new(Semaphore::new(max_inflight)),
            closed: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Creates a pass-through stub instance kept for backwards compatibility with Wave 1 callers.
    #[must_use]
    pub fn new_stub(config: CacheConfig) -> Self {
        let max_inflight = config.max_inflight_downloads.max(1);
        Self {
            config,
            cache: None,
            counters: Arc::new(CacheCounters::default()),
            download_semaphore: Arc::new(Semaphore::new(max_inflight)),
            closed: Arc::new(AtomicBool::new(false)),
        }
    }

    #[must_use]
    pub const fn config(&self) -> &CacheConfig {
        &self.config
    }

    /// Returns `true` when the underlying disk tier is active.
    #[must_use]
    pub fn is_hybrid(&self) -> bool {
        self.cache.as_ref().is_some_and(HybridCache::is_hybrid)
    }

    /// Flushes in-memory entries to disk without closing the cache.
    pub async fn flush_memory_to_disk(&self) {
        if let Some(cache) = &self.cache {
            if cache.is_hybrid() {
                cache.flush_if(|_, _| true).await;
            }
        }
    }
}

#[async_trait]
impl SmallFileCache for FoyerSmallFileCache {
    async fn get_or_fetch(
        &self,
        key: CacheKey,
        fetcher: Box<dyn FnOnce() -> BoxFuture<'static, Result<Bytes, CacheError>> + Send>,
    ) -> Result<Bytes, CacheError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(CacheError::Closed);
        }

        let Some(cache) = &self.cache else {
            self.counters.misses.fetch_add(1, Ordering::Relaxed);
            return fetcher().await;
        };

        // Wrap `fetcher()` inside the returned async block because foyer eagerly invokes the
        // outer closure to construct the future, and only polls it on a cache miss.
        // Mark oversized payloads `Location::InMem` so `HybridCachePipe` never enqueues them into
        // the disk keeper, then drop+remove them from the memory shard map as well.
        let max_object_bytes = self.config.max_object_bytes;
        let entry = cache
            .get_or_fetch(&key, move || async move {
                let bytes = fetcher().await?;
                let props = if bytes.len() > max_object_bytes {
                    HybridCacheProperties::default().with_location(Location::InMem)
                } else {
                    HybridCacheProperties::default()
                };
                Ok::<_, CacheError>((bytes, props))
            })
            .await
            .map_err(|err| CacheError::FetchFailed(err.to_string()))?;

        match entry.source() {
            Source::Outer => {
                self.counters.misses.fetch_add(1, Ordering::Relaxed);
            }
            Source::Memory | Source::Disk => {
                self.counters.hits.fetch_add(1, Ordering::Relaxed);
            }
        }

        let value = entry.value().clone();
        drop(entry);
        if value.len() > self.config.max_object_bytes {
            // Drop `entry` BEFORE calling `remove`: `foyer 0.22.6` marks filter-rejected entries
            // as phantom and `RawCacheEntry::drop` forwards them to `pipe.send` on refcount 0.
            // Removing afterwards guarantees oversized payloads are absent from both tiers.
            cache.remove(&key);
        }

        Ok(value)
    }

    async fn remove(&self, key: &CacheKey) {
        if let Some(cache) = &self.cache {
            cache.remove(key);
        }
    }

    async fn close(&self) -> Result<(), CacheError> {
        if self.closed.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        if let Some(cache) = &self.cache {
            cache
                .close()
                .await
                .map_err(|err| CacheError::Storage(format!("close foyer cache failed: {err}")))?;
        }
        Ok(())
    }

    fn acquire_download_permit(&self) -> Result<DownloadGuard, CacheError> {
        self.download_semaphore
            .clone()
            .try_acquire_owned()
            .map(DownloadGuard::new)
            .map_err(|_| CacheError::Overloaded)
    }

    fn max_object_bytes(&self) -> usize {
        self.config.max_object_bytes
    }

    fn stats(&self) -> CacheStats {
        let max_inflight = self.config.max_inflight_downloads.max(1);
        let inflight = max_inflight.saturating_sub(self.download_semaphore.available_permits());
        let memory_bytes = self
            .cache
            .as_ref()
            .map_or(0, |c| c.memory().usage() as u64);

        CacheStats {
            hits: self.counters.hits.load(Ordering::Relaxed),
            misses: self.counters.misses.load(Ordering::Relaxed),
            evictions: self.counters.evictions.load(Ordering::Relaxed),
            memory_bytes,
            inflight_downloads: inflight,
            max_inflight_downloads: max_inflight,
        }
    }
}

/// No-op [`SmallFileCache`] for cache-disabled deployments and unit tests.
#[derive(Debug, Clone)]
pub struct NoopSmallFileCache {
    max_object_bytes: usize,
    max_inflight_downloads: usize,
    download_semaphore: Arc<Semaphore>,
    misses: Arc<AtomicU64>,
    closed: Arc<AtomicBool>,
}

impl NoopSmallFileCache {
    #[must_use]
    pub fn new(max_object_bytes: usize, max_inflight_downloads: usize) -> Self {
        let max_inflight = max_inflight_downloads.max(1);
        Self {
            max_object_bytes,
            max_inflight_downloads: max_inflight,
            download_semaphore: Arc::new(Semaphore::new(max_inflight)),
            misses: Arc::new(AtomicU64::new(0)),
            closed: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl Default for NoopSmallFileCache {
    fn default() -> Self {
        let cfg = CacheConfig::default();
        Self::new(cfg.max_object_bytes, cfg.max_inflight_downloads)
    }
}

#[async_trait]
impl SmallFileCache for NoopSmallFileCache {
    async fn get_or_fetch(
        &self,
        _key: CacheKey,
        fetcher: Box<dyn FnOnce() -> BoxFuture<'static, Result<Bytes, CacheError>> + Send>,
    ) -> Result<Bytes, CacheError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(CacheError::Closed);
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
        fetcher().await
    }

    async fn remove(&self, _key: &CacheKey) {}

    async fn close(&self) -> Result<(), CacheError> {
        self.closed.store(true, Ordering::Release);
        Ok(())
    }

    fn acquire_download_permit(&self) -> Result<DownloadGuard, CacheError> {
        self.download_semaphore
            .clone()
            .try_acquire_owned()
            .map(DownloadGuard::new)
            .map_err(|_| CacheError::Overloaded)
    }

    fn max_object_bytes(&self) -> usize {
        self.max_object_bytes
    }

    fn stats(&self) -> CacheStats {
        let inflight = self
            .max_inflight_downloads
            .saturating_sub(self.download_semaphore.available_permits());
        CacheStats {
            hits: 0,
            misses: self.misses.load(Ordering::Relaxed),
            evictions: 0,
            memory_bytes: 0,
            inflight_downloads: inflight,
            max_inflight_downloads: self.max_inflight_downloads,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::FutureExt;
    use std::sync::atomic::AtomicUsize;

    fn test_config(dir: &std::path::Path, max_object_bytes: usize) -> CacheConfig {
        CacheConfig {
            dir: dir.to_path_buf(),
            memory_bytes: 256 * 1024,
            disk_bytes: 2 * 1024 * 1024,
            max_object_bytes,
            file_size_bytes: 512 * 1024,
            direct_io: false,
            max_inflight_downloads: 2,
        }
    }

    #[tokio::test]
    async fn foyer_cache_roundtrip_singleflight_remove_and_reopen() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = test_config(tmp.path(), 64 * 1024);
        let cache = FoyerSmallFileCache::open(cfg.clone()).await.unwrap();
        assert!(cache.is_hybrid());

        // Concurrent cold misses for the same key must coalesce via singleflight.
        let key = CacheKey::new(Uuid::new_v4(), Some("v1".to_owned()));
        let fetch_calls = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let cache = cache.clone();
            let key = key.clone();
            let calls = fetch_calls.clone();
            tasks.push(tokio::spawn(async move {
                cache
                    .get_or_fetch(
                        key,
                        Box::new(move || {
                            async move {
                                calls.fetch_add(1, Ordering::SeqCst);
                                tokio::time::sleep(std::time::Duration::from_millis(40)).await;
                                Ok(Bytes::from_static(b"coalesced-payload"))
                            }
                            .boxed()
                        }),
                    )
                    .await
                    .unwrap()
            }));
        }
        for task in tasks {
            assert_eq!(task.await.unwrap(), Bytes::from_static(b"coalesced-payload"));
        }
        assert_eq!(fetch_calls.load(Ordering::SeqCst), 1);

        // Warm hit does not call fetcher.
        let hit_calls = Arc::new(AtomicUsize::new(0));
        let hc = hit_calls.clone();
        let got = cache
            .get_or_fetch(
                key.clone(),
                Box::new(move || {
                    async move {
                        hc.fetch_add(1, Ordering::SeqCst);
                        Ok(Bytes::from_static(b"should-not-run"))
                    }
                    .boxed()
                }),
            )
            .await
            .unwrap();
        assert_eq!(got, Bytes::from_static(b"coalesced-payload"));
        assert_eq!(hit_calls.load(Ordering::SeqCst), 0);

        let stats = cache.stats();
        // All 8 concurrent cold callers observed `Source::Outer` (matching foyer's `hybrid_miss`),
        // while singleflight coalesced them into exactly 1 origin fetch above.
        assert_eq!(stats.misses, 8);
        assert_eq!(stats.hits, 1);

        // Close flushes in-memory entry to disk; reopen recovers it without hitting origin.
        cache.close().await.unwrap();
        assert!(matches!(
            cache
                .get_or_fetch(
                    key.clone(),
                    Box::new(|| async { Ok(Bytes::new()) }.boxed()),
                )
                .await,
            Err(CacheError::Closed)
        ));

        let reopened = FoyerSmallFileCache::open(cfg).await.unwrap();
        let recover_calls = Arc::new(AtomicUsize::new(0));
        let rc = recover_calls.clone();
        let recovered = reopened
            .get_or_fetch(
                key.clone(),
                Box::new(move || {
                    async move {
                        rc.fetch_add(1, Ordering::SeqCst);
                        Ok(Bytes::from_static(b"origin-after-reopen"))
                    }
                    .boxed()
                }),
            )
            .await
            .unwrap();
        assert_eq!(recovered, Bytes::from_static(b"coalesced-payload"));
        assert_eq!(recover_calls.load(Ordering::SeqCst), 0);

        // Remove evicts entry so next read fetches fresh payload.
        reopened.remove(&key).await;
        let after_remove = reopened
            .get_or_fetch(
                key,
                Box::new(|| async { Ok(Bytes::from_static(b"refetched")) }.boxed()),
            )
            .await
            .unwrap();
        assert_eq!(after_remove, Bytes::from_static(b"refetched"));
        reopened.close().await.unwrap();
    }

    #[tokio::test]
    async fn foyer_cache_skips_oversized_objects_and_enforces_permits() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = FoyerSmallFileCache::open(test_config(tmp.path(), 16)).await.unwrap();

        let key = CacheKey::new(Uuid::new_v4(), None);
        let calls = Arc::new(AtomicUsize::new(0));

        for _ in 0..2 {
            let c = calls.clone();
            let got = cache
                .get_or_fetch(
                    key.clone(),
                    Box::new(move || {
                        async move {
                            c.fetch_add(1, Ordering::SeqCst);
                            Ok(Bytes::from(vec![7u8; 32]))
                        }
                        .boxed()
                    }),
                )
                .await
                .unwrap();
            assert_eq!(got.len(), 32);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        let g1 = cache.acquire_download_permit().unwrap();
        let g2 = cache.acquire_download_permit().unwrap();
        assert_eq!(cache.stats().inflight_downloads, 2);
        assert!(matches!(
            cache.acquire_download_permit(),
            Err(CacheError::Overloaded)
        ));
        drop(g1);
        assert_eq!(cache.stats().inflight_downloads, 1);
        drop(g2);
        assert_eq!(cache.stats().inflight_downloads, 0);

        cache.close().await.unwrap();
    }

    #[tokio::test]
    async fn noop_cache_bypasses_storage_and_bounds_permits() {
        let cache = NoopSmallFileCache::new(1024, 1);
        let key = CacheKey::new(Uuid::new_v4(), None);
        let out = cache
            .get_or_fetch(
                key,
                Box::new(|| async { Ok(Bytes::from_static(b"direct")) }.boxed()),
            )
            .await
            .unwrap();
        assert_eq!(out, Bytes::from_static(b"direct"));
        assert_eq!(cache.stats().misses, 1);

        let _g = cache.acquire_download_permit().unwrap();
        assert!(matches!(
            cache.acquire_download_permit(),
            Err(CacheError::Overloaded)
        ));
    }

    #[test]
    fn cache_key_code_roundtrip_and_rejects_corrupt_tag() {
        let k1 = CacheKey::new(Uuid::new_v4(), Some("ver-42".to_owned()));
        let mut buf = Vec::new();
        k1.encode(&mut buf).unwrap();
        assert_eq!(CacheKey::decode(&mut buf.as_slice()).unwrap(), k1);

        let k2 = CacheKey::new(Uuid::new_v4(), None);
        let mut buf2 = Vec::new();
        k2.encode(&mut buf2).unwrap();
        assert_eq!(CacheKey::decode(&mut buf2.as_slice()).unwrap(), k2);

        let mut bad = vec![0u8; 16];
        bad.push(9u8);
        assert!(CacheKey::decode(&mut bad.as_slice()).is_err());
    }
}
