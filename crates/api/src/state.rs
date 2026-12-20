//! Shared application state and HTTP header/cookie constants.

use cache::SmallFileCache;
use file_api_core::{
    AclService, AdminDashboardService, ApiKeyService, AppConfig, AuditService, AuthService,
    DownloadUrlSigner, FsService, IdempotencyService, OidcService, QuotaService, UploadService,
    UserService,
};
use prometheus_client::registry::Registry;
use sqlx::PgPool;
use std::sync::Arc;
use std::time::{Duration, Instant};
use storage::ObjectStorage;
use tokio::sync::RwLock;

/// Session cookie name for human session authentication (`admin` and `member`).
pub const SESSION_COOKIE_NAME: &str = "file_api_session";
/// Login-CSRF binding cookie scoped strictly to `/v1/auth/oidc`.
pub const OIDC_BIND_COOKIE_NAME: &str = "file_api_oidc_bind";
/// CSRF header required on mutating cookie-authenticated requests.
pub const CSRF_HEADER_NAME: &str = "x-csrf-token";
/// Client-supplied idempotency key header.
pub const IDEMPOTENCY_KEY_HEADER: &str = "idempotency-key";
/// Correlation request ID header propagated on every response.
pub const REQUEST_ID_HEADER: &str = "x-request-id";
/// Default body size limit for JSON control-plane endpoints (`2 MiB`).
pub const JSON_BODY_LIMIT_BYTES: usize = 2 * 1024 * 1024;
/// Cache duration for upstream storage readiness probes so `/health/ready` stays cheap.
pub const READINESS_CACHE_TTL: Duration = Duration::from_secs(5);

/// Cached result of the most recent storage readiness check.
#[derive(Debug, Clone)]
pub struct CachedStorageHealth {
    pub checked_at: Instant,
    pub result: Result<(), String>,
}

/// Shared runtime dependencies injected into control-plane (`:8080`) and download (`:8081`) routers.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub pool: PgPool,
    pub storage: Arc<dyn ObjectStorage>,
    pub cache: Arc<dyn SmallFileCache>,
    pub auth: AuthService,
    pub oidc: OidcService,
    pub api_keys: ApiKeyService,
    pub acls: AclService,
    pub users: UserService,
    pub fs: FsService,
    pub uploads: UploadService,
    pub quota: QuotaService,
    pub idempotency: IdempotencyService,
    pub audit: AuditService,
    pub admin: AdminDashboardService,
    pub signer: DownloadUrlSigner,
    pub metrics: Option<Arc<Registry>>,
    storage_health_cache: Arc<RwLock<Option<CachedStorageHealth>>>,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState")
            .field("api_addr", &self.config.api_addr)
            .field("download_addr", &self.config.download_addr)
            .field("s3_bucket", &self.config.s3_bucket)
            .field("has_metrics", &self.metrics.is_some())
            .finish()
    }
}

impl AppState {
    /// Builds [`AppState`] and wires every `file-api-core` service.
    #[must_use]
    pub fn new(
        config: AppConfig,
        pool: PgPool,
        storage: Arc<dyn ObjectStorage>,
        cache: Arc<dyn SmallFileCache>,
        metrics: Option<Arc<Registry>>,
    ) -> Self {
        let config = Arc::new(config);
        let signer = DownloadUrlSigner::new(config.download_signing_secret.as_bytes());
    let auth = AuthService::new(
        pool.clone(),
        config.api_key_pepper.as_bytes(),
        config.session_pepper.as_bytes(),
        config.session_ttl(),
        config.public_api_base_url.clone(),
        config.internal_api_base_url.clone(),
    );
        let oidc = OidcService::new(
            pool.clone(),
            auth.clone(),
            config.oidc.clone(),
            config.oidc_provider_name.clone(),
            config.session_pepper.as_bytes(),
            config.default_user_quota_bytes,
        );
        let api_keys = ApiKeyService::new(pool.clone(), config.api_key_pepper.as_bytes());
        let acls = AclService::new(pool.clone());
        let users = UserService::new(pool.clone());
        let fs = FsService::new(
            pool.clone(),
            Arc::clone(&storage),
            Arc::clone(&cache),
            acls.clone(),
            signer.clone(),
            config.s3_bucket.clone(),
            config.download_url_ttl(),
            config.system_quota_bytes,
            config.max_concurrent_pending_uploads,
            config.proxy_upload_enabled,
            config.proxy_upload_max_bytes,
        );
        let uploads = UploadService::new(
            pool.clone(),
            Arc::clone(&storage),
            Arc::clone(&cache),
            acls.clone(),
            config.s3_bucket.clone(),
            config.system_quota_bytes,
            config.max_concurrent_pending_uploads,
            config.upload_max_single_bytes,
            config.upload_presign_ttl(),
        );
        let quota = QuotaService::new();
        let idempotency = IdempotencyService::new(pool.clone());
        let audit = AuditService::new(pool.clone());
        let admin = AdminDashboardService::new(
            pool.clone(),
            Arc::clone(&cache),
            config.system_quota_bytes,
            config.s3_bucket.clone(),
        );

        Self {
            config,
            pool,
            storage,
            cache,
            auth,
            oidc,
            api_keys,
            acls,
            users,
            fs,
            uploads,
            quota,
            idempotency,
            audit,
            admin,
            signer,
            metrics,
            storage_health_cache: Arc::new(RwLock::new(None)),
        }
    }

    /// Returns cached storage health status (`5s` TTL).
    pub async fn check_storage_health(&self) -> Result<(), String> {
        {
            let guard = self.storage_health_cache.read().await;
            if let Some(entry) = guard.as_ref() {
                if entry.checked_at.elapsed() < READINESS_CACHE_TTL {
                    return entry.result.clone();
                }
            }
        }

        let bucket = &self.config.s3_bucket;
        let result = self
            .storage
            .health_check(bucket)
            .await
            .map_err(|err| err.to_string());

        {
            let mut guard = self.storage_health_cache.write().await;
            *guard = Some(CachedStorageHealth {
                checked_at: Instant::now(),
                result: result.clone(),
            });
        }

        result
    }
}
