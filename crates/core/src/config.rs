//! Runtime configuration loaded from environment variables.

use api_types::{NetworkZone, Role};
use cache::CacheConfig;
use std::env;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;
use storage::StorageConfig;
use thiserror::Error;

const DEFAULT_DEV_API_KEY_PEPPER: &str = "dev-only-api-key-pepper-change-me-32bytes";
const DEFAULT_DEV_SESSION_PEPPER: &str = "dev-only-session-pepper-change-me-32bytes";
const DEFAULT_DEV_DOWNLOAD_SIGNING_SECRET: &str = "dev-only-download-signing-secret-change-me";

/// Error returned when loading or validating [`AppConfig`].
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("missing required environment variable: {0}")]
    MissingEnv(&'static str),

    #[error("invalid value for environment variable {name}: {reason}")]
    InvalidEnv { name: &'static str, reason: String },

    #[error("invalid configuration: {0}")]
    Invalid(String),
}

/// OpenID Connect (OIDC) provider configuration (OIDC-only authentication).
#[derive(Clone)]
pub struct OidcConfig {
    pub issuer_url: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub redirect_uri: String,
    pub internal_redirect_uri: String,
    pub provider_name: String,
    pub scopes: String,
    pub admin_emails: Vec<String>,
    pub allowed_domains: Vec<String>,
    pub allow_any_user: bool,
    pub default_role: Role,
    pub allow_unverified_email: bool,
    pub end_session_enabled: bool,
}

impl OidcConfig {
    /// Returns the configured OIDC callback redirect URI for `zone`.
    #[must_use]
    pub fn redirect_uri_for_zone(&self, zone: NetworkZone) -> &str {
        match zone {
            NetworkZone::External => &self.redirect_uri,
            NetworkZone::Internal => &self.internal_redirect_uri,
        }
    }
}

impl std::fmt::Debug for OidcConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcConfig")
            .field("issuer_url", &self.issuer_url)
            .field("client_id", &self.client_id)
            .field("has_client_secret", &self.client_secret.is_some())
            .field("redirect_uri", &self.redirect_uri)
            .field("internal_redirect_uri", &self.internal_redirect_uri)
            .field("provider_name", &self.provider_name)
            .field("scopes", &self.scopes)
            .field("admin_emails", &self.admin_emails)
            .field("allowed_domains", &self.allowed_domains)
            .field("allow_any_user", &self.allow_any_user)
            .field("default_role", &self.default_role)
            .field("allow_unverified_email", &self.allow_unverified_email)
            .field("end_session_enabled", &self.end_session_enabled)
            .finish()
    }
}

/// Complete application configuration for the single-bucket VFS server.
#[derive(Debug, Clone)]
pub struct AppConfig {
    // Database
    pub database_url: String,

    // HTTP Listeners
    pub api_addr: String,
    pub internal_api_addr: Option<String>,
    pub download_addr: String,
    pub public_api_base_url: String,
    pub internal_api_base_url: Option<String>,
    pub public_admin_base_url: String,
    pub internal_admin_base_url: String,
    pub public_download_base_url: String,
    pub internal_download_base_url: String,

    // Auth & Signing Secrets
    pub api_key_pepper: String,
    pub session_pepper: String,
    pub download_signing_secret: String,
    pub cookie_secure: bool,
    pub internal_cookie_secure: bool,
    pub cors_allowed_origins: Vec<String>,
    pub session_ttl_secs: u64,
    pub public_cache_max_age_secs: u64,

    // OIDC Auth (OIDC-only for both admin and member users)
    pub oidc_provider_name: String,
    pub oidc: Option<OidcConfig>,

    // Seed / Bootstrap defaults & Quotas
    pub seed_admin_emails: Vec<String>,
    pub system_quota_bytes: i64,
    pub default_user_quota_bytes: i64,
    pub max_concurrent_pending_uploads: i32,

    // Single Physical Object Storage Bucket (OpenDAL services::S3)
    pub s3_internal_endpoint: String,
    pub s3_public_endpoint: String,
    pub s3_region: String,
    pub s3_access_key_id: String,
    pub s3_secret_access_key: String,
    pub s3_force_path_style: bool,
    pub s3_bucket: String,
    pub s3_timeout_secs: u64,
    pub s3_io_timeout_secs: u64,
    pub s3_max_retries: u32,

    // foyer Hybrid Cache
    pub cache_dir: PathBuf,
    pub cache_memory_bytes: usize,
    pub cache_disk_bytes: usize,
    pub cache_max_object_bytes: usize,
    pub cache_file_size_bytes: usize,
    pub cache_direct_io: bool,
    pub cache_max_inflight_downloads: usize,

    // Upload / Download Limits
    pub upload_max_single_bytes: u64,
    pub upload_presign_ttl_secs: u64,
    pub download_url_ttl_secs: u64,
    pub proxy_upload_enabled: bool,
    pub proxy_upload_max_bytes: u64,

    // Background Worker
    pub worker_enabled: bool,
    pub worker_concurrency: usize,
    pub worker_poll_interval_ms: u64,
}

impl AppConfig {
    /// Loads configuration from process environment variables.
    pub fn from_env() -> Result<Self, ConfigError> {
        let database_url = required_env("DATABASE_URL")?;

        let api_addr = env_or("API_ADDR", "0.0.0.0:8080");
        let internal_api_addr = parse_optional_addr("INTERNAL_API_ADDR", "0.0.0.0:8082");
        let download_addr = env_or("DOWNLOAD_ADDR", "0.0.0.0:8081");
        let public_api_base_url = trim_trailing_slash(env_any(
            &["PUBLIC_API_BASE_URL", "PUBLIC_API_URL"],
            "http://localhost:8080",
        ));
        let internal_api_base_url = env_opt("INTERNAL_API_BASE_URL")
            .map(|v| trim_trailing_slash(v.trim().to_owned()))
            .or_else(|| {
                internal_api_addr
                    .as_ref()
                    .map(|_| "http://localhost:8082".to_owned())
            });
        let public_admin_base_url =
            trim_trailing_slash(env_or("PUBLIC_ADMIN_BASE_URL", &public_api_base_url));
        let internal_admin_base_url = trim_trailing_slash(env_or(
            "INTERNAL_ADMIN_BASE_URL",
            internal_api_base_url
                .as_deref()
                .unwrap_or(&public_admin_base_url),
        ));
        let public_download_base_url = trim_trailing_slash(env_any(
            &["PUBLIC_DOWNLOAD_BASE_URL", "PUBLIC_DOWNLOAD_URL"],
            "http://localhost:8081",
        ));
        let internal_download_base_url =
            trim_trailing_slash(env_or("INTERNAL_DOWNLOAD_BASE_URL", &public_download_base_url));

        let api_key_pepper = env_or("API_KEY_PEPPER", DEFAULT_DEV_API_KEY_PEPPER);
        // Keep session HMAC domain-separated even when SESSION_PEPPER is omitted.
        let session_pepper = env_opt("SESSION_PEPPER")
            .unwrap_or_else(|| crate::crypto::derive_session_pepper_hex(&api_key_pepper));
        let download_signing_secret =
            env_or("DOWNLOAD_SIGNING_SECRET", DEFAULT_DEV_DOWNLOAD_SIGNING_SECRET);

        let cookie_secure = parse_bool("COOKIE_SECURE", false)?;
        let internal_cookie_secure = parse_bool("INTERNAL_COOKIE_SECURE", cookie_secure)?;
        let cors_allowed_origins = env_or("CORS_ALLOWED_ORIGINS", "http://localhost:5173")
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        let session_ttl_secs = parse_num("SESSION_TTL_SECS", 24 * 60 * 60)?;
        let public_cache_max_age_secs = parse_num("PUBLIC_CACHE_MAX_AGE_SECS", 300)?;

        let seed_admin_emails = parse_email_list_any(&[
            "OIDC_ADMIN_EMAILS",
            "ADMIN_BOOTSTRAP_EMAIL",
            "SEED_ADMIN_EMAIL",
        ]);
        let oidc_provider_name = env_or("OIDC_PROVIDER_NAME", "SSO");
        let oidc = if let Some(issuer_url) = env_opt("OIDC_ISSUER_URL") {
            let issuer_url = trim_trailing_slash(issuer_url.trim().to_owned());
            let client_id = required_env("OIDC_CLIENT_ID")?;
            let client_secret = env_opt("OIDC_CLIENT_SECRET");
            let redirect_uri = env_or(
                "OIDC_REDIRECT_URI",
                &format!("{public_admin_base_url}/v1/auth/oidc/callback"),
            );
            let internal_redirect_uri = env_or(
                "INTERNAL_OIDC_REDIRECT_URI",
                &format!("{internal_admin_base_url}/v1/auth/oidc/callback"),
            );
            let scopes = env_or("OIDC_SCOPES", "openid email profile");
            let allowed_domains = parse_lower_list("OIDC_ALLOWED_DOMAINS");
            let allow_any_user = parse_bool("OIDC_ALLOW_ANY_USER", false)?;
            let default_role_raw = env_or("OIDC_DEFAULT_ROLE", "member");
            let default_role = Role::from_str(&default_role_raw.trim().to_ascii_lowercase())
                .map_err(|err| ConfigError::InvalidEnv {
                    name: "OIDC_DEFAULT_ROLE",
                    reason: err.to_string(),
                })?;
            let allow_unverified_email = parse_bool("OIDC_ALLOW_UNVERIFIED_EMAIL", false)?;
            let end_session_enabled = parse_bool("OIDC_END_SESSION_ENABLED", false)?;
            Some(OidcConfig {
                issuer_url,
                client_id,
                client_secret,
                redirect_uri,
                internal_redirect_uri,
                provider_name: oidc_provider_name.clone(),
                scopes,
                admin_emails: seed_admin_emails.clone(),
                allowed_domains,
                allow_any_user,
                default_role,
                allow_unverified_email,
                end_session_enabled,
            })
        } else {
            None
        };

        let s3_internal_endpoint = env_any(
            &["S3_INTERNAL_ENDPOINT", "STORAGE_INTERNAL_ENDPOINT"],
            "http://localhost:9000",
        );
        let s3_public_endpoint = env_any(
            &["S3_PUBLIC_ENDPOINT", "STORAGE_PUBLIC_ENDPOINT"],
            &s3_internal_endpoint,
        );
        let s3_region = env_any(&["S3_REGION", "STORAGE_REGION"], "us-west-004");
        let s3_access_key_id =
            env_any(&["S3_ACCESS_KEY_ID", "STORAGE_ACCESS_KEY_ID"], "rustfsadmin");
        let s3_secret_access_key = env_any(
            &["S3_SECRET_ACCESS_KEY", "STORAGE_SECRET_ACCESS_KEY"],
            "rustfsadmin",
        );
        let s3_force_path_style = parse_bool_any(
            &["S3_FORCE_PATH_STYLE", "STORAGE_FORCE_PATH_STYLE"],
            true,
        )?;
        let s3_bucket = env_any(
            &["S3_BUCKET", "S3_BUCKET_PRIVATE", "DEFAULT_STORAGE_BUCKET_REF"],
            "file-api-dev",
        );
        let s3_timeout_secs = parse_num("S3_TIMEOUT_SECS", 15)?;
        let s3_io_timeout_secs = parse_num("S3_IO_TIMEOUT_SECS", 60)?;
        let s3_max_retries = parse_num("S3_MAX_RETRIES", 3)?;

        let cache_dir = PathBuf::from(env_or("CACHE_DIR", "/var/lib/file-api/cache"));
        let cache_memory_bytes = parse_num("CACHE_MEMORY_BYTES", 512 * 1024 * 1024)?;
        let cache_disk_bytes = parse_num("CACHE_DISK_BYTES", 20 * 1024 * 1024 * 1024)?;
        let cache_max_object_bytes = parse_num("CACHE_MAX_OBJECT_BYTES", 4 * 1024 * 1024)?;
        let cache_file_size_bytes = parse_num("CACHE_FILE_SIZE_BYTES", 64 * 1024 * 1024)?;
        let cache_direct_io = parse_bool("CACHE_DIRECT_IO", false)?;
        let cache_max_inflight_downloads = parse_num("CACHE_MAX_INFLIGHT_DOWNLOADS", 256)?;

        let upload_max_single_bytes = parse_num("UPLOAD_MAX_SINGLE_BYTES", 67_108_864)?;
        let upload_presign_ttl_secs = parse_num("UPLOAD_PRESIGN_TTL_SECS", 900)?;
        let download_url_ttl_secs = parse_num("DOWNLOAD_URL_TTL_SECS", 900)?;
        let proxy_upload_enabled = parse_bool("PROXY_UPLOAD_ENABLED", true)?;
        let proxy_upload_max_bytes = parse_num("PROXY_UPLOAD_MAX_BYTES", 10_485_760)?;

        let system_quota_bytes = parse_num_any(
            &["SYSTEM_QUOTA_BYTES", "SEED_DEFAULT_QUOTA_BYTES"],
            100 * 1024 * 1024 * 1024_i64,
        )?;
        let default_user_quota_bytes =
            parse_num("DEFAULT_USER_QUOTA_BYTES", 10 * 1024 * 1024 * 1024_i64)?;
        let max_concurrent_pending_uploads = parse_num("MAX_CONCURRENT_PENDING_UPLOADS", 50)?;

        let worker_enabled = parse_bool("WORKER_ENABLED", true)?;
        let worker_concurrency = parse_num("WORKER_CONCURRENCY", 4)?;
        let worker_poll_interval_ms = parse_num("WORKER_POLL_INTERVAL_MS", 2_000)?;

        let cfg = Self {
            database_url,
            api_addr,
            internal_api_addr,
            download_addr,
            public_api_base_url,
            internal_api_base_url,
            public_admin_base_url,
            internal_admin_base_url,
            public_download_base_url,
            internal_download_base_url,
            api_key_pepper,
            session_pepper,
            download_signing_secret,
            cookie_secure,
            internal_cookie_secure,
            cors_allowed_origins,
            session_ttl_secs,
            public_cache_max_age_secs,
            oidc_provider_name,
            oidc,
            seed_admin_emails,
            system_quota_bytes,
            default_user_quota_bytes,
            max_concurrent_pending_uploads,
            s3_internal_endpoint,
            s3_public_endpoint,
            s3_region,
            s3_access_key_id,
            s3_secret_access_key,
            s3_force_path_style,
            s3_bucket,
            s3_timeout_secs,
            s3_io_timeout_secs,
            s3_max_retries,
            cache_dir,
            cache_memory_bytes,
            cache_disk_bytes,
            cache_max_object_bytes,
            cache_file_size_bytes,
            cache_direct_io,
            cache_max_inflight_downloads,
            upload_max_single_bytes,
            upload_presign_ttl_secs,
            download_url_ttl_secs,
            proxy_upload_enabled,
            proxy_upload_max_bytes,
            worker_enabled,
            worker_concurrency,
            worker_poll_interval_ms,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates cross-field invariants.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.database_url.trim().is_empty() {
            return Err(ConfigError::Invalid(
                "DATABASE_URL must not be empty".to_owned(),
            ));
        }
        if self.api_key_pepper.is_empty() {
            return Err(ConfigError::Invalid(
                "API_KEY_PEPPER must not be empty".to_owned(),
            ));
        }
        if self.download_signing_secret.is_empty() {
            return Err(ConfigError::Invalid(
                "DOWNLOAD_SIGNING_SECRET must not be empty".to_owned(),
            ));
        }
        if self.s3_bucket.trim().is_empty() {
            return Err(ConfigError::Invalid(
                "S3_BUCKET must not be empty".to_owned(),
            ));
        }
        if self.system_quota_bytes < 0 {
            return Err(ConfigError::Invalid(
                "SYSTEM_QUOTA_BYTES must be >= 0".to_owned(),
            ));
        }
        if self.default_user_quota_bytes < 0 {
            return Err(ConfigError::Invalid(
                "DEFAULT_USER_QUOTA_BYTES must be >= 0".to_owned(),
            ));
        }
        if self.max_concurrent_pending_uploads <= 0 {
            return Err(ConfigError::Invalid(
                "MAX_CONCURRENT_PENDING_UPLOADS must be > 0".to_owned(),
            ));
        }
        if self.upload_max_single_bytes == 0 {
            return Err(ConfigError::Invalid(
                "UPLOAD_MAX_SINGLE_BYTES must be > 0".to_owned(),
            ));
        }
        if self.upload_presign_ttl_secs == 0 {
            return Err(ConfigError::Invalid(
                "UPLOAD_PRESIGN_TTL_SECS must be > 0".to_owned(),
            ));
        }
        if self.download_url_ttl_secs == 0 {
            return Err(ConfigError::Invalid(
                "DOWNLOAD_URL_TTL_SECS must be > 0".to_owned(),
            ));
        }
        if self.worker_concurrency == 0 {
            return Err(ConfigError::Invalid(
                "WORKER_CONCURRENCY must be > 0".to_owned(),
            ));
        }
        if self.worker_poll_interval_ms == 0 {
            return Err(ConfigError::Invalid(
                "WORKER_POLL_INTERVAL_MS must be > 0".to_owned(),
            ));
        }
        Ok(())
    }

    /// Builds the `storage::StorageConfig` contract for `OpenDalStorage`.
    #[must_use]
    pub fn storage_config(&self) -> StorageConfig {
        StorageConfig {
            internal_endpoint: self.s3_internal_endpoint.clone(),
            public_endpoint: self.s3_public_endpoint.clone(),
            region: self.s3_region.clone(),
            access_key_id: self.s3_access_key_id.clone(),
            secret_access_key: self.s3_secret_access_key.clone(),
            force_path_style: self.s3_force_path_style,
            default_bucket: self.s3_bucket.clone(),
            timeout_secs: self.s3_timeout_secs,
            io_timeout_secs: self.s3_io_timeout_secs,
            max_retries: self.s3_max_retries,
        }
    }

    /// Builds the `cache::CacheConfig` contract for `FoyerSmallFileCache`.
    #[must_use]
    pub fn cache_config(&self) -> CacheConfig {
        CacheConfig {
            dir: self.cache_dir.clone(),
            memory_bytes: self.cache_memory_bytes,
            disk_bytes: self.cache_disk_bytes,
            max_object_bytes: self.cache_max_object_bytes,
            file_size_bytes: self.cache_file_size_bytes,
            direct_io: self.cache_direct_io,
            max_inflight_downloads: self.cache_max_inflight_downloads,
        }
    }

    #[must_use]
    pub const fn upload_presign_ttl(&self) -> Duration {
        Duration::from_secs(self.upload_presign_ttl_secs)
    }

    #[must_use]
    pub const fn download_url_ttl(&self) -> Duration {
        Duration::from_secs(self.download_url_ttl_secs)
    }

    #[must_use]
    pub const fn session_ttl(&self) -> Duration {
        Duration::from_secs(self.session_ttl_secs)
    }

    /// Returns the UI/admin base URL for the given listener zone.
    #[must_use]
    pub fn admin_base_url(&self, zone: NetworkZone) -> &str {
        match zone {
            NetworkZone::External => &self.public_admin_base_url,
            NetworkZone::Internal => &self.internal_admin_base_url,
        }
    }

    /// Returns the isolated download listener base URL for the given listener zone.
    #[must_use]
    pub fn download_base_url(&self, zone: NetworkZone) -> &str {
        match zone {
            NetworkZone::External => &self.public_download_base_url,
            NetworkZone::Internal => &self.internal_download_base_url,
        }
    }

    /// Returns whether cookies issued on `zone` should carry the `Secure` attribute.
    #[must_use]
    pub const fn cookie_secure_for_zone(&self, zone: NetworkZone) -> bool {
        match zone {
            NetworkZone::External => self.cookie_secure,
            NetworkZone::Internal => self.internal_cookie_secure,
        }
    }

    /// Returns `true` if any auth or download signing secret still holds a built-in dev default.
    #[must_use]
    pub fn has_default_dev_secrets(&self) -> bool {
        self.api_key_pepper == DEFAULT_DEV_API_KEY_PEPPER
            || self.session_pepper == DEFAULT_DEV_SESSION_PEPPER
            || self.session_pepper
                == crate::crypto::derive_session_pepper_hex(DEFAULT_DEV_API_KEY_PEPPER)
            || self.download_signing_secret == DEFAULT_DEV_DOWNLOAD_SIGNING_SECRET
    }
}

fn parse_optional_addr(name: &str, default: &str) -> Option<String> {
    match env::var(name) {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty()
                || matches!(
                    trimmed.to_ascii_lowercase().as_str(),
                    "none" | "off" | "disabled"
                )
            {
                None
            } else {
                Some(trimmed.to_owned())
            }
        }
        Err(_) => Some(default.to_owned()),
    }
}

fn required_env(name: &'static str) -> Result<String, ConfigError> {
    match env::var(name) {
        Ok(v) if !v.trim().is_empty() => Ok(v),
        _ => Err(ConfigError::MissingEnv(name)),
    }
}

fn env_opt(name: &str) -> Option<String> {
    env::var(name).ok().filter(|v| !v.is_empty())
}

fn env_or(name: &str, default: &str) -> String {
    env_opt(name).unwrap_or_else(|| default.to_owned())
}

fn env_any(names: &[&str], default: &str) -> String {
    for name in names {
        if let Some(v) = env_opt(name) {
            return v;
        }
    }
    default.to_owned()
}

fn parse_bool(name: &'static str, default: bool) -> Result<bool, ConfigError> {
    let Some(raw) = env_opt(name) else {
        return Ok(default);
    };
    parse_bool_value(name, &raw)
}

fn parse_bool_any(names: &[&str], default: bool) -> Result<bool, ConfigError> {
    for name in names {
        if let Some(raw) = env_opt(name) {
            return parse_bool_value(name, &raw);
        }
    }
    Ok(default)
}

fn parse_bool_value(name: &str, raw: &str) -> Result<bool, ConfigError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        _ => Err(ConfigError::InvalidEnv {
            name: leak_env_name(name),
            reason: format!("expected boolean, got '{raw}'"),
        }),
    }
}

fn parse_num<T>(name: &'static str, default: T) -> Result<T, ConfigError>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    let Some(raw) = env_opt(name) else {
        return Ok(default);
    };
    raw.trim().parse::<T>().map_err(|err| ConfigError::InvalidEnv {
        name,
        reason: err.to_string(),
    })
}

fn parse_num_any<T>(names: &[&'static str], default: T) -> Result<T, ConfigError>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    for name in names {
        if let Some(raw) = env_opt(name) {
            return raw.trim().parse::<T>().map_err(|err| ConfigError::InvalidEnv {
                name,
                reason: err.to_string(),
            });
        }
    }
    Ok(default)
}

fn leak_env_name(name: &str) -> &'static str {
    match name {
        "S3_FORCE_PATH_STYLE" => "S3_FORCE_PATH_STYLE",
        "STORAGE_FORCE_PATH_STYLE" => "STORAGE_FORCE_PATH_STYLE",
        "COOKIE_SECURE" => "COOKIE_SECURE",
        "INTERNAL_COOKIE_SECURE" => "INTERNAL_COOKIE_SECURE",
        "OIDC_ALLOW_ANY_USER" => "OIDC_ALLOW_ANY_USER",
        "OIDC_ALLOW_UNVERIFIED_EMAIL" => "OIDC_ALLOW_UNVERIFIED_EMAIL",
        "OIDC_END_SESSION_ENABLED" => "OIDC_END_SESSION_ENABLED",
        "CACHE_DIRECT_IO" => "CACHE_DIRECT_IO",
        "PROXY_UPLOAD_ENABLED" => "PROXY_UPLOAD_ENABLED",
        "WORKER_ENABLED" => "WORKER_ENABLED",
        _ => "ENV_VAR",
    }
}

fn trim_trailing_slash(mut s: String) -> String {
    while s.ends_with('/') {
        s.pop();
    }
    s
}

fn parse_lower_list(name: &str) -> Vec<String> {
    env_opt(name)
        .map(|raw| {
            raw.split(',')
                .map(|item| item.trim().to_ascii_lowercase())
                .filter(|item| !item.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn parse_email_list_any(names: &[&str]) -> Vec<String> {
    for name in names {
        let items = parse_lower_list(name);
        if !items.is_empty() {
            return items;
        }
    }
    Vec::new()
}
