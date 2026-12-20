//! Authentication, strict session vs API-key separation, CSRF checks, and per-user API key CRUD.

use crate::crypto::{
    generate_api_key, generate_opaque_token, hash_session_token, normalize_fs_path, parse_api_key,
    verify_api_key_secret, verify_csrf_token,
};
use crate::db_err::{clamp_limit, i64_to_u64, map_db_err};
use crate::users::user_home_path;
use api_types::{
    ActorType, ApiKeyDto, ApiKeyEnvironment, ApiKeyId, AppError, AuthMeResponse,
    CreateApiKeyRequest, CreateApiKeyResponse, IdCursor, NetworkZone, PageResponse, Permission,
    Role, UserId,
};
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use std::net::IpAddr;
use std::str::FromStr;
use std::time::Duration;
use uuid::Uuid;

/// Authenticated human session principal (`admin` or `member`).
#[derive(Debug, Clone)]
pub struct SessionPrincipal {
    pub session_id: Uuid,
    pub user_id: Uuid,
    pub email: String,
    pub handle: String,
    pub home_path: String,
    pub display_name: Option<String>,
    pub role: Role,
    pub quota_bytes: i64,
    pub used_bytes: i64,
    pub reserved_bytes: i64,
    pub file_count: i64,
    pub csrf_token: String,
}

/// Authenticated machine API key principal owned by a user.
#[derive(Debug, Clone)]
pub struct ApiKeyPrincipal {
    pub key_id: Uuid,
    pub user_id: Uuid,
    pub user_email: String,
    pub user_handle: String,
    pub user_role: Role,
    pub environment: ApiKeyEnvironment,
    pub permission: Permission,
    /// Empty vector means no extra prefix restriction beyond the owning user's effective permission.
    pub allowed_prefixes: Vec<String>,
}

/// Borrowed view of a guaranteed non-anonymous authenticated principal.
#[derive(Debug, Clone, Copy)]
pub struct AuthenticatedPrincipal<'a> {
    pub role: Role,
    pub user_id: Uuid,
    pub user_handle: &'a str,
    pub actor_type: ActorType,
    pub actor_id: Uuid,
    pub api_key_restriction: Option<(Permission, &'a [String])>,
}

/// Authentication context passed to VFS, upload, API-key, and admin services.
#[derive(Debug, Clone)]
pub enum AuthContext {
    Session(SessionPrincipal),
    ApiKey(ApiKeyPrincipal),
    Anonymous { zone: NetworkZone },
}

impl AuthContext {
    /// Returns `true` when the request carries no authenticated session or API key.
    #[must_use]
    pub const fn is_anonymous(&self) -> bool {
        matches!(self, Self::Anonymous { .. })
    }

    /// Returns the listener zone attached to an anonymous request context.
    #[must_use]
    pub const fn zone(&self) -> Option<NetworkZone> {
        match self {
            Self::Anonymous { zone } => Some(*zone),
            Self::Session(_) | Self::ApiKey(_) => None,
        }
    }

    #[must_use]
    pub const fn user_id(&self) -> Option<Uuid> {
        match self {
            Self::Session(s) => Some(s.user_id),
            Self::ApiKey(k) => Some(k.user_id),
            Self::Anonymous { .. } => None,
        }
    }

    #[must_use]
    pub fn user_handle(&self) -> Option<&str> {
        match self {
            Self::Session(s) => Some(&s.handle),
            Self::ApiKey(k) => Some(&k.user_handle),
            Self::Anonymous { .. } => None,
        }
    }

    #[must_use]
    pub const fn user_role(&self) -> Option<Role> {
        match self {
            Self::Session(s) => Some(s.role),
            Self::ApiKey(k) => Some(k.user_role),
            Self::Anonymous { .. } => None,
        }
    }

    #[must_use]
    pub const fn actor_type(&self) -> Option<ActorType> {
        match self {
            Self::Session(_) => Some(ActorType::User),
            Self::ApiKey(_) => Some(ActorType::ApiKey),
            Self::Anonymous { .. } => None,
        }
    }

    #[must_use]
    pub const fn actor_id(&self) -> Option<Uuid> {
        match self {
            Self::Session(s) => Some(s.user_id),
            Self::ApiKey(k) => Some(k.key_id),
            Self::Anonymous { .. } => None,
        }
    }

    /// Stable string identifier for scoping idempotency keys per authenticated actor.
    #[must_use]
    pub fn actor_scope_key(&self) -> Option<String> {
        Some(format!(
            "{}:{}",
            self.actor_type()?.as_str(),
            self.actor_id()?
        ))
    }

    /// Returns API key narrowing constraints `(permission, allowed_prefixes)` when authenticated via API key.
    #[must_use]
    pub fn api_key_restriction(&self) -> Option<(Permission, &[String])> {
        match self {
            Self::Session(_) | Self::Anonymous { .. } => None,
            Self::ApiKey(k) => Some((k.permission, k.allowed_prefixes.as_slice())),
        }
    }

    /// Requires either a human session or an API key; returns `401 Unauthorized` for `Anonymous`.
    pub fn require_authenticated(&self) -> Result<AuthenticatedPrincipal<'_>, AppError> {
        match self {
            Self::Session(s) => Ok(AuthenticatedPrincipal {
                role: s.role,
                user_id: s.user_id,
                user_handle: &s.handle,
                actor_type: ActorType::User,
                actor_id: s.user_id,
                api_key_restriction: None,
            }),
            Self::ApiKey(k) => Ok(AuthenticatedPrincipal {
                role: k.user_role,
                user_id: k.user_id,
                user_handle: &k.user_handle,
                actor_type: ActorType::ApiKey,
                actor_id: k.key_id,
                api_key_restriction: Some((k.permission, k.allowed_prefixes.as_slice())),
            }),
            Self::Anonymous { .. } => Err(AppError::unauthorized("authentication required")),
        }
    }

    /// Requires a human session (`401` for `Anonymous`, `403 session_required` for API keys).
    pub fn require_session(&self) -> Result<&SessionPrincipal, AppError> {
        match self {
            Self::Session(s) => Ok(s),
            Self::ApiKey(_) => Err(AppError::Forbidden {
                code: "session_required",
                message: "API keys are not permitted to access this endpoint".to_owned(),
            }),
            Self::Anonymous { .. } => Err(AppError::unauthorized("authentication required")),
        }
    }

    /// Requires an active human session with `Role::Admin`.
    /// Returns `401` for `Anonymous`, `403 admin_session_required` for API keys, and
    /// `403 insufficient_role` for members.
    pub fn require_admin_session(&self) -> Result<&SessionPrincipal, AppError> {
        let session = match self {
            Self::Session(s) => s,
            Self::ApiKey(_) => {
                return Err(AppError::Forbidden {
                    code: "admin_session_required",
                    message: "API keys are not permitted to access admin endpoints".to_owned(),
                });
            }
            Self::Anonymous { .. } => {
                return Err(AppError::unauthorized("authentication required"));
            }
        };
        if !session.role.is_admin() {
            return Err(AppError::Forbidden {
                code: "insufficient_role",
                message: "admin role required".to_owned(),
            });
        }
        Ok(session)
    }
}

/// Service handling user session authentication and API key verification.
#[derive(Clone)]
pub struct AuthService {
    pool: PgPool,
    api_key_pepper: Vec<u8>,
    session_pepper: Vec<u8>,
    session_ttl: Duration,
    public_api_base_url: String,
    internal_api_base_url: Option<String>,
}

impl std::fmt::Debug for AuthService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthService")
            .field("api_key_pepper", &"[REDACTED]")
            .field("session_pepper", &"[REDACTED]")
            .field("session_ttl", &self.session_ttl)
            .finish()
    }
}

impl AuthService {
    #[must_use]
    pub fn new(
        pool: PgPool,
        api_key_pepper: impl Into<Vec<u8>>,
        session_pepper: impl Into<Vec<u8>>,
        session_ttl: Duration,
        public_api_base_url: String,
        internal_api_base_url: Option<String>,
    ) -> Self {
        Self {
            pool,
            api_key_pepper: api_key_pepper.into(),
            session_pepper: session_pepper.into(),
            session_ttl,
            public_api_base_url,
            internal_api_base_url,
        }
    }

    /// Creates a DB-backed session for an already-authenticated active user.
    pub async fn create_session_for_user(
        &self,
        user_id: Uuid,
        zone: NetworkZone,
        ip: Option<&str>,
        user_agent: Option<&str>,
    ) -> Result<(AuthMeResponse, String, DateTime<Utc>), AppError> {
        #[derive(sqlx::FromRow)]
        struct UserRow {
            id: Uuid,
            email: String,
            handle: String,
            display_name: Option<String>,
            role: String,
            is_active: bool,
            quota_bytes: i64,
            used_bytes: i64,
            reserved_bytes: i64,
            file_count: i64,
        }

        let user: UserRow = sqlx::query_as(
            r#"
            SELECT
                u.id, u.email, u.handle, u.display_name, u.role, u.is_active, u.quota_bytes,
                COALESCE(q.used_bytes, 0) AS used_bytes,
                COALESCE(q.reserved_bytes, 0) AS reserved_bytes,
                COALESCE(q.file_count, 0) AS file_count
            FROM users u
            LEFT JOIN quota_usage q ON q.scope_key = 'user:' || u.id::text
            WHERE u.id = $1
            "#,
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "lookup user for session"))?
        .ok_or_else(|| AppError::unauthorized("user not found"))?;

        if !user.is_active {
            return Err(AppError::Forbidden {
                code: "access_denied",
                message: "user account is disabled".to_owned(),
            });
        }

        let role = Role::from_str(&user.role)
            .map_err(|e| AppError::internal(format!("invalid role in database: {e}")))?;

        let raw_token = generate_opaque_token(32);
        let token_hash = hash_session_token(&self.session_pepper, &raw_token);
        let csrf_token = generate_opaque_token(24);
        let session_id = Uuid::now_v7();
        let ttl_chrono = chrono::Duration::from_std(self.session_ttl)
            .map_err(|_| AppError::internal("session TTL exceeds chrono range"))?;
        let expires_at = Utc::now() + ttl_chrono;
        let parsed_ip = parse_ip_string(ip);

        sqlx::query(
            r#"
            INSERT INTO user_sessions (
                id, user_id, token_hash, csrf_token, expires_at, ip, user_agent
            )
            VALUES ($1, $2, $3, $4, $5, $6::inet, $7)
            "#,
        )
        .bind(session_id)
        .bind(user.id)
        .bind(&token_hash)
        .bind(&csrf_token)
        .bind(expires_at)
        .bind(parsed_ip.as_deref())
        .bind(user_agent)
        .execute(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "create user session"))?;

        let home_path = user_home_path(&user.handle);
        let me = AuthMeResponse {
            user_id: UserId::from_uuid(user.id),
            email: user.email,
            handle: user.handle,
            home_path,
            display_name: user.display_name,
            role,
            quota_bytes: i64_to_u64(user.quota_bytes),
            used_bytes: i64_to_u64(user.used_bytes),
            reserved_bytes: i64_to_u64(user.reserved_bytes),
            file_count: i64_to_u64(user.file_count),
            csrf_token,
            network_zone: zone,
            public_api_base_url: self.public_api_base_url.clone(),
            internal_api_base_url: self.internal_api_base_url.clone(),
        };
        Ok((me, raw_token, expires_at))
    }

    /// Authenticates an opaque session cookie token.
    pub async fn authenticate_session(
        &self,
        raw_token: &str,
    ) -> Result<SessionPrincipal, AppError> {
        if raw_token.is_empty() {
            return Err(AppError::unauthorized("missing session token"));
        }
        let token_hash = hash_session_token(&self.session_pepper, raw_token);

        #[derive(sqlx::FromRow)]
        struct SessionRow {
            session_id: Uuid,
            user_id: Uuid,
            email: String,
            handle: String,
            display_name: Option<String>,
            role: String,
            is_active: bool,
            quota_bytes: i64,
            used_bytes: i64,
            reserved_bytes: i64,
            file_count: i64,
            csrf_token: String,
            expires_at: DateTime<Utc>,
            revoked_at: Option<DateTime<Utc>>,
            last_seen_at: DateTime<Utc>,
        }

        let row: SessionRow = sqlx::query_as(
            r#"
            SELECT
                s.id AS session_id,
                s.user_id,
                u.email,
                u.handle,
                u.display_name,
                u.role,
                u.is_active,
                u.quota_bytes,
                COALESCE(q.used_bytes, 0) AS used_bytes,
                COALESCE(q.reserved_bytes, 0) AS reserved_bytes,
                COALESCE(q.file_count, 0) AS file_count,
                s.csrf_token,
                s.expires_at,
                s.revoked_at,
                s.last_seen_at
            FROM user_sessions s
            JOIN users u ON u.id = s.user_id
            LEFT JOIN quota_usage q ON q.scope_key = 'user:' || u.id::text
            WHERE s.token_hash = $1
            "#,
        )
        .bind(&token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "authenticate session"))?
        .ok_or_else(|| AppError::unauthorized("invalid session"))?;

        if !row.is_active || row.revoked_at.is_some() || row.expires_at <= Utc::now() {
            return Err(AppError::unauthorized("session expired or revoked"));
        }

        let role = Role::from_str(&row.role)
            .map_err(|e| AppError::internal(format!("invalid role in database: {e}")))?;

        // Throttled async last_seen_at update (>= 5 minutes).
        if (Utc::now() - row.last_seen_at) >= chrono::Duration::minutes(5) {
            let pool = self.pool.clone();
            let sid = row.session_id;
            tokio::spawn(async move {
                let _ = sqlx::query(
                    r#"
                    UPDATE user_sessions
                    SET last_seen_at = now()
                    WHERE id = $1 AND last_seen_at < now() - interval '5 minutes'
                    "#,
                )
                .bind(sid)
                .execute(&pool)
                .await;
            });
        }

        let home_path = user_home_path(&row.handle);
        Ok(SessionPrincipal {
            session_id: row.session_id,
            user_id: row.user_id,
            email: row.email,
            handle: row.handle,
            home_path,
            display_name: row.display_name,
            role,
            quota_bytes: row.quota_bytes,
            used_bytes: row.used_bytes,
            reserved_bytes: row.reserved_bytes,
            file_count: row.file_count,
            csrf_token: row.csrf_token,
        })
    }

    /// Constant-time CSRF token verification for state-changing cookie-authenticated requests.
    pub fn verify_csrf(
        &self,
        principal: &SessionPrincipal,
        provided_csrf: &str,
    ) -> Result<(), AppError> {
        if verify_csrf_token(&principal.csrf_token, provided_csrf) {
            Ok(())
        } else {
            Err(AppError::Forbidden {
                code: "invalid_csrf_token",
                message: "missing or invalid CSRF token".to_owned(),
            })
        }
    }

    /// Revokes a session by opaque token (idempotent).
    pub async fn logout(&self, raw_token: &str) -> Result<(), AppError> {
        if raw_token.is_empty() {
            return Ok(());
        }
        let token_hash = hash_session_token(&self.session_pepper, raw_token);
        sqlx::query(
            "UPDATE user_sessions SET revoked_at = COALESCE(revoked_at, now()) WHERE token_hash = $1",
        )
        .bind(&token_hash)
        .execute(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "revoke session"))?;
        Ok(())
    }

    /// Converts an authenticated session principal to [`AuthMeResponse`].
    #[must_use]
    pub fn me(&self, principal: &SessionPrincipal, zone: NetworkZone) -> AuthMeResponse {
        AuthMeResponse {
            user_id: UserId::from_uuid(principal.user_id),
            email: principal.email.clone(),
            handle: principal.handle.clone(),
            home_path: principal.home_path.clone(),
            display_name: principal.display_name.clone(),
            role: principal.role,
            quota_bytes: i64_to_u64(principal.quota_bytes),
            used_bytes: i64_to_u64(principal.used_bytes),
            reserved_bytes: i64_to_u64(principal.reserved_bytes),
            file_count: i64_to_u64(principal.file_count),
            csrf_token: principal.csrf_token.clone(),
            network_zone: zone,
            public_api_base_url: self.public_api_base_url.clone(),
            internal_api_base_url: self.internal_api_base_url.clone(),
        }
    }

    /// Authenticates a Bearer API key (`fapi_{live|test}_{prefix}_{secret}`).
    pub async fn authenticate_api_key(&self, raw_key: &str) -> Result<ApiKeyPrincipal, AppError> {
        let parsed =
            parse_api_key(raw_key).map_err(|_| AppError::unauthorized("invalid API key format"))?;

        #[derive(sqlx::FromRow)]
        struct KeyRow {
            id: Uuid,
            user_id: Uuid,
            user_email: String,
            user_handle: String,
            user_role: String,
            user_is_active: bool,
            environment: String,
            secret_hash: Vec<u8>,
            permission: String,
            allowed_prefixes: Vec<String>,
            expires_at: Option<DateTime<Utc>>,
            revoked_at: Option<DateTime<Utc>>,
            last_used_at: Option<DateTime<Utc>>,
        }

        let rows: Vec<KeyRow> = sqlx::query_as(
            r#"
            SELECT
                k.id, k.user_id, u.email AS user_email, u.handle AS user_handle,
                u.role AS user_role, u.is_active AS user_is_active,
                k.environment, k.secret_hash, k.permission, k.allowed_prefixes,
                k.expires_at, k.revoked_at, k.last_used_at
            FROM api_keys k
            JOIN users u ON u.id = k.user_id
            WHERE k.prefix = $1 AND k.environment = $2
            "#,
        )
        .bind(&parsed.prefix)
        .bind(parsed.environment.as_str())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "lookup API key"))?;

        let mut matched: Option<KeyRow> = None;
        for row in rows {
            if verify_api_key_secret(&self.api_key_pepper, &parsed.secret, &row.secret_hash)
                && matched.is_none()
            {
                matched = Some(row);
            }
        }

        let row = matched.ok_or_else(|| AppError::unauthorized("invalid API key"))?;

        if !row.user_is_active {
            return Err(AppError::unauthorized("API key owner account is disabled"));
        }
        if row.revoked_at.is_some() {
            return Err(AppError::unauthorized("API key has been revoked"));
        }
        if let Some(exp) = row.expires_at {
            if exp <= Utc::now() {
                return Err(AppError::unauthorized("API key has expired"));
            }
        }

        let environment = ApiKeyEnvironment::from_str(&row.environment)
            .map_err(|e| AppError::internal(format!("invalid API key environment: {e}")))?;
        let user_role = Role::from_str(&row.user_role)
            .map_err(|e| AppError::internal(format!("invalid user role in db: {e}")))?;
        let permission = Permission::from_str(&row.permission)
            .map_err(|e| AppError::internal(format!("invalid API key permission in db: {e}")))?;

        let should_touch = row
            .last_used_at
            .is_none_or(|ts| (Utc::now() - ts) >= chrono::Duration::minutes(5));
        if should_touch {
            let pool = self.pool.clone();
            let key_id = row.id;
            tokio::spawn(async move {
                let _ = sqlx::query(
                    r#"
                    UPDATE api_keys
                    SET last_used_at = now()
                    WHERE id = $1
                      AND (last_used_at IS NULL OR last_used_at < now() - interval '5 minutes')
                    "#,
                )
                .bind(key_id)
                .execute(&pool)
                .await;
            });
        }

        Ok(ApiKeyPrincipal {
            key_id: row.id,
            user_id: row.user_id,
            user_email: row.user_email,
            user_handle: row.user_handle,
            user_role,
            environment,
            permission,
            allowed_prefixes: row.allowed_prefixes,
        })
    }
}

/// CRUD service for user-owned API keys (each key strictly narrows its owner's permissions).
#[derive(Clone)]
pub struct ApiKeyService {
    pool: PgPool,
    api_key_pepper: Vec<u8>,
}

impl std::fmt::Debug for ApiKeyService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiKeyService")
            .field("api_key_pepper", &"[REDACTED]")
            .finish()
    }
}

#[derive(sqlx::FromRow)]
struct ApiKeyRow {
    id: Uuid,
    user_id: Uuid,
    name: String,
    environment: String,
    prefix: String,
    permission: String,
    allowed_prefixes: Vec<String>,
    expires_at: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
    last_used_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl ApiKeyRow {
    fn into_dto(self) -> Result<ApiKeyDto, AppError> {
        let environment = ApiKeyEnvironment::from_str(&self.environment)
            .map_err(|e| AppError::internal(format!("invalid API key environment: {e}")))?;
        let permission = Permission::from_str(&self.permission)
            .map_err(|e| AppError::internal(format!("invalid API key permission: {e}")))?;
        Ok(ApiKeyDto {
            id: ApiKeyId::from_uuid(self.id),
            user_id: UserId::from_uuid(self.user_id),
            name: self.name,
            environment,
            prefix: self.prefix,
            permission,
            allowed_prefixes: self.allowed_prefixes,
            expires_at: self.expires_at,
            revoked_at: self.revoked_at,
            last_used_at: self.last_used_at,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

impl ApiKeyService {
    #[must_use]
    pub fn new(pool: PgPool, api_key_pepper: impl Into<Vec<u8>>) -> Self {
        Self {
            pool,
            api_key_pepper: api_key_pepper.into(),
        }
    }

    /// Lists the calling user's own API keys.
    pub async fn list(
        &self,
        ctx: &AuthContext,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> Result<PageResponse<ApiKeyDto>, AppError> {
        let session = ctx.require_session()?;
        let limit = clamp_limit(limit);
        let cursor_id = match cursor {
            Some(c) if !c.is_empty() => Some(
                IdCursor::decode(c)
                    .map_err(|e| AppError::bad_request(format!("invalid cursor: {e}")))?
                    .id,
            ),
            _ => None,
        };

        let fetch_limit = i64::from(limit) + 1;
        let rows: Vec<ApiKeyRow> = sqlx::query_as(
            r#"
            SELECT
                id, user_id, name, environment, prefix, permission,
                allowed_prefixes, expires_at, revoked_at, last_used_at,
                created_at, updated_at
            FROM api_keys
            WHERE user_id = $1
              AND ($2::uuid IS NULL OR id < $2)
            ORDER BY id DESC
            LIMIT $3
            "#,
        )
        .bind(session.user_id)
        .bind(cursor_id)
        .bind(fetch_limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "list API keys"))?;

        let has_more = rows.len() > limit as usize;
        let mut items = Vec::with_capacity(limit as usize);
        let mut last_id = None;
        for row in rows.into_iter().take(limit as usize) {
            last_id = Some(row.id);
            items.push(row.into_dto()?);
        }
        let next_cursor = if has_more {
            last_id
                .map(|id| IdCursor::new(id).encode())
                .transpose()
                .map_err(|e| AppError::internal(e.to_string()))?
        } else {
            None
        };
        Ok(PageResponse::new(items, limit, next_cursor))
    }

    /// Creates a new API key owned by the calling user.
    pub async fn create(
        &self,
        ctx: &AuthContext,
        req: CreateApiKeyRequest,
    ) -> Result<CreateApiKeyResponse, AppError> {
        let session = ctx.require_session()?;
        let name = req.name.trim();
        if name.is_empty() || name.len() > 128 {
            return Err(AppError::bad_request(
                "API key name must be between 1 and 128 characters",
            ));
        }
        if !matches!(req.permission, Permission::Read | Permission::Write) {
            return Err(AppError::bad_request(
                "API key permission must be 'read' or 'write'",
            ));
        }
        let mut allowed_prefixes = Vec::with_capacity(req.allowed_prefixes.len());
        for raw_prefix in req.allowed_prefixes {
            let norm = normalize_fs_path(&raw_prefix)
                .map_err(|e| AppError::bad_request(format!("invalid allowed_prefix: {e}")))?;
            let resolved = crate::crypto::resolve_me_path(&norm, &session.handle);
            allowed_prefixes.push(resolved);
        }
        allowed_prefixes.sort();
        allowed_prefixes.dedup();

        let generated = generate_api_key(req.environment, &self.api_key_pepper);
        let row: ApiKeyRow = sqlx::query_as(
            r#"
            INSERT INTO api_keys (
                id, user_id, name, environment, prefix, secret_hash,
                permission, allowed_prefixes, expires_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            RETURNING
                id, user_id, name, environment, prefix, permission,
                allowed_prefixes, expires_at, revoked_at, last_used_at,
                created_at, updated_at
            "#,
        )
        .bind(Uuid::now_v7())
        .bind(session.user_id)
        .bind(name)
        .bind(generated.environment.as_str())
        .bind(&generated.prefix)
        .bind(&generated.secret_hash)
        .bind(req.permission.as_str())
        .bind(&allowed_prefixes)
        .bind(req.expires_at)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "create API key"))?;

        Ok(CreateApiKeyResponse {
            api_key: row.into_dto()?,
            secret: generated.full_key,
        })
    }

    /// Revokes one of the calling user's own API keys (idempotent).
    pub async fn revoke(&self, ctx: &AuthContext, key_id: ApiKeyId) -> Result<ApiKeyDto, AppError> {
        let session = ctx.require_session()?;
        let row: ApiKeyRow = sqlx::query_as(
            r#"
            UPDATE api_keys
            SET revoked_at = COALESCE(revoked_at, now()), updated_at = now()
            WHERE id = $1 AND user_id = $2
            RETURNING
                id, user_id, name, environment, prefix, permission,
                allowed_prefixes, expires_at, revoked_at, last_used_at,
                created_at, updated_at
            "#,
        )
        .bind(key_id.as_uuid())
        .bind(session.user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "revoke API key"))?
        .ok_or_else(|| AppError::not_found("API key not found"))?;
        row.into_dto()
    }
}

fn parse_ip_string(ip: Option<&str>) -> Option<String> {
    ip.and_then(|s| s.trim().parse::<IpAddr>().ok())
        .map(|addr| addr.to_string())
}
