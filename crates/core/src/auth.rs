//! Authentication, strict admin-session vs API-key separation, RBAC/ABAC checks, and API key CRUD.

use crate::crypto::{
    generate_api_key, generate_opaque_token, hash_session_token, normalize_prefix, parse_api_key,
    path_matches_prefix, verify_api_key_secret, verify_csrf_token, verify_password,
};
use crate::db_err::{clamp_limit, map_db_err};
use api_types::{
    ActorType, AdminLoginRequest, AdminMeResponse, ApiKeyDto, ApiKeyEnvironment, ApiKeyId,
    AppError, BucketId, CreateApiKeyRequest, CreateApiKeyResponse, IdCursor, PageResponse,
    PatchApiKeyRequest, ProjectId, Role, UserId,
};
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use std::net::IpAddr;
use std::str::FromStr;
use std::time::Duration;
use uuid::Uuid;

/// Standard API key scope constants.
pub mod scopes {
    pub const ALL: &str = "*";
    pub const BUCKETS_READ: &str = "buckets:read";
    pub const BUCKETS_ADMIN: &str = "buckets:admin";
    pub const FILES_READ: &str = "files:read";
    pub const FILES_WRITE: &str = "files:write";
    pub const FILES_DELETE: &str = "files:delete";
    pub const API_KEYS_ADMIN: &str = "api_keys:admin";
}

const VALID_SCOPES: &[&str] = &[
    scopes::ALL,
    scopes::BUCKETS_READ,
    scopes::BUCKETS_ADMIN,
    scopes::FILES_READ,
    scopes::FILES_WRITE,
    scopes::FILES_DELETE,
    scopes::API_KEYS_ADMIN,
];

/// Authenticated human admin console session principal.
#[derive(Debug, Clone)]
pub struct AdminSessionPrincipal {
    pub session_id: Uuid,
    pub user_id: Uuid,
    pub email: String,
    pub display_name: Option<String>,
    pub project_id: Uuid,
    pub project_slug: String,
    pub project_name: String,
    pub role: Role,
    pub csrf_token: String,
}

/// Authenticated machine API key principal.
#[derive(Debug, Clone)]
pub struct ApiKeyPrincipal {
    pub key_id: Uuid,
    pub project_id: Uuid,
    pub environment: ApiKeyEnvironment,
    pub scopes: Vec<String>,
    /// `None` means all buckets in project (`["*"]` in API).
    pub allowed_bucket_ids: Option<Vec<Uuid>>,
    /// `None` means all prefixes allowed.
    pub allowed_prefixes: Option<Vec<String>>,
}

/// Strictly separated authentication context preventing API keys from reaching `/v1/admin/*`.
#[derive(Debug, Clone)]
pub enum AuthContext {
    AdminSession(AdminSessionPrincipal),
    ApiKey(ApiKeyPrincipal),
}

impl AuthContext {
    #[must_use]
    pub const fn project_id(&self) -> Uuid {
        match self {
            Self::AdminSession(s) => s.project_id,
            Self::ApiKey(k) => k.project_id,
        }
    }

    #[must_use]
    pub const fn actor_type(&self) -> ActorType {
        match self {
            Self::AdminSession(_) => ActorType::User,
            Self::ApiKey(_) => ActorType::ApiKey,
        }
    }

    #[must_use]
    pub const fn actor_id(&self) -> Uuid {
        match self {
            Self::AdminSession(s) => s.user_id,
            Self::ApiKey(k) => k.key_id,
        }
    }

    /// Stable string identifier for scoping idempotency keys per actor.
    #[must_use]
    pub fn actor_scope_key(&self) -> String {
        format!("{}:{}", self.actor_type().as_str(), self.actor_id())
    }

    /// Rejects API keys unconditionally; only human admin console sessions may call `/v1/admin/*`.
    pub fn require_admin_session(&self) -> Result<&AdminSessionPrincipal, AppError> {
        match self {
            Self::AdminSession(s) => Ok(s),
            Self::ApiKey(_) => Err(AppError::Forbidden {
                code: "admin_session_required",
                message: "API keys are not permitted to access admin endpoints".to_owned(),
            }),
        }
    }

    /// Requires an admin session holding at least `min_role`.
    pub fn require_admin_role(&self, min_role: Role) -> Result<&AdminSessionPrincipal, AppError> {
        let session = self.require_admin_session()?;
        if !session.role.at_least(min_role) {
            return Err(AppError::Forbidden {
                code: "insufficient_role",
                message: format!("requires role '{}' or higher", min_role.as_str()),
            });
        }
        Ok(session)
    }

    /// Checks whether the caller possesses `required_scope` (API key) or equivalent RBAC role (admin session).
    pub fn require_scope(&self, required_scope: &str) -> Result<(), AppError> {
        match self {
            Self::AdminSession(session) => {
                let min_role = match required_scope {
                    scopes::BUCKETS_READ | scopes::FILES_READ => Role::Viewer,
                    scopes::FILES_WRITE | scopes::FILES_DELETE => Role::Developer,
                    scopes::BUCKETS_ADMIN | scopes::API_KEYS_ADMIN => Role::Admin,
                    _ => Role::Owner,
                };
                if session.role.at_least(min_role) {
                    Ok(())
                } else {
                    Err(AppError::Forbidden {
                        code: "insufficient_role",
                        message: format!(
                            "role '{}' cannot perform operation requiring '{}'",
                            session.role.as_str(),
                            required_scope
                        ),
                    })
                }
            }
            Self::ApiKey(key) => {
                let allowed = key.scopes.iter().any(|s| {
                    s == scopes::ALL
                        || s == required_scope
                        || (required_scope == scopes::BUCKETS_READ && s == scopes::BUCKETS_ADMIN)
                });
                if allowed {
                    Ok(())
                } else {
                    Err(AppError::Forbidden {
                        code: "insufficient_scope",
                        message: format!("API key is missing required scope '{required_scope}'"),
                    })
                }
            }
        }
    }

    /// Checks ABAC bucket restriction (`allowed_bucket_ids = NULL` allows all buckets in project).
    pub fn check_bucket_access(&self, bucket_id: Uuid) -> Result<(), AppError> {
        if let Self::ApiKey(key) = self {
            if let Some(allowed) = &key.allowed_bucket_ids {
                if !allowed.contains(&bucket_id) {
                    return Err(AppError::Forbidden {
                        code: "bucket_access_denied",
                        message: "API key does not have access to this bucket".to_owned(),
                    });
                }
            }
        }
        Ok(())
    }

    /// Checks ABAC path prefix restriction for API keys (segment-boundary-aware).
    pub fn check_prefix_access(&self, normalized_path: Option<&str>) -> Result<(), AppError> {
        let Self::ApiKey(key) = self else {
            return Ok(());
        };
        let Some(allowed_prefixes) = &key.allowed_prefixes else {
            return Ok(());
        };
        if allowed_prefixes.is_empty() {
            return Err(AppError::Forbidden {
                code: "prefix_access_denied",
                message: "API key does not permit access to any path prefix".to_owned(),
            });
        }
        if allowed_prefixes.iter().any(String::is_empty) {
            return Ok(());
        }
        let Some(path) = normalized_path else {
            return Err(AppError::Forbidden {
                code: "prefix_access_denied",
                message: "API key requires a file path within allowed_prefixes".to_owned(),
            });
        };
        if allowed_prefixes
            .iter()
            .any(|prefix| path_matches_prefix(path, prefix))
        {
            Ok(())
        } else {
            Err(AppError::Forbidden {
                code: "prefix_access_denied",
                message: "path is outside API key allowed_prefixes".to_owned(),
            })
        }
    }

    #[must_use]
    pub fn allowed_bucket_ids(&self) -> Option<&[Uuid]> {
        match self {
            Self::AdminSession(_) => None,
            Self::ApiKey(k) => k.allowed_bucket_ids.as_deref(),
        }
    }

    #[must_use]
    pub fn allowed_prefixes(&self) -> Option<&[String]> {
        match self {
            Self::AdminSession(_) => None,
            Self::ApiKey(k) => k.allowed_prefixes.as_deref(),
        }
    }
}

/// Service handling admin session authentication and API key verification.
#[derive(Clone)]
pub struct AuthService {
    pool: PgPool,
    api_key_pepper: Vec<u8>,
    session_pepper: Vec<u8>,
    session_ttl: Duration,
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
    ) -> Self {
        Self {
            pool,
            api_key_pepper: api_key_pepper.into(),
            session_pepper: session_pepper.into(),
            session_ttl,
        }
    }

    /// Authenticates an admin user by email/password and creates a DB-backed session row.
    /// Returns `(AdminMeResponse, raw_session_token, expires_at)`.
    pub async fn login(
        &self,
        req: &AdminLoginRequest,
        ip: Option<&str>,
        user_agent: Option<&str>,
    ) -> Result<(AdminMeResponse, String, DateTime<Utc>), AppError> {
        let email = req.email.trim().to_ascii_lowercase();
        if email.is_empty() || req.password.is_empty() {
            return Err(AppError::unauthorized("invalid email or password"));
        }

        #[derive(sqlx::FromRow)]
        struct UserRow {
            id: Uuid,
            email: String,
            password_hash: String,
            display_name: Option<String>,
            is_active: bool,
        }

        let user: Option<UserRow> = sqlx::query_as(
            "SELECT id, email, password_hash, display_name, is_active FROM users WHERE email = $1",
        )
        .bind(&email)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "lookup user for login"))?;

        let Some(user) = user else {
            return Err(AppError::unauthorized("invalid email or password"));
        };
        if !user.is_active {
            return Err(AppError::unauthorized("invalid email or password"));
        }

        let password = req.password.clone();
        let hash = user.password_hash.clone();
        let ok = tokio::task::spawn_blocking(move || verify_password(&password, &hash))
            .await
            .map_err(|e| AppError::internal(format!("password verify task failed: {e}")))?;
        if !ok {
            return Err(AppError::unauthorized("invalid email or password"));
        }

        #[derive(sqlx::FromRow)]
        struct MemberRow {
            project_id: Uuid,
            project_slug: String,
            project_name: String,
            role: String,
        }

        let membership: MemberRow = sqlx::query_as(
            r#"
            SELECT p.id AS project_id, p.slug AS project_slug, p.name AS project_name, pm.role
            FROM project_members pm
            JOIN projects p ON p.id = pm.project_id
            WHERE pm.user_id = $1
            ORDER BY
                CASE pm.role
                    WHEN 'owner' THEN 4
                    WHEN 'admin' THEN 3
                    WHEN 'developer' THEN 2
                    ELSE 1
                END DESC,
                p.created_at ASC
            LIMIT 1
            "#,
        )
        .bind(user.id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "lookup project membership"))?
        .ok_or_else(|| AppError::forbidden("user has no project membership"))?;

        let role = Role::from_str(&membership.role)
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
                id, user_id, project_id, token_hash, csrf_token, expires_at, ip, user_agent
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7::inet, $8)
            "#,
        )
        .bind(session_id)
        .bind(user.id)
        .bind(membership.project_id)
        .bind(&token_hash)
        .bind(&csrf_token)
        .bind(expires_at)
        .bind(parsed_ip.as_deref())
        .bind(user_agent)
        .execute(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "create user session"))?;

        let me = AdminMeResponse {
            user_id: UserId::from_uuid(user.id),
            email: user.email,
            display_name: user.display_name,
            project_id: ProjectId::from_uuid(membership.project_id),
            project_slug: membership.project_slug,
            project_name: membership.project_name,
            role,
            csrf_token,
        };
        Ok((me, raw_token, expires_at))
    }

    /// Authenticates an opaque admin session cookie token.
    pub async fn authenticate_session(
        &self,
        raw_token: &str,
    ) -> Result<AdminSessionPrincipal, AppError> {
        if raw_token.is_empty() {
            return Err(AppError::unauthorized("missing session token"));
        }
        let token_hash = hash_session_token(&self.session_pepper, raw_token);

        #[derive(sqlx::FromRow)]
        struct SessionRow {
            session_id: Uuid,
            user_id: Uuid,
            email: String,
            display_name: Option<String>,
            is_active: bool,
            project_id: Uuid,
            project_slug: String,
            project_name: String,
            role: String,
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
                u.display_name,
                u.is_active,
                s.project_id,
                p.slug AS project_slug,
                p.name AS project_name,
                pm.role,
                s.csrf_token,
                s.expires_at,
                s.revoked_at,
                s.last_seen_at
            FROM user_sessions s
            JOIN users u ON u.id = s.user_id
            JOIN projects p ON p.id = s.project_id
            JOIN project_members pm ON pm.project_id = s.project_id AND pm.user_id = s.user_id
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

        Ok(AdminSessionPrincipal {
            session_id: row.session_id,
            user_id: row.user_id,
            email: row.email,
            display_name: row.display_name,
            project_id: row.project_id,
            project_slug: row.project_slug,
            project_name: row.project_name,
            role,
            csrf_token: row.csrf_token,
        })
    }

    /// Constant-time CSRF token verification for state-changing admin cookie requests.
    pub fn verify_csrf(
        &self,
        principal: &AdminSessionPrincipal,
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

    /// Revokes an admin session by opaque token (idempotent).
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

    /// Converts an authenticated session principal to [`AdminMeResponse`].
    #[must_use]
    pub fn me(&self, principal: &AdminSessionPrincipal) -> AdminMeResponse {
        AdminMeResponse {
            user_id: UserId::from_uuid(principal.user_id),
            email: principal.email.clone(),
            display_name: principal.display_name.clone(),
            project_id: ProjectId::from_uuid(principal.project_id),
            project_slug: principal.project_slug.clone(),
            project_name: principal.project_name.clone(),
            role: principal.role,
            csrf_token: principal.csrf_token.clone(),
        }
    }

    /// Authenticates a Bearer API key (`fapi_{live|test}_{prefix}_{secret}`).
    pub async fn authenticate_api_key(&self, raw_key: &str) -> Result<ApiKeyPrincipal, AppError> {
        let parsed = parse_api_key(raw_key)
            .map_err(|_| AppError::unauthorized("invalid API key format"))?;

        #[derive(sqlx::FromRow)]
        struct KeyRow {
            id: Uuid,
            project_id: Uuid,
            environment: String,
            secret_hash: Vec<u8>,
            scopes: Vec<String>,
            allowed_bucket_ids: Option<Vec<Uuid>>,
            allowed_prefixes: Option<Vec<String>>,
            expires_at: Option<DateTime<Utc>>,
            revoked_at: Option<DateTime<Utc>>,
            last_used_at: Option<DateTime<Utc>>,
        }

        let rows: Vec<KeyRow> = sqlx::query_as(
            r#"
            SELECT
                id, project_id, environment, secret_hash, scopes,
                allowed_bucket_ids, allowed_prefixes, expires_at, revoked_at, last_used_at
            FROM api_keys
            WHERE prefix = $1 AND environment = $2
            "#,
        )
        .bind(&parsed.prefix)
        .bind(parsed.environment.as_str())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "lookup API key"))?;

        // Compare against all candidates matching prefix using constant-time HMAC equality.
        let mut matched: Option<KeyRow> = None;
        for row in rows {
            if verify_api_key_secret(&self.api_key_pepper, &parsed.secret, &row.secret_hash)
                && matched.is_none()
            {
                matched = Some(row);
            }
        }

        let row = matched.ok_or_else(|| AppError::unauthorized("invalid API key"))?;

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

        // Throttled async last_used_at update (>= 5 minutes).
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
            project_id: row.project_id,
            environment,
            scopes: row.scopes,
            allowed_bucket_ids: row.allowed_bucket_ids,
            allowed_prefixes: row.allowed_prefixes,
        })
    }
}

/// CRUD service for scoped project API keys.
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
    project_id: Uuid,
    name: String,
    environment: String,
    prefix: String,
    scopes: Vec<String>,
    allowed_bucket_ids: Option<Vec<Uuid>>,
    allowed_prefixes: Option<Vec<String>>,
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
        let allowed_bucket_ids = match self.allowed_bucket_ids {
            None => vec!["*".to_owned()],
            Some(ids) => ids
                .into_iter()
                .map(|id| BucketId::from_uuid(id).to_string())
                .collect(),
        };
        Ok(ApiKeyDto {
            id: ApiKeyId::from_uuid(self.id),
            project_id: ProjectId::from_uuid(self.project_id),
            name: self.name,
            environment,
            prefix: self.prefix,
            scopes: self.scopes,
            allowed_bucket_ids,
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

    pub async fn list(
        &self,
        ctx: &AuthContext,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> Result<PageResponse<ApiKeyDto>, AppError> {
        ctx.require_scope(scopes::API_KEYS_ADMIN)?;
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
                id, project_id, name, environment, prefix, scopes,
                allowed_bucket_ids, allowed_prefixes, expires_at, revoked_at,
                last_used_at, created_at, updated_at
            FROM api_keys
            WHERE project_id = $1
              AND ($2::uuid IS NULL OR id < $2)
            ORDER BY id DESC
            LIMIT $3
            "#,
        )
        .bind(ctx.project_id())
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

    pub async fn create(
        &self,
        ctx: &AuthContext,
        req: CreateApiKeyRequest,
    ) -> Result<CreateApiKeyResponse, AppError> {
        ctx.require_scope(scopes::API_KEYS_ADMIN)?;
        let name = req.name.trim();
        if name.is_empty() || name.len() > 128 {
            return Err(AppError::bad_request(
                "API key name must be between 1 and 128 characters",
            ));
        }
        validate_scopes(&req.scopes)?;
        let allowed_bucket_ids =
            parse_allowed_bucket_ids(&self.pool, ctx.project_id(), req.allowed_bucket_ids).await?;
        let allowed_prefixes = normalize_allowed_prefixes(req.allowed_prefixes)?;

        let generated = generate_api_key(req.environment, &self.api_key_pepper);
        let created_by_user_id = match ctx {
            AuthContext::AdminSession(s) => Some(s.user_id),
            AuthContext::ApiKey(_) => None,
        };

        let row: ApiKeyRow = sqlx::query_as(
            r#"
            INSERT INTO api_keys (
                id, project_id, name, environment, prefix, secret_hash, scopes,
                allowed_bucket_ids, allowed_prefixes, expires_at, created_by_user_id
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
            RETURNING
                id, project_id, name, environment, prefix, scopes,
                allowed_bucket_ids, allowed_prefixes, expires_at, revoked_at,
                last_used_at, created_at, updated_at
            "#,
        )
        .bind(Uuid::now_v7())
        .bind(ctx.project_id())
        .bind(name)
        .bind(generated.environment.as_str())
        .bind(&generated.prefix)
        .bind(&generated.secret_hash)
        .bind(&req.scopes)
        .bind(&allowed_bucket_ids)
        .bind(&allowed_prefixes)
        .bind(req.expires_at)
        .bind(created_by_user_id)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "create API key"))?;

        Ok(CreateApiKeyResponse {
            api_key: row.into_dto()?,
            secret: generated.full_key,
        })
    }

    pub async fn get(&self, ctx: &AuthContext, key_id: ApiKeyId) -> Result<ApiKeyDto, AppError> {
        ctx.require_scope(scopes::API_KEYS_ADMIN)?;
        let row: ApiKeyRow = sqlx::query_as(
            r#"
            SELECT
                id, project_id, name, environment, prefix, scopes,
                allowed_bucket_ids, allowed_prefixes, expires_at, revoked_at,
                last_used_at, created_at, updated_at
            FROM api_keys
            WHERE id = $1 AND project_id = $2
            "#,
        )
        .bind(key_id.as_uuid())
        .bind(ctx.project_id())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "get API key"))?
        .ok_or_else(|| AppError::not_found("API key not found"))?;
        row.into_dto()
    }

    pub async fn patch(
        &self,
        ctx: &AuthContext,
        key_id: ApiKeyId,
        req: PatchApiKeyRequest,
    ) -> Result<ApiKeyDto, AppError> {
        ctx.require_scope(scopes::API_KEYS_ADMIN)?;
        let existing = self.get(ctx, key_id).await?;

        let name = match req.name {
            Some(n) => {
                let t = n.trim().to_owned();
                if t.is_empty() || t.len() > 128 {
                    return Err(AppError::bad_request(
                        "API key name must be between 1 and 128 characters",
                    ));
                }
                t
            }
            None => existing.name,
        };
        let scopes_vec = match req.scopes {
            Some(s) => {
                validate_scopes(&s)?;
                s
            }
            None => existing.scopes,
        };
        let allowed_bucket_ids = match req.allowed_bucket_ids {
            Some(ids) => parse_allowed_bucket_ids(&self.pool, ctx.project_id(), Some(ids)).await?,
            None => {
                if existing.allowed_bucket_ids.len() == 1 && existing.allowed_bucket_ids[0] == "*" {
                    None
                } else {
                    parse_allowed_bucket_ids(
                        &self.pool,
                        ctx.project_id(),
                        Some(existing.allowed_bucket_ids),
                    )
                    .await?
                }
            }
        };
        let allowed_prefixes = match req.allowed_prefixes {
            Some(p) => normalize_allowed_prefixes(Some(p))?,
            None => existing.allowed_prefixes,
        };
        let expires_at = req.expires_at.or(existing.expires_at);

        let row: ApiKeyRow = sqlx::query_as(
            r#"
            UPDATE api_keys
            SET
                name = $3,
                scopes = $4,
                allowed_bucket_ids = $5,
                allowed_prefixes = $6,
                expires_at = $7,
                updated_at = now()
            WHERE id = $1 AND project_id = $2
            RETURNING
                id, project_id, name, environment, prefix, scopes,
                allowed_bucket_ids, allowed_prefixes, expires_at, revoked_at,
                last_used_at, created_at, updated_at
            "#,
        )
        .bind(key_id.as_uuid())
        .bind(ctx.project_id())
        .bind(&name)
        .bind(&scopes_vec)
        .bind(&allowed_bucket_ids)
        .bind(&allowed_prefixes)
        .bind(expires_at)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "update API key"))?
        .ok_or_else(|| AppError::not_found("API key not found"))?;
        row.into_dto()
    }

    pub async fn revoke(&self, ctx: &AuthContext, key_id: ApiKeyId) -> Result<ApiKeyDto, AppError> {
        ctx.require_scope(scopes::API_KEYS_ADMIN)?;
        let row: ApiKeyRow = sqlx::query_as(
            r#"
            UPDATE api_keys
            SET revoked_at = COALESCE(revoked_at, now()), updated_at = now()
            WHERE id = $1 AND project_id = $2
            RETURNING
                id, project_id, name, environment, prefix, scopes,
                allowed_bucket_ids, allowed_prefixes, expires_at, revoked_at,
                last_used_at, created_at, updated_at
            "#,
        )
        .bind(key_id.as_uuid())
        .bind(ctx.project_id())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "revoke API key"))?
        .ok_or_else(|| AppError::not_found("API key not found"))?;
        row.into_dto()
    }
}

fn validate_scopes(scopes_list: &[String]) -> Result<(), AppError> {
    if scopes_list.is_empty() {
        return Err(AppError::bad_request("scopes must not be empty"));
    }
    for scope in scopes_list {
        if !VALID_SCOPES.contains(&scope.as_str()) {
            return Err(AppError::bad_request(format!("unknown scope '{scope}'")));
        }
    }
    Ok(())
}

async fn parse_allowed_bucket_ids(
    pool: &PgPool,
    project_id: Uuid,
    raw: Option<Vec<String>>,
) -> Result<Option<Vec<Uuid>>, AppError> {
    let Some(list) = raw else {
        return Ok(None);
    };
    if list.is_empty() || list.iter().any(|item| item == "*") {
        return Ok(None);
    }
    let mut parsed = Vec::with_capacity(list.len());
    for item in list {
        let id = BucketId::from_str(&item)
            .map_err(|e| AppError::bad_request(format!("invalid bucket id '{item}': {e}")))?;
        parsed.push(id.as_uuid());
    }
    // Confirm every bucket belongs to this project.
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM buckets WHERE project_id = $1 AND id = ANY($2)",
    )
    .bind(project_id)
    .bind(&parsed)
    .fetch_one(pool)
    .await
    .map_err(|e| map_db_err(e, "validate allowed_bucket_ids"))?;
    let mut unique = parsed.clone();
    unique.sort();
    unique.dedup();
    if count != unique.len() as i64 {
        return Err(AppError::bad_request(
            "one or more allowed_bucket_ids do not exist in this project",
        ));
    }
    Ok(Some(unique))
}

fn normalize_allowed_prefixes(raw: Option<Vec<String>>) -> Result<Option<Vec<String>>, AppError> {
    let Some(list) = raw else {
        return Ok(None);
    };
    let mut out = Vec::with_capacity(list.len());
    for item in list {
        let norm = normalize_prefix(&item)
            .map_err(|e| AppError::bad_request(format!("invalid allowed prefix '{item}': {e}")))?;
        out.push(norm);
    }
    Ok(Some(out))
}

fn parse_ip_string(ip: Option<&str>) -> Option<String> {
    ip.and_then(|s| s.trim().parse::<IpAddr>().ok())
        .map(|addr| addr.to_string())
}
