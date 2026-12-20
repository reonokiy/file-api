//! User directory listing, admin patching, and home/quota provisioning helpers.

use crate::auth::AuthContext;
use crate::crypto::derive_handle;
use crate::db_err::{clamp_limit, i64_to_u64, map_db_err, u64_to_i64};
use crate::quota::{user_scope_key, QuotaService};
use api_types::{AppError, IdCursor, PageResponse, PatchUserRequest, Role, UserDto, UserId};
use chrono::{DateTime, Utc};
use sqlx::{PgPool, Postgres, Transaction};
use std::str::FromStr;
use uuid::Uuid;

/// Formats the canonical home directory path for a user handle.
#[must_use]
pub fn user_home_path(handle: &str) -> String {
    format!("/users/{handle}")
}

/// Ensures the core system directories `/`, `/shared`, `/users`, `/public`, and `/internal` exist idempotently.
pub async fn ensure_system_roots(tx: &mut Transaction<'_, Postgres>) -> Result<(), AppError> {
    let roots: [(&str, Option<&str>, &str); 5] = [
        ("/", None, "/"),
        ("/shared", Some("/"), "shared"),
        ("/users", Some("/"), "users"),
        ("/public", Some("/"), "public"),
        ("/internal", Some("/"), "internal"),
    ];
    for (path, parent_path, name) in roots {
        sqlx::query(
            r#"
            INSERT INTO fs_nodes (id, kind, path, parent_path, name, is_system, status)
            VALUES ($1, 'dir', $2, $3, $4, true, 'active')
            ON CONFLICT (path) WHERE status = 'active' DO NOTHING
            "#,
        )
        .bind(Uuid::now_v7())
        .bind(path)
        .bind(parent_path)
        .bind(name)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_db_err(e, "ensure system root dir"))?;
    }
    Ok(())
}

/// Ensures `/users/{handle}` system dir and `'user:<id>'` `quota_usage` row exist idempotently.
pub async fn ensure_user_home_and_quota(
    tx: &mut Transaction<'_, Postgres>,
    user_id: Uuid,
    handle: &str,
) -> Result<(), AppError> {
    ensure_system_roots(tx).await?;
    let home_path = user_home_path(handle);
    sqlx::query(
        r#"
        INSERT INTO fs_nodes (id, kind, path, parent_path, name, owner_user_id, is_system, status)
        VALUES ($1, 'dir', $2, '/users', $3, $4, true, 'active')
        ON CONFLICT (path) WHERE status = 'active' DO NOTHING
        "#,
    )
    .bind(Uuid::now_v7())
    .bind(&home_path)
    .bind(handle)
    .bind(user_id)
    .execute(&mut **tx)
    .await
    .map_err(|e| map_db_err(e, "ensure user home directory"))?;

    QuotaService::new()
        .ensure_scope_row(tx, &user_scope_key(user_id))
        .await?;
    Ok(())
}

/// Generates a collision-free handle inside `tx` by appending `-2`, `-3`, ... if needed.
pub async fn allocate_unique_handle(
    tx: &mut Transaction<'_, Postgres>,
    email: &str,
    fallback: &str,
) -> Result<String, AppError> {
    let base = derive_handle(email, fallback);
    let mut candidate = base.clone();
    let mut suffix: u32 = 2;

    loop {
        let taken: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE handle = $1)")
                .bind(&candidate)
                .fetch_one(&mut **tx)
                .await
                .map_err(|e| map_db_err(e, "check handle uniqueness"))?;
        if !taken {
            return Ok(candidate);
        }
        let suffix_str = format!("-{suffix}");
        let max_base = 32usize.saturating_sub(suffix_str.len());
        let trimmed = base[..base.len().min(max_base)].trim_end_matches('-');
        candidate = format!("{trimmed}{suffix_str}");
        suffix += 1;
        if suffix > 10_000 {
            return Err(AppError::internal("failed to allocate unique user handle"));
        }
    }
}

#[derive(sqlx::FromRow)]
struct UserQuotaRow {
    id: Uuid,
    email: String,
    handle: String,
    display_name: Option<String>,
    role: String,
    is_active: bool,
    email_verified: bool,
    quota_bytes: i64,
    used_bytes: i64,
    reserved_bytes: i64,
    file_count: i64,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl UserQuotaRow {
    fn into_dto(self) -> Result<UserDto, AppError> {
        let role = Role::from_str(&self.role)
            .map_err(|e| AppError::internal(format!("invalid role in db: {e}")))?;
        let home_path = user_home_path(&self.handle);
        Ok(UserDto {
            id: UserId::from_uuid(self.id),
            email: self.email,
            handle: self.handle,
            home_path,
            display_name: self.display_name,
            role,
            is_active: self.is_active,
            email_verified: self.email_verified,
            quota_bytes: i64_to_u64(self.quota_bytes),
            used_bytes: i64_to_u64(self.used_bytes),
            reserved_bytes: i64_to_u64(self.reserved_bytes),
            file_count: i64_to_u64(self.file_count),
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

/// Admin-only user management service.
#[derive(Debug, Clone)]
pub struct UserService {
    pool: PgPool,
}

impl UserService {
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Lists all users joined with per-user quota usage (admin only).
    pub async fn list(
        &self,
        ctx: &AuthContext,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> Result<PageResponse<UserDto>, AppError> {
        ctx.require_admin_session()?;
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
        let rows: Vec<UserQuotaRow> = sqlx::query_as(
            r#"
            SELECT
                u.id, u.email, u.handle, u.display_name, u.role, u.is_active,
                u.email_verified, u.quota_bytes,
                COALESCE(q.used_bytes, 0) AS used_bytes,
                COALESCE(q.reserved_bytes, 0) AS reserved_bytes,
                COALESCE(q.file_count, 0) AS file_count,
                u.created_at, u.updated_at
            FROM users u
            LEFT JOIN quota_usage q ON q.scope_key = 'user:' || u.id::text
            WHERE ($1::uuid IS NULL OR u.id < $1)
            ORDER BY u.id DESC
            LIMIT $2
            "#,
        )
        .bind(cursor_id)
        .bind(fetch_limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "list users"))?;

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

    /// Updates mutable user attributes (`display_name`, `role`, `is_active`, `quota_bytes`) (admin only).
    pub async fn patch(
        &self,
        ctx: &AuthContext,
        user_id: UserId,
        req: PatchUserRequest,
    ) -> Result<UserDto, AppError> {
        let session = ctx.require_admin_session()?;

        if user_id.as_uuid() == session.user_id
            && (req.is_active == Some(false) || req.role == Some(Role::Member))
        {
            return Err(AppError::BadRequest {
                code: "cannot_modify_own_admin_status",
                message: "administrators cannot deactivate or demote themselves".to_owned(),
            });
        }

        let quota_i64 = req
            .quota_bytes
            .map(|q| u64_to_i64(q, "quota_bytes"))
            .transpose()?;

        let updated: Option<Uuid> = sqlx::query_scalar(
            r#"
            UPDATE users
            SET
                display_name = COALESCE($2, display_name),
                role = COALESCE($3, role),
                is_active = COALESCE($4, is_active),
                quota_bytes = COALESCE($5, quota_bytes),
                updated_at = now()
            WHERE id = $1
            RETURNING id
            "#,
        )
        .bind(user_id.as_uuid())
        .bind(req.display_name.as_deref().map(str::trim))
        .bind(req.role.map(Role::as_str))
        .bind(req.is_active)
        .bind(quota_i64)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "update user"))?;

        if updated.is_none() {
            return Err(AppError::not_found("user not found"));
        }

        let row: UserQuotaRow = sqlx::query_as(
            r#"
            SELECT
                u.id, u.email, u.handle, u.display_name, u.role, u.is_active,
                u.email_verified, u.quota_bytes,
                COALESCE(q.used_bytes, 0) AS used_bytes,
                COALESCE(q.reserved_bytes, 0) AS reserved_bytes,
                COALESCE(q.file_count, 0) AS file_count,
                u.created_at, u.updated_at
            FROM users u
            LEFT JOIN quota_usage q ON q.scope_key = 'user:' || u.id::text
            WHERE u.id = $1
            "#,
        )
        .bind(user_id.as_uuid())
        .fetch_one(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "fetch updated user"))?;

        row.into_dto()
    }
}
