//! Atomic quota reservation, commit, release, and append-only `quota_ledger` accounting
//! for `'system'` and `'user:<uuid>'` scopes.

use crate::db_err::{i64_to_u64, map_db_err};
use api_types::{AppError, QuotaScopeDto};
use chrono::{DateTime, Utc};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

/// Scope key tracking aggregate system storage usage.
pub const SYSTEM_SCOPE: &str = "system";

/// Retry-After hint returned when `max_concurrent_pending_uploads` is saturated.
pub const PENDING_UPLOADS_RETRY_AFTER_SECS: u64 = 5;

/// Formats the per-user quota scope key (`user:<uuid>`).
#[must_use]
pub fn user_scope_key(user_id: Uuid) -> String {
    format!("user:{user_id}")
}

/// Parameters for reserving quota for a pending upload session.
#[derive(Debug, Clone, Copy)]
pub struct ReserveQuotaParams {
    pub user_id: Uuid,
    pub upload_id: Uuid,
    pub size_bytes: i64,
    pub system_quota_bytes: i64,
    pub max_concurrent_pending_uploads: i32,
    pub reason: &'static str,
}

/// Service managing system and per-user quota enforcement with append-only ledger records.
#[derive(Debug, Clone, Default)]
pub struct QuotaService;

impl QuotaService {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Ensures a zero-initialized `quota_usage` row exists for `scope_key`.
    pub async fn ensure_scope_row(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        scope_key: &str,
    ) -> Result<(), AppError> {
        sqlx::query(
            r#"
            INSERT INTO quota_usage (scope_key, used_bytes, reserved_bytes, file_count, reserved_file_count)
            VALUES ($1, 0, 0, 0, 0)
            ON CONFLICT (scope_key) DO NOTHING
            "#,
        )
        .bind(scope_key)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_db_err(e, "ensure quota_usage row"))?;
        Ok(())
    }

    /// Atomically reserves `size_bytes` and 1 pending file slot on both `'system'` and `'user:<id>'`.
    /// Locks `'system'` before `'user:<id>'` consistently to prevent deadlocks.
    pub async fn reserve(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        params: ReserveQuotaParams,
    ) -> Result<(), AppError> {
        if params.size_bytes < 0 {
            return Err(AppError::bad_request("size_bytes must be >= 0"));
        }

        let u_scope = user_scope_key(params.user_id);
        self.ensure_scope_row(tx, SYSTEM_SCOPE).await?;
        self.ensure_scope_row(tx, &u_scope).await?;

        let sys_key = format!("reserve:{SYSTEM_SCOPE}:{}", params.upload_id);
        let user_key = format!("reserve:{u_scope}:{}", params.upload_id);

        let sys_inserted = insert_ledger_row(
            tx,
            SYSTEM_SCOPE,
            Some(params.upload_id),
            params.reason,
            0,
            params.size_bytes,
            0,
            1,
            &sys_key,
        )
        .await?;
        let user_inserted = insert_ledger_row(
            tx,
            &u_scope,
            Some(params.upload_id),
            params.reason,
            0,
            params.size_bytes,
            0,
            1,
            &user_key,
        )
        .await?;

        if sys_inserted == 0 && user_inserted == 0 {
            return Ok(());
        }

        #[derive(sqlx::FromRow)]
        struct LockedScope {
            used_bytes: i64,
            reserved_bytes: i64,
            reserved_file_count: i64,
        }

        // Lock system first, then user.
        let sys_row: LockedScope = sqlx::query_as(
            r#"
            SELECT used_bytes, reserved_bytes, reserved_file_count
            FROM quota_usage
            WHERE scope_key = $1
            FOR UPDATE
            "#,
        )
        .bind(SYSTEM_SCOPE)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| map_db_err(e, "lock system quota_usage"))?;

        let user_row: LockedScope = sqlx::query_as(
            r#"
            SELECT used_bytes, reserved_bytes, reserved_file_count
            FROM quota_usage
            WHERE scope_key = $1
            FOR UPDATE
            "#,
        )
        .bind(&u_scope)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| map_db_err(e, "lock user quota_usage"))?;

        let user_quota_bytes: i64 =
            sqlx::query_scalar("SELECT quota_bytes FROM users WHERE id = $1")
                .bind(params.user_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(|e| map_db_err(e, "fetch user quota_bytes"))?
                .ok_or_else(|| AppError::not_found("user not found"))?;

        let next_pending = i128::from(user_row.reserved_file_count) + 1;
        if next_pending > i128::from(params.max_concurrent_pending_uploads) {
            return Err(AppError::TooManyPendingUploads {
                message: format!(
                    "max concurrent pending uploads reached ({})",
                    params.max_concurrent_pending_uploads
                ),
                retry_after_seconds: PENDING_UPLOADS_RETRY_AFTER_SECS,
            });
        }

        let next_sys_bytes = i128::from(sys_row.used_bytes)
            + i128::from(sys_row.reserved_bytes)
            + i128::from(params.size_bytes);
        if next_sys_bytes > i128::from(params.system_quota_bytes) {
            return Err(AppError::quota_exceeded("system storage quota exceeded"));
        }

        let next_user_bytes = i128::from(user_row.used_bytes)
            + i128::from(user_row.reserved_bytes)
            + i128::from(params.size_bytes);
        if next_user_bytes > i128::from(user_quota_bytes) {
            return Err(AppError::quota_exceeded("user storage quota exceeded"));
        }

        if sys_inserted == 1 {
            sqlx::query(
                r#"
                UPDATE quota_usage
                SET
                    reserved_bytes = reserved_bytes + $2,
                    reserved_file_count = reserved_file_count + 1,
                    updated_at = now()
                WHERE scope_key = $1
                "#,
            )
            .bind(SYSTEM_SCOPE)
            .bind(params.size_bytes)
            .execute(&mut **tx)
            .await
            .map_err(|e| map_db_err(e, "reserve system quota_usage"))?;
        }

        if user_inserted == 1 {
            sqlx::query(
                r#"
                UPDATE quota_usage
                SET
                    reserved_bytes = reserved_bytes + $2,
                    reserved_file_count = reserved_file_count + 1,
                    updated_at = now()
                WHERE scope_key = $1
                "#,
            )
            .bind(&u_scope)
            .bind(params.size_bytes)
            .execute(&mut **tx)
            .await
            .map_err(|e| map_db_err(e, "reserve user quota_usage"))?;
        }

        Ok(())
    }

    /// Commits a previously reserved upload into active usage on `'system'` and `'user:<id>'`.
    pub async fn commit(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        user_id: Uuid,
        node_id: Uuid,
        upload_id: Uuid,
        size_bytes: i64,
    ) -> Result<(), AppError> {
        let u_scope = user_scope_key(user_id);
        self.commit_scope(
            tx,
            SYSTEM_SCOPE,
            node_id,
            &format!("commit:{SYSTEM_SCOPE}:{upload_id}"),
            size_bytes,
        )
        .await?;
        self.commit_scope(
            tx,
            &u_scope,
            node_id,
            &format!("commit:{u_scope}:{upload_id}"),
            size_bytes,
        )
        .await?;
        Ok(())
    }

    async fn commit_scope(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        scope_key: &str,
        node_id: Uuid,
        ledger_key: &str,
        size_bytes: i64,
    ) -> Result<(), AppError> {
        let inserted = insert_ledger_row(
            tx,
            scope_key,
            Some(node_id),
            "upload_commit",
            size_bytes,
            -size_bytes,
            1,
            -1,
            ledger_key,
        )
        .await?;
        if inserted == 0 {
            return Ok(());
        }

        let updated = sqlx::query(
            r#"
            UPDATE quota_usage
            SET
                used_bytes = used_bytes + $2,
                reserved_bytes = GREATEST(0, reserved_bytes - $2),
                file_count = file_count + 1,
                reserved_file_count = GREATEST(0, reserved_file_count - 1),
                updated_at = now()
            WHERE scope_key = $1
            "#,
        )
        .bind(scope_key)
        .bind(size_bytes)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_db_err(e, "commit quota_usage"))?
        .rows_affected();

        if updated != 1 {
            return Err(AppError::internal(format!(
                "quota_usage commit missing row for scope {scope_key}"
            )));
        }
        Ok(())
    }

    /// Releases a previously reserved upload slot without adding to active usage.
    pub async fn release_reservation(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        user_id: Uuid,
        upload_id: Uuid,
        size_bytes: i64,
        reason: &str,
    ) -> Result<(), AppError> {
        let u_scope = user_scope_key(user_id);
        self.release_reservation_scope(
            tx,
            SYSTEM_SCOPE,
            upload_id,
            &format!("release:{SYSTEM_SCOPE}:{upload_id}"),
            size_bytes,
            reason,
        )
        .await?;
        self.release_reservation_scope(
            tx,
            &u_scope,
            upload_id,
            &format!("release:{u_scope}:{upload_id}"),
            size_bytes,
            reason,
        )
        .await?;
        Ok(())
    }

    async fn release_reservation_scope(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        scope_key: &str,
        upload_id: Uuid,
        ledger_key: &str,
        size_bytes: i64,
        reason: &str,
    ) -> Result<(), AppError> {
        self.ensure_scope_row(tx, scope_key).await?;
        let inserted = insert_ledger_row(
            tx,
            scope_key,
            Some(upload_id),
            reason,
            0,
            -size_bytes,
            0,
            -1,
            ledger_key,
        )
        .await?;
        if inserted == 0 {
            return Ok(());
        }

        sqlx::query(
            r#"
            UPDATE quota_usage
            SET
                reserved_bytes = GREATEST(0, reserved_bytes - $2),
                reserved_file_count = GREATEST(0, reserved_file_count - 1),
                updated_at = now()
            WHERE scope_key = $1
            "#,
        )
        .bind(scope_key)
        .bind(size_bytes)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_db_err(e, "release quota_usage"))?;
        Ok(())
    }

    /// Releases active storage usage for a retired/deleted file node (idempotent via ledger key).
    /// Safe to invoke both when marking `active -> deleting` and again in `blob.hard_delete`.
    pub async fn release_node_usage(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        owner_user_id: Option<Uuid>,
        node_id: Uuid,
        size_bytes: i64,
        reason: &str,
    ) -> Result<(), AppError> {
        self.release_active_scope(
            tx,
            SYSTEM_SCOPE,
            node_id,
            &format!("delete:{SYSTEM_SCOPE}:{node_id}"),
            size_bytes,
            reason,
        )
        .await?;
        if let Some(uid) = owner_user_id {
            let u_scope = user_scope_key(uid);
            self.release_active_scope(
                tx,
                &u_scope,
                node_id,
                &format!("delete:{u_scope}:{node_id}"),
                size_bytes,
                reason,
            )
            .await?;
        }
        Ok(())
    }

    async fn release_active_scope(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        scope_key: &str,
        node_id: Uuid,
        ledger_key: &str,
        size_bytes: i64,
        reason: &str,
    ) -> Result<(), AppError> {
        self.ensure_scope_row(tx, scope_key).await?;
        let inserted = insert_ledger_row(
            tx,
            scope_key,
            Some(node_id),
            reason,
            -size_bytes,
            0,
            -1,
            0,
            ledger_key,
        )
        .await?;
        if inserted == 0 {
            return Ok(());
        }

        sqlx::query(
            r#"
            UPDATE quota_usage
            SET
                used_bytes = GREATEST(0, used_bytes - $2),
                file_count = GREATEST(0, file_count - 1),
                updated_at = now()
            WHERE scope_key = $1
            "#,
        )
        .bind(scope_key)
        .bind(size_bytes)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_db_err(e, "release active quota_usage"))?;
        Ok(())
    }

    /// Reads the current quota snapshot for a given `scope_key`.
    pub async fn get_scope_usage(
        &self,
        pool: &PgPool,
        scope_key: &str,
        quota_bytes: i64,
    ) -> Result<QuotaScopeDto, AppError> {
        #[derive(sqlx::FromRow)]
        struct Row {
            used_bytes: i64,
            reserved_bytes: i64,
            file_count: i64,
            reserved_file_count: i64,
            updated_at: DateTime<Utc>,
        }

        let row: Option<Row> = sqlx::query_as(
            r#"
            SELECT used_bytes, reserved_bytes, file_count, reserved_file_count, updated_at
            FROM quota_usage
            WHERE scope_key = $1
            "#,
        )
        .bind(scope_key)
        .fetch_optional(pool)
        .await
        .map_err(|e| map_db_err(e, "fetch quota scope usage"))?;

        let Some(row) = row else {
            return Ok(QuotaScopeDto {
                scope_key: scope_key.to_owned(),
                quota_bytes: i64_to_u64(quota_bytes),
                used_bytes: 0,
                reserved_bytes: 0,
                file_count: 0,
                reserved_file_count: 0,
                updated_at: Utc::now(),
            });
        };

        Ok(QuotaScopeDto {
            scope_key: scope_key.to_owned(),
            quota_bytes: i64_to_u64(quota_bytes),
            used_bytes: i64_to_u64(row.used_bytes),
            reserved_bytes: i64_to_u64(row.reserved_bytes),
            file_count: i64_to_u64(row.file_count),
            reserved_file_count: i64_to_u64(row.reserved_file_count),
            updated_at: row.updated_at,
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn insert_ledger_row(
    tx: &mut Transaction<'_, Postgres>,
    scope_key: &str,
    ref_id: Option<Uuid>,
    reason: &str,
    delta_used_bytes: i64,
    delta_reserved_bytes: i64,
    delta_file_count: i64,
    delta_reserved_file_count: i64,
    idempotency_key: &str,
) -> Result<u64, AppError> {
    let affected = sqlx::query(
        r#"
        INSERT INTO quota_ledger (
            id, scope_key, ref_id, reason,
            delta_used_bytes, delta_reserved_bytes,
            delta_file_count, delta_reserved_file_count,
            idempotency_key
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
        ON CONFLICT (idempotency_key) DO NOTHING
        "#,
    )
    .bind(Uuid::now_v7())
    .bind(scope_key)
    .bind(ref_id)
    .bind(reason)
    .bind(delta_used_bytes)
    .bind(delta_reserved_bytes)
    .bind(delta_file_count)
    .bind(delta_reserved_file_count)
    .bind(idempotency_key)
    .execute(&mut **tx)
    .await
    .map_err(|e| map_db_err(e, "insert quota_ledger row"))?
    .rows_affected();
    Ok(affected)
}
