//! Atomic quota reservation, commit, release, and append-only `quota_ledger` accounting.

use crate::db_err::{i64_to_u64, map_db_err};
use api_types::{AppError, ProjectId, QuotaUsageDto};
use chrono::{DateTime, Utc};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

/// Retry-After hint returned when `max_concurrent_pending_uploads` is saturated.
pub const PENDING_UPLOADS_RETRY_AFTER_SECS: u64 = 5;

/// Parameters for reserving quota for a pending upload session.
#[derive(Debug, Clone, Copy)]
pub struct ReserveQuotaParams {
    pub project_id: Uuid,
    pub file_id: Uuid,
    pub upload_id: Uuid,
    pub size_bytes: i64,
    pub reason: &'static str,
}

/// Service managing project quota enforcement and append-only ledger records.
#[derive(Debug, Clone, Default)]
pub struct QuotaService;

impl QuotaService {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Ensures a zero-initialized `quota_usage` row exists for `project_id`.
    pub async fn ensure_project_row(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        project_id: Uuid,
    ) -> Result<(), AppError> {
        sqlx::query(
            r#"
            INSERT INTO quota_usage (project_id, used_bytes, reserved_bytes, file_count, reserved_file_count)
            VALUES ($1, 0, 0, 0, 0)
            ON CONFLICT (project_id) DO NOTHING
            "#,
        )
        .bind(project_id)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_db_err(e, "ensure quota_usage row"))?;
        Ok(())
    }

    /// Atomically reserves `size_bytes` and 1 pending file slot within `tx`.
    ///
    /// Distinguishes `429 too_many_pending_uploads` (with `retry_after_seconds`) from
    /// `403 quota_exceeded`. Safe to replay thanks to unique `quota_ledger.idempotency_key`
    /// (`reserve:<upload_id>`).
    pub async fn reserve(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        params: ReserveQuotaParams,
    ) -> Result<(), AppError> {
        if params.size_bytes < 0 {
            return Err(AppError::bad_request("size_bytes must be >= 0"));
        }

        let ledger_key = format!("reserve:{}", params.upload_id);
        let inserted = sqlx::query(
            r#"
            INSERT INTO quota_ledger (
                id, project_id, file_id, upload_id, reason,
                delta_used_bytes, delta_reserved_bytes,
                delta_file_count, delta_reserved_file_count,
                idempotency_key
            )
            VALUES ($1, $2, $3, $4, $5, 0, $6, 0, 1, $7)
            ON CONFLICT (idempotency_key) DO NOTHING
            "#,
        )
        .bind(Uuid::now_v7())
        .bind(params.project_id)
        .bind(params.file_id)
        .bind(params.upload_id)
        .bind(params.reason)
        .bind(params.size_bytes)
        .bind(&ledger_key)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_db_err(e, "insert quota reserve ledger"))?
        .rows_affected();

        if inserted == 0 {
            return Ok(());
        }

        // Lock quota_usage row to serialize concurrent reservations cleanly and produce exact errors.
        #[derive(sqlx::FromRow)]
        struct LockedQuota {
            quota_bytes: i64,
            quota_file_count: Option<i64>,
            max_concurrent_pending_uploads: i32,
            used_bytes: i64,
            reserved_bytes: i64,
            file_count: i64,
            reserved_file_count: i64,
        }

        let row: LockedQuota = sqlx::query_as(
            r#"
            SELECT
                p.quota_bytes,
                p.quota_file_count,
                p.max_concurrent_pending_uploads,
                q.used_bytes,
                q.reserved_bytes,
                q.file_count,
                q.reserved_file_count
            FROM projects p
            JOIN quota_usage q ON q.project_id = p.id
            WHERE p.id = $1
            FOR UPDATE OF q
            "#,
        )
        .bind(params.project_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| map_db_err(e, "lock quota_usage row"))?
        .ok_or_else(|| AppError::not_found("project quota record not found"))?;

        let next_pending = i128::from(row.reserved_file_count) + 1;
        if next_pending > i128::from(row.max_concurrent_pending_uploads) {
            return Err(AppError::TooManyPendingUploads {
                message: format!(
                    "project has reached max concurrent pending uploads ({})",
                    row.max_concurrent_pending_uploads
                ),
                retry_after_seconds: PENDING_UPLOADS_RETRY_AFTER_SECS,
            });
        }

        let next_bytes =
            i128::from(row.used_bytes) + i128::from(row.reserved_bytes) + i128::from(params.size_bytes);
        if next_bytes > i128::from(row.quota_bytes) {
            return Err(AppError::quota_exceeded("project storage byte quota exceeded"));
        }

        if let Some(max_files) = row.quota_file_count {
            let next_files = i128::from(row.file_count) + i128::from(row.reserved_file_count) + 1;
            if next_files > i128::from(max_files) {
                return Err(AppError::quota_exceeded("project file count quota exceeded"));
            }
        }

        let updated = sqlx::query(
            r#"
            UPDATE quota_usage q
            SET
                reserved_bytes = q.reserved_bytes + $2,
                reserved_file_count = q.reserved_file_count + 1,
                updated_at = now()
            FROM projects p
            WHERE q.project_id = $1
              AND p.id = q.project_id
              AND (q.used_bytes::numeric + q.reserved_bytes::numeric + $2::numeric) <= p.quota_bytes::numeric
              AND (p.quota_file_count IS NULL OR (q.file_count + q.reserved_file_count + 1) <= p.quota_file_count)
              AND (q.reserved_file_count + 1) <= p.max_concurrent_pending_uploads
            "#,
        )
        .bind(params.project_id)
        .bind(params.size_bytes)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_db_err(e, "reserve quota_usage"))?
        .rows_affected();

        if updated != 1 {
            return Err(AppError::quota_exceeded("project quota exceeded"));
        }

        Ok(())
    }

    /// Commits a previously reserved upload into active usage (`commit:<upload_id>`).
    pub async fn commit(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        project_id: Uuid,
        file_id: Uuid,
        upload_id: Uuid,
        size_bytes: i64,
    ) -> Result<(), AppError> {
        let ledger_key = format!("commit:{upload_id}");
        let inserted = sqlx::query(
            r#"
            INSERT INTO quota_ledger (
                id, project_id, file_id, upload_id, reason,
                delta_used_bytes, delta_reserved_bytes,
                delta_file_count, delta_reserved_file_count,
                idempotency_key
            )
            VALUES ($1, $2, $3, $4, 'upload_commit', $5, -$5, 1, -1, $6)
            ON CONFLICT (idempotency_key) DO NOTHING
            "#,
        )
        .bind(Uuid::now_v7())
        .bind(project_id)
        .bind(file_id)
        .bind(upload_id)
        .bind(size_bytes)
        .bind(&ledger_key)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_db_err(e, "insert quota commit ledger"))?
        .rows_affected();

        if inserted == 0 {
            return Ok(());
        }

        let updated = sqlx::query(
            r#"
            UPDATE quota_usage
            SET
                used_bytes = used_bytes + $2,
                reserved_bytes = reserved_bytes - $2,
                file_count = file_count + 1,
                reserved_file_count = reserved_file_count - 1,
                updated_at = now()
            WHERE project_id = $1
              AND reserved_bytes >= $2
              AND reserved_file_count >= 1
            "#,
        )
        .bind(project_id)
        .bind(size_bytes)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_db_err(e, "commit quota_usage"))?
        .rows_affected();

        if updated != 1 {
            return Err(AppError::internal(format!(
                "quota_usage commit invariant failed for project {project_id}, upload {upload_id}"
            )));
        }

        Ok(())
    }

    /// Releases a previously reserved upload slot without adding to active usage (`release:<upload_id>`).
    pub async fn release(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        project_id: Uuid,
        file_id: Uuid,
        upload_id: Uuid,
        size_bytes: i64,
        reason: &str,
    ) -> Result<(), AppError> {
        let ledger_key = format!("release:{upload_id}");
        let inserted = sqlx::query(
            r#"
            INSERT INTO quota_ledger (
                id, project_id, file_id, upload_id, reason,
                delta_used_bytes, delta_reserved_bytes,
                delta_file_count, delta_reserved_file_count,
                idempotency_key
            )
            VALUES ($1, $2, $3, $4, $5, 0, -$6, 0, -1, $7)
            ON CONFLICT (idempotency_key) DO NOTHING
            "#,
        )
        .bind(Uuid::now_v7())
        .bind(project_id)
        .bind(file_id)
        .bind(upload_id)
        .bind(reason)
        .bind(size_bytes)
        .bind(&ledger_key)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_db_err(e, "insert quota release ledger"))?
        .rows_affected();

        if inserted == 0 {
            return Ok(());
        }

        let updated = sqlx::query(
            r#"
            UPDATE quota_usage
            SET
                reserved_bytes = GREATEST(0, reserved_bytes - $2),
                reserved_file_count = GREATEST(0, reserved_file_count - 1),
                updated_at = now()
            WHERE project_id = $1
            "#,
        )
        .bind(project_id)
        .bind(size_bytes)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_db_err(e, "release quota_usage"))?
        .rows_affected();

        if updated != 1 {
            return Err(AppError::internal(format!(
                "quota_usage release missing row for project {project_id}, upload {upload_id}"
            )));
        }

        Ok(())
    }

    /// Releases active storage usage after a file is hard-deleted (`delete:<file_id>`).
    pub async fn release_on_hard_delete(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        project_id: Uuid,
        file_id: Uuid,
        size_bytes: i64,
        reason: &str,
    ) -> Result<(), AppError> {
        let ledger_key = format!("delete:{file_id}");
        let inserted = sqlx::query(
            r#"
            INSERT INTO quota_ledger (
                id, project_id, file_id, upload_id, reason,
                delta_used_bytes, delta_reserved_bytes,
                delta_file_count, delta_reserved_file_count,
                idempotency_key
            )
            VALUES ($1, $2, $3, NULL, $4, -$5, 0, -1, 0, $6)
            ON CONFLICT (idempotency_key) DO NOTHING
            "#,
        )
        .bind(Uuid::now_v7())
        .bind(project_id)
        .bind(file_id)
        .bind(reason)
        .bind(size_bytes)
        .bind(&ledger_key)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_db_err(e, "insert quota delete ledger"))?
        .rows_affected();

        if inserted == 0 {
            return Ok(());
        }

        let updated = sqlx::query(
            r#"
            UPDATE quota_usage
            SET
                used_bytes = GREATEST(0, used_bytes - $2),
                file_count = GREATEST(0, file_count - 1),
                updated_at = now()
            WHERE project_id = $1
            "#,
        )
        .bind(project_id)
        .bind(size_bytes)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_db_err(e, "release quota_usage on hard delete"))?
        .rows_affected();

        if updated != 1 {
            return Err(AppError::internal(format!(
                "quota_usage delete missing row for project {project_id}, file {file_id}"
            )));
        }

        Ok(())
    }

    /// Reads the current quota usage snapshot for `project_id`, including `deleting_file_count`.
    pub async fn get_usage(&self, pool: &PgPool, project_id: Uuid) -> Result<QuotaUsageDto, AppError> {
        #[derive(sqlx::FromRow)]
        struct Row {
            project_id: Uuid,
            quota_bytes: i64,
            quota_file_count: Option<i64>,
            quota_max_file_bytes: i64,
            max_concurrent_pending_uploads: i32,
            used_bytes: i64,
            reserved_bytes: i64,
            file_count: i64,
            reserved_file_count: i64,
            deleting_file_count: i64,
            updated_at: DateTime<Utc>,
        }

        let row: Row = sqlx::query_as(
            r#"
            SELECT
                p.id AS project_id,
                p.quota_bytes,
                p.quota_file_count,
                p.quota_max_file_bytes,
                p.max_concurrent_pending_uploads,
                q.used_bytes,
                q.reserved_bytes,
                q.file_count,
                q.reserved_file_count,
                COALESCE((
                    SELECT COUNT(*) FROM files f
                    WHERE f.project_id = p.id AND f.status = 'deleting'
                ), 0) AS deleting_file_count,
                q.updated_at
            FROM projects p
            JOIN quota_usage q ON q.project_id = p.id
            WHERE p.id = $1
            "#,
        )
        .bind(project_id)
        .fetch_optional(pool)
        .await
        .map_err(|e| map_db_err(e, "fetch quota usage"))?
        .ok_or_else(|| AppError::not_found("project quota usage not found"))?;

        Ok(QuotaUsageDto {
            project_id: ProjectId::from_uuid(row.project_id),
            quota_bytes: i64_to_u64(row.quota_bytes),
            quota_file_count: row.quota_file_count.map(i64_to_u64),
            quota_max_file_bytes: i64_to_u64(row.quota_max_file_bytes),
            max_concurrent_pending_uploads: u32::try_from(row.max_concurrent_pending_uploads)
                .unwrap_or(0),
            used_bytes: i64_to_u64(row.used_bytes),
            reserved_bytes: i64_to_u64(row.reserved_bytes),
            file_count: i64_to_u64(row.file_count),
            reserved_file_count: i64_to_u64(row.reserved_file_count),
            deleting_file_count: i64_to_u64(row.deleting_file_count),
            updated_at: row.updated_at,
        })
    }
}
