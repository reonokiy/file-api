//! Admin-only usage dashboard and background job queue inspection service.

use crate::auth::AuthContext;
use crate::db_err::{clamp_limit, i64_to_u64, map_db_err};
use crate::quota::{QuotaService, SYSTEM_SCOPE};
use api_types::{
    AdminUsageResponse, AppError, CacheStatsDto, IdCursor, JobDto, JobStatus, PageResponse,
};
use cache::SmallFileCache;
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use std::str::FromStr;
use std::sync::Arc;
use uuid::Uuid;

/// Aggregated counts of background queue jobs by status.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct JobQueueCounts {
    pub pending: u64,
    pub running: u64,
    pub done: u64,
    pub dead: u64,
}

/// Service powering `/v1/admin/usage` and `/v1/admin/jobs`.
#[derive(Clone)]
pub struct AdminDashboardService {
    pool: PgPool,
    cache: Arc<dyn SmallFileCache>,
    quota: QuotaService,
    system_quota_bytes: i64,
    storage_bucket: String,
}

impl std::fmt::Debug for AdminDashboardService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminDashboardService")
            .field("storage_bucket", &self.storage_bucket)
            .finish()
    }
}

impl AdminDashboardService {
    #[must_use]
    pub fn new(
        pool: PgPool,
        cache: Arc<dyn SmallFileCache>,
        system_quota_bytes: i64,
        storage_bucket: String,
    ) -> Self {
        Self {
            pool,
            cache,
            quota: QuotaService::new(),
            system_quota_bytes,
            storage_bucket,
        }
    }

    /// Returns system quota usage, cache stats, user/key/node/ACL counts (admin only).
    pub async fn usage(&self, ctx: &AuthContext) -> Result<AdminUsageResponse, AppError> {
        ctx.require_admin_session()?;

        let system_quota = self
            .quota
            .get_scope_usage(&self.pool, SYSTEM_SCOPE, self.system_quota_bytes)
            .await?;

        let user_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| map_db_err(e, "count users"))?;

        let active_user_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE is_active = true")
                .fetch_one(&self.pool)
                .await
                .map_err(|e| map_db_err(e, "count active users"))?;

        let active_api_key_count: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*) FROM api_keys
            WHERE revoked_at IS NULL
              AND (expires_at IS NULL OR expires_at > now())
            "#,
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "count active API keys"))?;

        let active_file_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM fs_nodes WHERE kind = 'file' AND status = 'active'",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "count active files"))?;

        let active_dir_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM fs_nodes WHERE kind = 'dir' AND status = 'active'",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "count active directories"))?;

        let deleting_node_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM fs_nodes WHERE status = 'deleting'")
                .fetch_one(&self.pool)
                .await
                .map_err(|e| map_db_err(e, "count deleting nodes"))?;

        let acl_rule_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM directory_acls")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| map_db_err(e, "count directory ACL rules"))?;

        let stats = self.cache.stats();
        let cache = CacheStatsDto {
            hits: stats.hits,
            misses: stats.misses,
            inflight_downloads: u64::try_from(stats.inflight_downloads).unwrap_or(0),
            max_inflight_downloads: u64::try_from(stats.max_inflight_downloads).unwrap_or(0),
            max_object_bytes: u64::try_from(self.cache.max_object_bytes()).unwrap_or(0),
        };

        Ok(AdminUsageResponse {
            system_quota,
            cache,
            storage_bucket: self.storage_bucket.clone(),
            user_count: i64_to_u64(user_count),
            active_user_count: i64_to_u64(active_user_count),
            active_api_key_count: i64_to_u64(active_api_key_count),
            active_file_count: i64_to_u64(active_file_count),
            active_dir_count: i64_to_u64(active_dir_count),
            deleting_node_count: i64_to_u64(deleting_node_count),
            acl_rule_count: i64_to_u64(acl_rule_count),
        })
    }

    /// Returns queue counts grouped by status (admin only).
    pub async fn job_queue_counts(&self, ctx: &AuthContext) -> Result<JobQueueCounts, AppError> {
        ctx.require_admin_session()?;

        #[derive(sqlx::FromRow)]
        struct CountRow {
            status: String,
            cnt: i64,
        }

        let rows: Vec<CountRow> =
            sqlx::query_as("SELECT status, COUNT(*) AS cnt FROM jobs GROUP BY status")
                .fetch_all(&self.pool)
                .await
                .map_err(|e| map_db_err(e, "count jobs by status"))?;

        let mut counts = JobQueueCounts::default();
        for row in rows {
            let v = i64_to_u64(row.cnt);
            match row.status.as_str() {
                "pending" => counts.pending = v,
                "running" => counts.running = v,
                "done" => counts.done = v,
                "dead" => counts.dead = v,
                _ => {}
            }
        }
        Ok(counts)
    }

    /// Lists background jobs ordered by `id DESC` (admin only).
    pub async fn list_jobs(
        &self,
        ctx: &AuthContext,
        status: Option<JobStatus>,
        queue: Option<&str>,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> Result<PageResponse<JobDto>, AppError> {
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

        #[derive(sqlx::FromRow)]
        struct JobRow {
            id: Uuid,
            queue: String,
            payload: serde_json::Value,
            status: String,
            attempts: i32,
            max_attempts: i32,
            run_at: DateTime<Utc>,
            locked_by: Option<String>,
            locked_until: Option<DateTime<Utc>>,
            last_error: Option<String>,
            created_at: DateTime<Utc>,
            updated_at: DateTime<Utc>,
        }

        let fetch_limit = i64::from(limit) + 1;
        let rows: Vec<JobRow> = sqlx::query_as(
            r#"
            SELECT
                id, queue, payload, status, attempts, max_attempts, run_at,
                locked_by, locked_until, last_error, created_at, updated_at
            FROM jobs
            WHERE ($1::text IS NULL OR status = $1)
              AND ($2::text IS NULL OR queue = $2)
              AND ($3::uuid IS NULL OR id < $3)
            ORDER BY id DESC
            LIMIT $4
            "#,
        )
        .bind(status.map(JobStatus::as_str))
        .bind(queue)
        .bind(cursor_id)
        .bind(fetch_limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "list jobs"))?;

        let has_more = rows.len() > limit as usize;
        let mut items = Vec::with_capacity(limit as usize);
        let mut last_id = None;
        for row in rows.into_iter().take(limit as usize) {
            last_id = Some(row.id);
            let job_status = JobStatus::from_str(&row.status)
                .map_err(|e| AppError::internal(format!("invalid job status in database: {e}")))?;
            items.push(JobDto {
                id: row.id,
                queue: row.queue,
                payload: row.payload,
                status: job_status,
                attempts: row.attempts,
                max_attempts: row.max_attempts,
                run_at: row.run_at,
                locked_by: row.locked_by,
                locked_until: row.locked_until,
                last_error: row.last_error,
                created_at: row.created_at,
                updated_at: row.updated_at,
            });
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
}
