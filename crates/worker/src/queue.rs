//! PostgreSQL `FOR UPDATE SKIP LOCKED` job queue primitives, backoff calculation,
//! stale lease reaping, and advisory-xact-lock periodic scheduling.

use chrono::{DateTime, Utc};
use file_api_core::{
    enqueue_job, EmptyJobPayload, JOB_FILE_EXPIRE_TTL, JOB_MAINTENANCE_PRUNE,
    JOB_UPLOAD_CLEANUP_EXPIRED,
};
use sqlx::PgPool;
use std::time::Duration;
use uuid::Uuid;

/// Fixed 64-bit transaction-scoped advisory lock key for periodic job scheduling.
/// Never held as a session lock (PgBouncer transaction-pooling safe).
const SCHEDULER_ADVISORY_XACT_LOCK_KEY: i64 = 7_418_293_051_202_601;

/// Configuration for [`crate::WorkerRunner`].
#[derive(Debug, Clone)]
pub struct WorkerConfig {
    pub worker_id: String,
    pub concurrency: usize,
    pub poll_interval: Duration,
    pub lease_duration: Duration,
    pub scheduler_interval: Duration,
    pub base_backoff: Duration,
    pub max_backoff: Duration,
    /// Optional queue filter; empty means process all queues.
    pub queues: Vec<String>,
    pub batch_size: i64,
    pub prune_done_after_days: i64,
}

impl Default for WorkerConfig {
    fn default() -> Self {
        Self {
            worker_id: format!("worker-{}", Uuid::now_v7()),
            concurrency: 4,
            poll_interval: Duration::from_secs(2),
            lease_duration: Duration::from_secs(300),
            scheduler_interval: Duration::from_secs(60),
            base_backoff: Duration::from_secs(2),
            max_backoff: Duration::from_secs(3600),
            queues: Vec::new(),
            batch_size: 100,
            prune_done_after_days: 7,
        }
    }
}

/// Claimed job row from `jobs`.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct JobRecord {
    pub id: Uuid,
    pub queue: String,
    pub payload: serde_json::Value,
    pub status: String,
    pub attempts: i32,
    pub max_attempts: i32,
    pub run_at: DateTime<Utc>,
    pub locked_by: Option<String>,
    pub locked_until: Option<DateTime<Utc>>,
    pub idempotency_key: Option<String>,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Computes bounded exponential backoff with deterministic/caller-supplied jitter fraction in `[0.0, 0.25]`.
#[must_use]
pub fn calculate_backoff(
    attempts: i32,
    base: Duration,
    max: Duration,
    jitter_unit: f64,
) -> Duration {
    let exp = u32::try_from(attempts.saturating_sub(1).max(0))
        .unwrap_or(0)
        .min(20);
    let factor = 1u64.checked_shl(exp).unwrap_or(u64::MAX);
    let base_ms = base.as_millis().min(u128::from(u64::MAX)) as u64;
    let raw_ms = base_ms.saturating_mul(factor);
    let cap_ms = max.as_millis().min(u128::from(u64::MAX)) as u64;
    let bounded_ms = raw_ms.min(cap_ms);

    let clamped_jitter = jitter_unit.clamp(0.0, 1.0) * 0.25;
    let jitter_ms = (bounded_ms as f64 * clamped_jitter) as u64;
    Duration::from_millis(bounded_ms.saturating_add(jitter_ms).min(cap_ms))
}

/// Lightweight deterministic-enough jitter value derived from a job ID and attempt count (`[0.0, 1.0)`).
#[must_use]
pub fn job_jitter_unit(job_id: Uuid, attempts: i32) -> f64 {
    let bytes = job_id.as_bytes();
    let mut hash = u64::from_le_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    hash ^= (attempts as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    hash = hash.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    hash ^= hash >> 31;
    (hash & 0xffff) as f64 / 65536.0
}

/// Minute-granularity idempotency key for periodic scheduled jobs.
#[must_use]
pub fn schedule_idempotency_key(job_name: &str, now: DateTime<Utc>) -> String {
    format!("sched:{job_name}:{}", now.format("%Y-%m-%dT%H:%M"))
}

/// Day-granularity idempotency key for daily maintenance jobs.
#[must_use]
pub fn daily_schedule_idempotency_key(job_name: &str, now: DateTime<Utc>) -> String {
    format!("sched:{job_name}:{}", now.format("%Y-%m-%d"))
}

/// Atomically claims the next runnable pending job using `FOR UPDATE SKIP LOCKED`.
pub async fn dequeue_job(
    pool: &PgPool,
    worker_id: &str,
    lease_duration: Duration,
    queues: &[String],
) -> Result<Option<JobRecord>, sqlx::Error> {
    let queue_filter: Option<&[String]> = if queues.is_empty() { None } else { Some(queues) };
    let lease_secs = lease_duration.as_secs_f64();

    sqlx::query_as(
        r#"
        UPDATE jobs
        SET
            status = 'running',
            attempts = attempts + 1,
            locked_by = $1,
            locked_until = now() + make_interval(secs => $2),
            updated_at = now()
        WHERE id = (
            SELECT id
            FROM jobs
            WHERE status = 'pending'
              AND run_at <= now()
              AND ($3::text[] IS NULL OR queue = ANY($3))
            ORDER BY run_at ASC, id ASC
            FOR UPDATE SKIP LOCKED
            LIMIT 1
        )
        RETURNING
            id, queue, payload, status, attempts, max_attempts, run_at,
            locked_by, locked_until, idempotency_key, last_error, created_at, updated_at
        "#,
    )
    .bind(worker_id)
    .bind(lease_secs)
    .bind(queue_filter)
    .fetch_optional(pool)
    .await
}

/// Marks a running job completed.
pub async fn mark_done(pool: &PgPool, job_id: Uuid, worker_id: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        UPDATE jobs
        SET
            status = 'done',
            locked_by = NULL,
            locked_until = NULL,
            last_error = NULL,
            updated_at = now()
        WHERE id = $1 AND status = 'running' AND locked_by = $2
        "#,
    )
    .bind(job_id)
    .bind(worker_id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Reschedules a failed job with exponential backoff + jitter, or moves it to `dead`
/// once `attempts >= max_attempts`.
pub async fn mark_failed(
    pool: &PgPool,
    job: &JobRecord,
    worker_id: &str,
    error_message: &str,
    base_backoff: Duration,
    max_backoff: Duration,
) -> Result<(), sqlx::Error> {
    let truncated_err = truncate_error(error_message, 2000);
    if job.attempts >= job.max_attempts {
        sqlx::query(
            r#"
            UPDATE jobs
            SET
                status = 'dead',
                locked_by = NULL,
                locked_until = NULL,
                last_error = $3,
                updated_at = now()
            WHERE id = $1 AND status = 'running' AND locked_by = $2
            "#,
        )
        .bind(job.id)
        .bind(worker_id)
        .bind(&truncated_err)
        .execute(pool)
        .await?;
    } else {
        let jitter = job_jitter_unit(job.id, job.attempts);
        let delay = calculate_backoff(job.attempts, base_backoff, max_backoff, jitter);
        sqlx::query(
            r#"
            UPDATE jobs
            SET
                status = 'pending',
                run_at = now() + make_interval(secs => $4),
                locked_by = NULL,
                locked_until = NULL,
                last_error = $3,
                updated_at = now()
            WHERE id = $1 AND status = 'running' AND locked_by = $2
            "#,
        )
        .bind(job.id)
        .bind(worker_id)
        .bind(&truncated_err)
        .bind(delay.as_secs_f64())
        .execute(pool)
        .await?;
    }
    Ok(())
}

/// Reclaims stale `running` jobs whose `locked_until` lease has expired.
/// Moves exhausted jobs to `dead`, otherwise returns them to `pending`.
pub async fn reap_stale_jobs(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let res = sqlx::query(
        r#"
        UPDATE jobs
        SET
            status = CASE WHEN attempts >= max_attempts THEN 'dead' ELSE 'pending' END,
            run_at = CASE WHEN attempts >= max_attempts THEN run_at ELSE now() END,
            locked_by = NULL,
            locked_until = NULL,
            last_error = COALESCE(last_error, 'worker lease expired'),
            updated_at = now()
        WHERE status = 'running' AND locked_until < now()
        "#,
    )
    .execute(pool)
    .await?;
    Ok(res.rows_affected())
}

/// Uses `pg_try_advisory_xact_lock` + minute/day-granularity `idempotency_key`
/// to enqueue periodic sweep jobs safely across multiple workers.
pub async fn enqueue_periodic_jobs(pool: &PgPool, now: DateTime<Utc>) -> Result<u64, sqlx::Error> {
    let mut tx = pool.begin().await?;

    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
        .bind(SCHEDULER_ADVISORY_XACT_LOCK_KEY)
        .fetch_one(&mut *tx)
        .await?;
    if !locked {
        tx.rollback().await?;
        return Ok(0);
    }

    let empty = EmptyJobPayload {};
    let mut inserted = 0u64;

    let upload_key = schedule_idempotency_key(JOB_UPLOAD_CLEANUP_EXPIRED, now);
    if enqueue_job(&mut tx, JOB_UPLOAD_CLEANUP_EXPIRED, &empty, Some(&upload_key), 3)
        .await?
        .is_some()
    {
        inserted += 1;
    }

    let ttl_key = schedule_idempotency_key(JOB_FILE_EXPIRE_TTL, now);
    if enqueue_job(&mut tx, JOB_FILE_EXPIRE_TTL, &empty, Some(&ttl_key), 3)
        .await?
        .is_some()
    {
        inserted += 1;
    }

    let prune_key = daily_schedule_idempotency_key(JOB_MAINTENANCE_PRUNE, now);
    if enqueue_job(&mut tx, JOB_MAINTENANCE_PRUNE, &empty, Some(&prune_key), 3)
        .await?
        .is_some()
    {
        inserted += 1;
    }

    tx.commit().await?;
    Ok(inserted)
}

fn truncate_error(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}
