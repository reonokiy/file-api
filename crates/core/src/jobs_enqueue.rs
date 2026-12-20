//! Transactional job enqueue helper so `file-api-core` never depends cyclically on `worker`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

/// PostgreSQL `LISTEN`/`NOTIFY` channel used to wake workers immediately.
pub const NOTIFY_CHANNEL: &str = "job_available";

/// Well-known job queue names stored in `jobs.queue`.
pub const JOB_BLOB_HARD_DELETE: &str = "blob.hard_delete";
pub const JOB_STAGING_CLEANUP: &str = "staging.cleanup";
pub const JOB_UPLOAD_CLEANUP_EXPIRED: &str = "upload.cleanup_expired";
pub const JOB_NODE_EXPIRE_TTL: &str = "node.expire_ttl";
pub const JOB_MAINTENANCE_PRUNE: &str = "maintenance.prune";

/// Default maximum retry attempts for newly enqueued jobs.
pub const DEFAULT_MAX_ATTEMPTS: i32 = 10;

/// Payload for `blob.hard_delete` jobs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobHardDeletePayload {
    pub node_id: Uuid,
    pub owner_user_id: Option<Uuid>,
    pub storage_bucket: String,
    pub object_key: String,
    pub storage_version_id: Option<String>,
    pub size_bytes: i64,
}

/// Payload for `staging.cleanup` jobs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagingCleanupPayload {
    pub storage_bucket: String,
    pub staging_key: String,
    pub upload_id: Option<Uuid>,
}

/// Empty payload for periodic sweep jobs (`upload.cleanup_expired`, `node.expire_ttl`, `maintenance.prune`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmptyJobPayload {}

/// Enqueues a job inside an existing database transaction with `run_at = now()`.
///
/// Returns `Ok(Some(job_id))` when inserted, or `Ok(None)` when deduplicated by `idempotency_key`.
/// Emits `NOTIFY job_available` whenever a new row is inserted.
pub async fn enqueue_job<T: Serialize>(
    tx: &mut Transaction<'_, Postgres>,
    queue: &str,
    payload: &T,
    idempotency_key: Option<&str>,
    max_attempts: i32,
) -> Result<Option<Uuid>, sqlx::Error> {
    enqueue_job_at(tx, queue, payload, idempotency_key, max_attempts, None).await
}

/// Enqueues a job inside an existing transaction with an optional scheduled `run_at` timestamp.
pub async fn enqueue_job_at<T: Serialize>(
    tx: &mut Transaction<'_, Postgres>,
    queue: &str,
    payload: &T,
    idempotency_key: Option<&str>,
    max_attempts: i32,
    run_at: Option<DateTime<Utc>>,
) -> Result<Option<Uuid>, sqlx::Error> {
    let job_id = Uuid::now_v7();
    let payload_json = serde_json::to_value(payload)
        .map_err(|e| sqlx::Error::Protocol(format!("failed to serialize job payload: {e}")))?;
    let max_attempts = max_attempts.max(1);

    let inserted: Option<Uuid> = sqlx::query_scalar(
        r#"
        INSERT INTO jobs (id, queue, payload, status, attempts, max_attempts, run_at, idempotency_key)
        VALUES ($1, $2, $3, 'pending', 0, $4, COALESCE($5, now()), $6)
        ON CONFLICT (idempotency_key) DO NOTHING
        RETURNING id
        "#,
    )
    .bind(job_id)
    .bind(queue)
    .bind(payload_json)
    .bind(max_attempts)
    .bind(run_at)
    .bind(idempotency_key)
    .fetch_optional(&mut **tx)
    .await?;

    if inserted.is_some() {
        notify_job_available(tx).await?;
    }
    Ok(inserted)
}

/// Sends `NOTIFY job_available` inside `tx` (delivered automatically on commit).
pub async fn notify_job_available(tx: &mut Transaction<'_, Postgres>) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_notify($1, '')")
        .bind(NOTIFY_CHANNEL)
        .execute(&mut **tx)
        .await?;
    Ok(())
}
