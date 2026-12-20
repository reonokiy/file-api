//! VFS background job handlers:
//! - `blob.hard_delete`
//! - `staging.cleanup`
//! - `upload.cleanup_expired`
//! - `node.expire_ttl`
//! - `maintenance.prune`

use crate::queue::JobRecord;
use api_types::DeletionReason;
use cache::{CacheKey, SmallFileCache};
use file_api_core::{
    enqueue_job, BlobHardDeletePayload, QuotaService, StagingCleanupPayload, DEFAULT_MAX_ATTEMPTS,
    JOB_BLOB_HARD_DELETE, JOB_MAINTENANCE_PRUNE, JOB_NODE_EXPIRE_TTL, JOB_STAGING_CLEANUP,
    JOB_UPLOAD_CLEANUP_EXPIRED,
};
use sqlx::PgPool;
use std::sync::Arc;
use storage::{ObjectStorage, StorageError};
use thiserror::Error;
use uuid::Uuid;

/// Errors emitted while dispatching a background job.
#[derive(Debug, Error)]
pub enum WorkerError {
    #[error("unknown job queue '{0}'")]
    UnknownQueue(String),

    #[error("invalid job payload: {0}")]
    InvalidPayload(#[from] serde_json::Error),

    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),

    #[error("storage error: {0}")]
    Storage(#[from] StorageError),

    #[error("application error: {0}")]
    App(#[from] api_types::AppError),
}

/// Shared dependencies injected into job handlers.
#[derive(Clone)]
pub struct JobContext {
    pub pool: PgPool,
    pub storage: Arc<dyn ObjectStorage>,
    pub cache: Arc<dyn SmallFileCache>,
    pub quota: QuotaService,
    pub batch_size: i64,
    pub prune_done_after_days: i64,
}

impl std::fmt::Debug for JobContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobContext")
            .field("batch_size", &self.batch_size)
            .field("prune_done_after_days", &self.prune_done_after_days)
            .finish()
    }
}

/// Dispatches a dequeued job by `job.queue`.
pub async fn dispatch_job(ctx: &JobContext, job: &JobRecord) -> Result<(), WorkerError> {
    match job.queue.as_str() {
        JOB_BLOB_HARD_DELETE => handle_blob_hard_delete(ctx, job).await,
        JOB_STAGING_CLEANUP => handle_staging_cleanup(ctx, job).await,
        JOB_UPLOAD_CLEANUP_EXPIRED => handle_upload_cleanup_expired(ctx).await,
        JOB_NODE_EXPIRE_TTL => handle_node_expire_ttl(ctx).await,
        JOB_MAINTENANCE_PRUNE => handle_maintenance_prune(ctx).await,
        other => Err(WorkerError::UnknownQueue(other.to_owned())),
    }
}

/// Idempotently hard-deletes all versions/delete markers for `object_key` (avoiding B2 hide markers),
/// marks `fs_nodes` as `deleted`, ensures quota release is recorded, and evicts the cache key again.
async fn handle_blob_hard_delete(ctx: &JobContext, job: &JobRecord) -> Result<(), WorkerError> {
    let payload: BlobHardDeletePayload = serde_json::from_value(job.payload.clone())?;

    match ctx
        .storage
        .hard_delete_all_versions(&payload.storage_bucket, &payload.object_key)
        .await
    {
        Ok(deleted_count) => {
            tracing::debug!(
                node_id = %payload.node_id,
                object_key = %payload.object_key,
                deleted_count,
                "hard deleted object versions"
            );
        }
        Err(StorageError::NotFound(_)) => {
            tracing::debug!(
                node_id = %payload.node_id,
                object_key = %payload.object_key,
                "object already absent during hard delete"
            );
        }
        Err(err) => return Err(WorkerError::Storage(err)),
    }

    let mut tx = ctx.pool.begin().await?;

    #[derive(sqlx::FromRow)]
    struct LockedNode {
        status: String,
        deletion_reason: Option<String>,
        owner_user_id: Option<Uuid>,
        storage_version_id: Option<String>,
        size_bytes: i64,
    }

    let row: Option<LockedNode> = sqlx::query_as(
        r#"
        SELECT status, deletion_reason, owner_user_id, storage_version_id, size_bytes
        FROM fs_nodes
        WHERE id = $1
        FOR UPDATE
        "#,
    )
    .bind(payload.node_id)
    .fetch_optional(&mut *tx)
    .await?;

    let mut evict_version = payload.storage_version_id.clone();
    if let Some(node) = row {
        if evict_version.is_none() {
            evict_version = node.storage_version_id;
        }
        match node.status.as_str() {
            "deleting" => {
                sqlx::query(
                    r#"
                    UPDATE fs_nodes
                    SET status = 'deleted', deleted_at = COALESCE(deleted_at, now()), updated_at = now()
                    WHERE id = $1
                    "#,
                )
                .bind(payload.node_id)
                .execute(&mut *tx)
                .await?;

                ctx.quota
                    .release_node_usage(
                        &mut tx,
                        node.owner_user_id.or(payload.owner_user_id),
                        payload.node_id,
                        node.size_bytes,
                        "blob_hard_delete",
                    )
                    .await?;
            }
            "deleted" => {
                let committed_reason = matches!(
                    node.deletion_reason.as_deref(),
                    Some("user_deleted") | Some("overwritten") | Some("expired")
                );
                if committed_reason {
                    ctx.quota
                        .release_node_usage(
                            &mut tx,
                            node.owner_user_id.or(payload.owner_user_id),
                            payload.node_id,
                            node.size_bytes,
                            "blob_hard_delete",
                        )
                        .await?;
                }
            }
            other => {
                tracing::warn!(
                    node_id = %payload.node_id,
                    status = other,
                    "unexpected node status during blob.hard_delete; skipping quota release"
                );
            }
        }
    }

    tx.commit().await?;

    // Second cache eviction closes any race window with in-flight cache fills.
    ctx.cache
        .remove(&CacheKey::new(payload.node_id, evict_version))
        .await;
    Ok(())
}

/// Idempotently removes all versions/delete markers of a staging upload object.
async fn handle_staging_cleanup(ctx: &JobContext, job: &JobRecord) -> Result<(), WorkerError> {
    let payload: StagingCleanupPayload = serde_json::from_value(job.payload.clone())?;
    match ctx
        .storage
        .hard_delete_all_versions(&payload.storage_bucket, &payload.staging_key)
        .await
    {
        Ok(deleted_count) => {
            tracing::debug!(
                staging_key = %payload.staging_key,
                deleted_count,
                "cleaned up staging object"
            );
            Ok(())
        }
        Err(StorageError::NotFound(_)) => Ok(()),
        Err(err) => Err(WorkerError::Storage(err)),
    }
}

/// Reaps expired pending upload sessions and timed-out `completing` leases in batches.
async fn handle_upload_cleanup_expired(ctx: &JobContext) -> Result<(), WorkerError> {
    #[derive(sqlx::FromRow)]
    struct ExpiredUpload {
        id: Uuid,
        user_id: Uuid,
        storage_bucket: String,
        staging_key: String,
        declared_size_bytes: i64,
    }

    let rows: Vec<ExpiredUpload> = sqlx::query_as(
        r#"
        SELECT id, user_id, storage_bucket, staging_key, declared_size_bytes
        FROM upload_sessions
        WHERE (status = 'pending' AND expires_at < now())
           OR (status = 'completing' AND completing_lease_until < now())
        ORDER BY expires_at ASC
        LIMIT $1
        "#,
    )
    .bind(ctx.batch_size)
    .fetch_all(&ctx.pool)
    .await?;

    let mut reaped = 0u64;
    for row in rows {
        let mut tx = ctx.pool.begin().await?;
        let transitioned: Option<Uuid> = sqlx::query_scalar(
            r#"
            UPDATE upload_sessions
            SET status = 'expired', completing_lease_until = NULL, updated_at = now()
            WHERE id = $1
              AND (
                (status = 'pending' AND expires_at < now())
                OR (status = 'completing' AND completing_lease_until < now())
              )
            RETURNING id
            "#,
        )
        .bind(row.id)
        .fetch_optional(&mut *tx)
        .await?;

        if transitioned.is_none() {
            tx.rollback().await?;
            continue;
        }

        ctx.quota
            .release_reservation(
                &mut tx,
                row.user_id,
                row.id,
                row.declared_size_bytes,
                "upload_expired",
            )
            .await?;

        tx.commit().await?;
        reaped += 1;

        let del_res = ctx
            .storage
            .hard_delete_all_versions(&row.storage_bucket, &row.staging_key)
            .await;
        if let Err(err) = del_res {
            if !matches!(err, StorageError::NotFound(_)) {
                tracing::warn!(
                    error = %err,
                    upload_id = %row.id,
                    staging_key = %row.staging_key,
                    "immediate staging cleanup failed; enqueueing retry job"
                );
                if let Ok(mut tx) = ctx.pool.begin().await {
                    let payload = StagingCleanupPayload {
                        storage_bucket: row.storage_bucket,
                        staging_key: row.staging_key,
                        upload_id: Some(row.id),
                    };
                    let key = format!("staging-cleanup:{}", row.id);
                    let _ = enqueue_job(
                        &mut tx,
                        JOB_STAGING_CLEANUP,
                        &payload,
                        Some(&key),
                        DEFAULT_MAX_ATTEMPTS,
                    )
                    .await;
                    let _ = tx.commit().await;
                }
            }
        }
    }

    if reaped > 0 {
        tracing::info!(reaped, "expired stale upload sessions");
    }
    Ok(())
}

/// Batch transitions active file nodes past `expires_at` into `deleting(expired)`,
/// releases quota idempotently, enqueues `blob.hard_delete`, and evicts cache keys.
async fn handle_node_expire_ttl(ctx: &JobContext) -> Result<(), WorkerError> {
    #[derive(sqlx::FromRow)]
    struct ExpiredNode {
        id: Uuid,
        owner_user_id: Option<Uuid>,
        storage_bucket: Option<String>,
        object_key: Option<String>,
        storage_version_id: Option<String>,
        size_bytes: i64,
    }

    let rows: Vec<ExpiredNode> = sqlx::query_as(
        r#"
        SELECT id, owner_user_id, storage_bucket, object_key, storage_version_id, size_bytes
        FROM fs_nodes
        WHERE kind = 'file'
          AND status = 'active'
          AND expires_at IS NOT NULL
          AND expires_at <= now()
        ORDER BY expires_at ASC
        LIMIT $1
        "#,
    )
    .bind(ctx.batch_size)
    .fetch_all(&ctx.pool)
    .await?;

    let mut expired_count = 0u64;
    for row in rows {
        let mut tx = ctx.pool.begin().await?;
        let transitioned: Option<Uuid> = sqlx::query_scalar(
            r#"
            UPDATE fs_nodes
            SET
                status = 'deleting',
                deletion_reason = $2,
                version = version + 1,
                updated_at = now()
            WHERE id = $1 AND kind = 'file' AND status = 'active' AND expires_at <= now()
            RETURNING id
            "#,
        )
        .bind(row.id)
        .bind(DeletionReason::Expired.as_str())
        .fetch_optional(&mut *tx)
        .await?;

        if transitioned.is_none() {
            tx.rollback().await?;
            continue;
        }

        ctx.quota
            .release_node_usage(
                &mut tx,
                row.owner_user_id,
                row.id,
                row.size_bytes,
                "node_expired",
            )
            .await?;

        if let (Some(storage_bucket), Some(object_key)) = (row.storage_bucket, row.object_key) {
            let payload = BlobHardDeletePayload {
                node_id: row.id,
                owner_user_id: row.owner_user_id,
                storage_bucket,
                object_key,
                storage_version_id: row.storage_version_id.clone(),
                size_bytes: row.size_bytes,
            };
            let key = format!("hard-delete:{}", row.id);
            enqueue_job(
                &mut tx,
                JOB_BLOB_HARD_DELETE,
                &payload,
                Some(&key),
                DEFAULT_MAX_ATTEMPTS,
            )
            .await?;
        }

        tx.commit().await?;
        ctx.cache
            .remove(&CacheKey::new(row.id, row.storage_version_id))
            .await;
        expired_count += 1;
    }

    if expired_count > 0 {
        tracing::info!(expired_count, "transitioned TTL-expired file nodes to deleting");
    }
    Ok(())
}

/// Prunes expired idempotency keys, expired/revoked user sessions, OIDC auth states, and old done jobs.
async fn handle_maintenance_prune(ctx: &JobContext) -> Result<(), WorkerError> {
    let idem_deleted = sqlx::query("DELETE FROM idempotency_keys WHERE expires_at < now()")
        .execute(&ctx.pool)
        .await?
        .rows_affected();

    let sessions_deleted = sqlx::query(
        r#"
        DELETE FROM user_sessions
        WHERE expires_at < now()
           OR (revoked_at IS NOT NULL AND revoked_at < now() - interval '1 day')
        "#,
    )
    .execute(&ctx.pool)
    .await?
    .rows_affected();

    let oidc_states_deleted = sqlx::query(
        r#"
        DELETE FROM oidc_auth_states
        WHERE expires_at < now()
           OR (consumed_at IS NOT NULL AND consumed_at < now() - interval '1 hour')
        "#,
    )
    .execute(&ctx.pool)
    .await?
    .rows_affected();

    let jobs_deleted = sqlx::query(
        r#"
        DELETE FROM jobs
        WHERE status = 'done'
          AND updated_at < now() - make_interval(days => $1)
        "#,
    )
    .bind(i32::try_from(ctx.prune_done_after_days.max(1)).unwrap_or(7))
    .execute(&ctx.pool)
    .await?
    .rows_affected();

    tracing::info!(
        idem_deleted,
        sessions_deleted,
        oidc_states_deleted,
        jobs_deleted,
        "maintenance prune completed"
    );
    Ok(())
}
