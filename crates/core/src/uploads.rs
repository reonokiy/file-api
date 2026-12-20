//! Presigned PUT upload orchestration service (staging/ -> immutable blobs/ -> fs_nodes).
//! Supports optional `content_type` inference (`mime_guess`), atomic overwrite, quota reservation,
//! lease-guarded completion, compensating deletes, and `staging.cleanup` job enqueue.

use crate::auth::AuthContext;
use crate::crypto::{
    constant_time_eq, mime_compatible, normalize_sha256_hex, resolve_content_type,
    split_parent_and_name,
};
use crate::db_err::{
    build_blob_key, build_staging_key, i64_to_u64, map_db_err, map_storage_err, pg_error_code,
    u64_to_i64,
};
use crate::fs::{
    compute_expires_at, ensure_dir_tree_tx, retire_file_node_tx, FsNodeRow, FsService,
};
use crate::jobs_enqueue::{
    enqueue_job, StagingCleanupPayload, DEFAULT_MAX_ATTEMPTS, JOB_STAGING_CLEANUP,
};
use crate::permissions::{effective_permission_for_ctx, AclService};
use crate::quota::{QuotaService, ReserveQuotaParams};
use api_types::{
    AppError, DeletionReason, NodeId, UploadCompleteRequest, UploadCompleteResponse, UploadId,
    UploadInitRequest, UploadInitResponse, UploadInstruction, UploadSessionDto, UploadStatus,
    UserId,
};
use cache::SmallFileCache;
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use storage::{ObjectStorage, StorageError};
use uuid::Uuid;

#[derive(sqlx::FromRow)]
struct UploadSessionRow {
    id: Uuid,
    user_id: Uuid,
    node_id: Option<Uuid>,
    target_path: String,
    overwrite: bool,
    storage_bucket: String,
    staging_key: String,
    object_key: String,
    declared_content_type: String,
    declared_size_bytes: i64,
    declared_checksum_sha256: Option<String>,
    ttl_seconds: Option<i64>,
    metadata: serde_json::Value,
    status: String,
    expires_at: DateTime<Utc>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    completed_at: Option<DateTime<Utc>>,
}

impl UploadSessionRow {
    fn into_dto(self) -> Result<UploadSessionDto, AppError> {
        let status = UploadStatus::from_str(&self.status)
            .map_err(|e| AppError::internal(format!("invalid upload status in db: {e}")))?;
        Ok(UploadSessionDto {
            id: UploadId::from_uuid(self.id),
            user_id: UserId::from_uuid(self.user_id),
            node_id: self.node_id.map(NodeId::from_uuid),
            target_path: self.target_path,
            overwrite: self.overwrite,
            declared_size_bytes: i64_to_u64(self.declared_size_bytes),
            declared_content_type: self.declared_content_type,
            declared_checksum_sha256: self.declared_checksum_sha256,
            ttl_seconds: self.ttl_seconds.map(i64_to_u64),
            status,
            expires_at: self.expires_at,
            created_at: self.created_at,
            updated_at: self.updated_at,
            completed_at: self.completed_at,
        })
    }
}

/// Service orchestrating Presigned `PUT` uploads (`<= upload_max_single_bytes`).
#[derive(Clone)]
pub struct UploadService {
    pool: PgPool,
    storage: Arc<dyn ObjectStorage>,
    cache: Arc<dyn SmallFileCache>,
    acls: AclService,
    quota: QuotaService,
    storage_bucket: String,
    system_quota_bytes: i64,
    max_concurrent_pending_uploads: i32,
    max_single_bytes: u64,
    presign_ttl: Duration,
}

impl std::fmt::Debug for UploadService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UploadService")
            .field("storage_bucket", &self.storage_bucket)
            .field("max_single_bytes", &self.max_single_bytes)
            .field("presign_ttl", &self.presign_ttl)
            .finish()
    }
}

impl UploadService {
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        pool: PgPool,
        storage: Arc<dyn ObjectStorage>,
        cache: Arc<dyn SmallFileCache>,
        acls: AclService,
        storage_bucket: String,
        system_quota_bytes: i64,
        max_concurrent_pending_uploads: i32,
        max_single_bytes: u64,
        presign_ttl: Duration,
    ) -> Self {
        Self {
            pool,
            storage,
            cache,
            acls,
            quota: QuotaService::new(),
            storage_bucket,
            system_quota_bytes,
            max_concurrent_pending_uploads,
            max_single_bytes,
            presign_ttl,
        }
    }

    /// Initializes a single Presigned PUT upload targeting `staging/{upload_id}`.
    pub async fn init(
        &self,
        ctx: &AuthContext,
        req: UploadInitRequest,
    ) -> Result<UploadInitResponse, AppError> {
        let principal = ctx.require_authenticated()?;
        let target_path = FsService::resolve_path(ctx, &req.path)?;
        if target_path == "/" {
            return Err(AppError::Conflict {
                code: "path_is_directory",
                message: "cannot upload a file to root '/'".to_owned(),
            });
        }

        let rules = self
            .acls
            .load_rules_for_principal(principal.role, principal.user_id)
            .await?;
        if !effective_permission_for_ctx(ctx, &target_path, &rules).can_write() {
            return Err(AppError::Forbidden {
                code: "permission_denied",
                message: format!("write access denied for '{target_path}'"),
            });
        }

        if req.size_bytes > self.max_single_bytes {
            return Err(AppError::payload_too_large(format!(
                "size_bytes ({}) exceeds maximum single upload size ({})",
                req.size_bytes, self.max_single_bytes
            )));
        }
        let size_i64 = u64_to_i64(req.size_bytes, "size_bytes")?;

        let content_type = resolve_content_type(&target_path, req.content_type.as_deref())
            .ok_or_else(|| AppError::bad_request("invalid content_type"))?;
        let declared_sha256 = validate_optional_sha256(req.checksum_sha256.as_deref())?;
        let metadata = validate_metadata(req.metadata)?;
        let ttl_i64 = match req.ttl_seconds {
            None => None,
            Some(0) => return Err(AppError::bad_request("ttl_seconds must be > 0")),
            Some(secs) => Some(u64_to_i64(secs, "ttl_seconds")?),
        };

        let now = Utc::now();
        let ttl_chrono = chrono::Duration::from_std(self.presign_ttl)
            .map_err(|_| AppError::internal("presign TTL exceeds chrono range"))?;
        let session_expires_at = now + ttl_chrono;

        let upload_id = Uuid::now_v7();
        let future_node_id = Uuid::now_v7();
        let staging_key = build_staging_key(upload_id);
        let object_key = build_blob_key(future_node_id, now);

        // TX1: preflight path check + reserve quota + insert pending upload session.
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_db_err(e, "begin upload init tx"))?;

        let existing_kind: Option<String> = sqlx::query_scalar(
            "SELECT kind FROM fs_nodes WHERE path = $1 AND status = 'active'",
        )
        .bind(&target_path)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err(e, "check existing path on upload init"))?;

        if let Some(kind) = existing_kind.as_deref() {
            if kind == "dir" {
                return Err(AppError::Conflict {
                    code: "path_is_directory",
                    message: format!("'{target_path}' is an existing directory"),
                });
            }
            if !req.overwrite {
                return Err(AppError::Conflict {
                    code: "path_conflict",
                    message: format!("a file already exists at '{target_path}'"),
                });
            }
        }

        self.quota
            .reserve(
                &mut tx,
                ReserveQuotaParams {
                    user_id: principal.user_id,
                    upload_id,
                    size_bytes: size_i64,
                    system_quota_bytes: self.system_quota_bytes,
                    max_concurrent_pending_uploads: self.max_concurrent_pending_uploads,
                    reason: "upload_reserve",
                },
            )
            .await?;

        sqlx::query(
            r#"
            INSERT INTO upload_sessions (
                id, user_id, node_id, target_path, overwrite, storage_bucket,
                staging_key, object_key, declared_content_type, declared_size_bytes,
                declared_checksum_sha256, ttl_seconds, metadata, status, expires_at
            )
            VALUES (
                $1, $2, NULL, $3, $4, $5,
                $6, $7, $8, $9,
                $10, $11, $12, 'pending', $13
            )
            "#,
        )
        .bind(upload_id)
        .bind(principal.user_id)
        .bind(&target_path)
        .bind(req.overwrite)
        .bind(&self.storage_bucket)
        .bind(&staging_key)
        .bind(&object_key)
        .bind(&content_type)
        .bind(size_i64)
        .bind(&declared_sha256)
        .bind(ttl_i64)
        .bind(&metadata)
        .bind(session_expires_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err(e, "insert upload session"))?;

        tx.commit()
            .await
            .map_err(|e| map_db_err(e, "commit upload init tx"))?;

        // Presign PUT strictly outside DB transaction.
        let presigned = match self
            .storage
            .presign_put(&self.storage_bucket, &staging_key, &content_type, self.presign_ttl)
            .await
        {
            Ok(p) => p,
            Err(err) => {
                let _ = self
                    .abort_and_release_tx(
                        principal.user_id,
                        upload_id,
                        size_i64,
                        &self.storage_bucket,
                        &staging_key,
                        "presign_put_failed",
                        false,
                    )
                    .await;
                return Err(map_storage_err(err, "presign upload PUT"));
            }
        };

        // Defense in depth: never include Content-Length in browser PUT headers.
        let headers: BTreeMap<String, String> = presigned
            .headers
            .into_iter()
            .filter(|(k, _)| !k.eq_ignore_ascii_case("content-length"))
            .collect();

        Ok(UploadInitResponse {
            upload_id: UploadId::from_uuid(upload_id),
            target_path,
            content_type,
            overwrite: req.overwrite,
            status: UploadStatus::Pending,
            upload: UploadInstruction::Single {
                method: presigned.method,
                url: presigned.url,
                headers,
                expires_at: presigned.expires_at,
            },
        })
    }

    /// Returns an upload session owned by the caller (or any session for `Role::Admin`).
    pub async fn get(
        &self,
        ctx: &AuthContext,
        upload_id: UploadId,
    ) -> Result<UploadSessionDto, AppError> {
        let row = self.load_authorized_session(ctx, upload_id.as_uuid()).await?;
        row.into_dto()
    }

    /// Completes a staged upload idempotently with lease guarding, staging verification,
    /// server-side copy to immutable `blobs/{yyyy}/{mm}/{node_id}`, auto-mkdir, atomic overwrite,
    /// compensating deletes on failure, and `staging.cleanup` job enqueue.
    pub async fn complete(
        &self,
        ctx: &AuthContext,
        upload_id: UploadId,
        req: UploadCompleteRequest,
    ) -> Result<UploadCompleteResponse, AppError> {
        let principal = ctx.require_authenticated()?;
        let session = self.load_authorized_session(ctx, upload_id.as_uuid()).await?;

        // Re-verify write permission against current ACLs / API key constraints.
        let rules = self
            .acls
            .load_rules_for_principal(principal.role, principal.user_id)
            .await?;
        if !effective_permission_for_ctx(ctx, &session.target_path, &rules).can_write() {
            return Err(AppError::Forbidden {
                code: "permission_denied",
                message: format!("write access denied for '{}'", session.target_path),
            });
        }

        if session.status == UploadStatus::Completed.as_str() {
            if let Some(node_id) = session.node_id {
                let node = self.load_node_dto(node_id).await?;
                return Ok(UploadCompleteResponse {
                    node,
                    overwritten: false,
                });
            }
            return Err(AppError::internal("completed upload session missing node_id"));
        }
        if session.status == UploadStatus::Aborted.as_str()
            || session.status == UploadStatus::Expired.as_str()
        {
            return Err(AppError::Conflict {
                code: "upload_closed",
                message: format!("upload session is already {}", session.status),
            });
        }

        let complete_sha256 = validate_optional_sha256(req.checksum_sha256.as_deref())?;
        if let (Some(decl), Some(comp)) = (&session.declared_checksum_sha256, &complete_sha256) {
            if !constant_time_eq(decl.as_bytes(), comp.as_bytes()) {
                return Err(AppError::UnprocessableEntity {
                    code: "checksum_mismatch",
                    message: "completion checksum_sha256 does not match declared checksum"
                        .to_owned(),
                });
            }
        }

        // Claim 5-minute completing lease atomically.
        let claimed: Option<Uuid> = sqlx::query_scalar(
            r#"
            UPDATE upload_sessions
            SET
                status = 'completing',
                completing_lease_until = now() + interval '5 minutes',
                updated_at = now()
            WHERE id = $1
              AND status = 'pending'
              AND expires_at > now()
            RETURNING id
            "#,
        )
        .bind(session.id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "claim completing lease"))?;

        if claimed.is_none() {
            let latest = self.load_authorized_session(ctx, session.id).await?;
            return match latest.status.as_str() {
                "completed" => {
                    let node_id = latest
                        .node_id
                        .ok_or_else(|| AppError::internal("completed upload missing node_id"))?;
                    Ok(UploadCompleteResponse {
                        node: self.load_node_dto(node_id).await?,
                        overwritten: false,
                    })
                }
                "completing" => Err(AppError::Conflict {
                    code: "upload_completing",
                    message: "upload completion is already in progress".to_owned(),
                }),
                "pending" => Err(AppError::Conflict {
                    code: "upload_expired",
                    message: "upload session has expired".to_owned(),
                }),
                other => Err(AppError::Conflict {
                    code: "upload_closed",
                    message: format!("upload session is {other}"),
                }),
            };
        }

        // Outside DB TX: verify staged object metadata.
        let staged = match self
            .storage
            .stat(&session.storage_bucket, &session.staging_key, None)
            .await
        {
            Ok(meta) => meta,
            Err(StorageError::NotFound(_)) => {
                self.release_completing_lease(session.id).await;
                return Err(AppError::Conflict {
                    code: "staging_object_not_found",
                    message: "uploaded object not found in staging; finish PUT before completing"
                        .to_owned(),
                });
            }
            Err(err) => {
                self.release_completing_lease(session.id).await;
                return Err(map_storage_err(err, "stat staged upload"));
            }
        };

        let expected_size = i64_to_u64(session.declared_size_bytes);
        if staged.content_length != expected_size {
            let _ = self
                .storage
                .hard_delete_all_versions(&session.storage_bucket, &session.staging_key)
                .await;
            self.abort_and_release_tx(
                session.user_id,
                session.id,
                session.declared_size_bytes,
                &session.storage_bucket,
                &session.staging_key,
                "quota_mismatch",
                true,
            )
            .await?;
            return Err(AppError::UnprocessableEntity {
                code: "quota_mismatch",
                message: format!(
                    "uploaded object size ({}) does not match declared size ({expected_size})",
                    staged.content_length
                ),
            });
        }

        if !mime_compatible(&session.declared_content_type, staged.content_type.as_deref()) {
            let _ = self
                .storage
                .hard_delete_all_versions(&session.storage_bucket, &session.staging_key)
                .await;
            self.abort_and_release_tx(
                session.user_id,
                session.id,
                session.declared_size_bytes,
                &session.storage_bucket,
                &session.staging_key,
                "policy_violation",
                true,
            )
            .await?;
            return Err(AppError::UnprocessableEntity {
                code: "policy_violation",
                message: format!(
                    "uploaded content_type ({:?}) does not match declared content_type ('{}')",
                    staged.content_type, session.declared_content_type
                ),
            });
        }

        // Server-side copy from staging/ to immutable blobs/ key.
        if let Err(err) = self
            .storage
            .copy(&session.storage_bucket, &session.staging_key, &session.object_key)
            .await
        {
            self.release_completing_lease(session.id).await;
            return Err(map_storage_err(err, "promote staged upload"));
        }

        // S3 copy does not return VersionId; stat promoted object afterwards.
        let committed = match self
            .storage
            .stat(&session.storage_bucket, &session.object_key, None)
            .await
        {
            Ok(meta) => meta,
            Err(err) => {
                let _ = self
                    .storage
                    .hard_delete_all_versions(&session.storage_bucket, &session.object_key)
                    .await;
                self.release_completing_lease(session.id).await;
                return Err(map_storage_err(err, "stat promoted object"));
            }
        };

        // Final TX guarded by WHERE status = 'completing'.
        let mut tx = match self.pool.begin().await {
            Ok(tx) => tx,
            Err(err) => {
                let _ = self
                    .storage
                    .hard_delete_all_versions(&session.storage_bucket, &session.object_key)
                    .await;
                self.release_completing_lease(session.id).await;
                return Err(map_db_err(err, "begin upload complete tx"));
            }
        };

        let finalized: Option<Uuid> = sqlx::query_scalar(
            r#"
            UPDATE upload_sessions
            SET
                status = 'completed',
                completed_at = now(),
                completing_lease_until = NULL,
                updated_at = now()
            WHERE id = $1 AND status = 'completing'
            RETURNING id
            "#,
        )
        .bind(session.id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err(e, "finalize upload session"))?;

        if finalized.is_none() {
            let _ = tx.rollback().await;
            let _ = self
                .storage
                .hard_delete_all_versions(&session.storage_bucket, &session.object_key)
                .await;
            return Err(AppError::Conflict {
                code: "upload_lease_lost",
                message: "upload session expired or was reaped during completion".to_owned(),
            });
        }

        let (parent_path, name) = split_parent_and_name(&session.target_path);
        if let Some(ref parent) = parent_path {
            if let Err(err) = ensure_dir_tree_tx(&mut tx, parent, Some(session.user_id)).await {
                let _ = tx.rollback().await;
                let _ = self
                    .storage
                    .hard_delete_all_versions(&session.storage_bucket, &session.object_key)
                    .await;
                let _ = self
                    .abort_and_release_tx(
                        session.user_id,
                        session.id,
                        session.declared_size_bytes,
                        &session.storage_bucket,
                        &session.staging_key,
                        "parent_is_file",
                        true,
                    )
                    .await;
                return Err(err);
            }
        }

        let existing_node: Option<FsNodeRow> = sqlx::query_as(
            r#"
            SELECT
                id, kind, path, parent_path, name, owner_user_id, is_system,
                storage_bucket, object_key, storage_version_id, content_type,
                size_bytes, etag, checksum_sha256, checksum_verified, checksum_source,
                metadata, status, deletion_reason, version, expires_at,
                created_at, updated_at, deleted_at
            FROM fs_nodes
            WHERE path = $1 AND status = 'active'
            FOR UPDATE
            "#,
        )
            .bind(&session.target_path)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_db_err(e, "lock target path on upload complete"))?;

        let mut old_cache_key = None;
        let overwritten = if let Some(existing) = existing_node {
            if existing.kind == "dir" {
                let _ = tx.rollback().await;
                let _ = self
                    .storage
                    .hard_delete_all_versions(&session.storage_bucket, &session.object_key)
                    .await;
                let _ = self
                    .abort_and_release_tx(
                        session.user_id,
                        session.id,
                        session.declared_size_bytes,
                        &session.storage_bucket,
                        &session.staging_key,
                        "target_is_dir",
                        true,
                    )
                    .await;
                return Err(AppError::Conflict {
                    code: "path_is_directory",
                    message: format!("'{}' is an existing directory", session.target_path),
                });
            }
            if !session.overwrite {
                let _ = tx.rollback().await;
                let _ = self
                    .storage
                    .hard_delete_all_versions(&session.storage_bucket, &session.object_key)
                    .await;
                let _ = self
                    .abort_and_release_tx(
                        session.user_id,
                        session.id,
                        session.declared_size_bytes,
                        &session.storage_bucket,
                        &session.staging_key,
                        "path_conflict",
                        true,
                    )
                    .await;
                return Err(AppError::Conflict {
                    code: "path_conflict",
                    message: format!("a file already exists at '{}'", session.target_path),
                });
            }
            old_cache_key = Some(
                retire_file_node_tx(
                    &mut tx,
                    &self.quota,
                    &existing,
                    DeletionReason::Overwritten,
                    "node_overwritten",
                )
                .await?,
            );
            true
        } else {
            false
        };

        let new_node_id = node_id_from_blob_key(&session.object_key).unwrap_or_else(Uuid::now_v7);
        let effective_sha = complete_sha256.or(session.declared_checksum_sha256);
        let checksum_source = effective_sha.as_ref().map(|_| "client_declared");
        let expires_at = compute_expires_at(Utc::now(), session.ttl_seconds.map(i64_to_u64))?;

        let node_row: FsNodeRow = sqlx::query_as(
            r#"
            INSERT INTO fs_nodes (
                id, kind, path, parent_path, name, owner_user_id, is_system,
                storage_bucket, object_key, storage_version_id, content_type,
                size_bytes, etag, checksum_sha256, checksum_verified, checksum_source,
                metadata, status, version, expires_at
            )
            VALUES (
                $1, 'file', $2, $3, $4, $5, false,
                $6, $7, $8, $9,
                $10, $11, $12, false, $13,
                $14, 'active', 1, $15
            )
            RETURNING
                id, kind, path, parent_path, name, owner_user_id, is_system,
                storage_bucket, object_key, storage_version_id, content_type,
                size_bytes, etag, checksum_sha256, checksum_verified, checksum_source,
                metadata, status, deletion_reason, version, expires_at,
                created_at, updated_at, deleted_at
            "#,
        )
            .bind(new_node_id)
            .bind(&session.target_path)
            .bind(parent_path.as_deref())
            .bind(&name)
            .bind(session.user_id)
            .bind(&session.storage_bucket)
            .bind(&session.object_key)
            .bind(committed.version_id)
            .bind(&session.declared_content_type)
            .bind(session.declared_size_bytes)
            .bind(committed.etag.or(req.etag))
            .bind(&effective_sha)
            .bind(checksum_source)
            .bind(&session.metadata)
            .bind(expires_at)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| {
                if pg_error_code(&e).as_deref() == Some("23505") {
                    AppError::Conflict {
                        code: "path_conflict",
                        message: format!("concurrent write conflicted at '{}'", session.target_path),
                    }
                } else {
                    map_db_err(e, "insert fs_node on upload complete")
                }
            })?;

        sqlx::query("UPDATE upload_sessions SET node_id = $2 WHERE id = $1")
            .bind(session.id)
            .bind(new_node_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err(e, "link completed upload session to node"))?;

        self.quota
            .commit(
                &mut tx,
                session.user_id,
                new_node_id,
                session.id,
                session.declared_size_bytes,
            )
            .await?;

        let cleanup_payload = StagingCleanupPayload {
            storage_bucket: session.storage_bucket.clone(),
            staging_key: session.staging_key.clone(),
            upload_id: Some(session.id),
        };
        let cleanup_key = format!("staging-cleanup:{}", session.id);
        enqueue_job(
            &mut tx,
            JOB_STAGING_CLEANUP,
            &cleanup_payload,
            Some(&cleanup_key),
            DEFAULT_MAX_ATTEMPTS,
        )
        .await
        .map_err(|e| map_db_err(e, "enqueue staging.cleanup"))?;

        if let Err(err) = tx.commit().await {
            let _ = self
                .storage
                .hard_delete_all_versions(&session.storage_bucket, &session.object_key)
                .await;
            return Err(map_db_err(err, "commit upload complete tx"));
        }

        if let Some(old_key) = old_cache_key {
            self.cache.remove(&old_key).await;
        }

        Ok(UploadCompleteResponse {
            node: node_row.into_dto()?,
            overwritten,
        })
    }

    /// Aborts a pending upload session, releases reserved quota, and schedules `staging.cleanup`.
    pub async fn abort(
        &self,
        ctx: &AuthContext,
        upload_id: UploadId,
    ) -> Result<UploadSessionDto, AppError> {
        let session = self.load_authorized_session(ctx, upload_id.as_uuid()).await?;

        match session.status.as_str() {
            "aborted" | "expired" => return session.into_dto(),
            "completed" => {
                return Err(AppError::Conflict {
                    code: "upload_already_completed",
                    message: "cannot abort a completed upload".to_owned(),
                });
            }
            "completing" => {
                return Err(AppError::Conflict {
                    code: "upload_completing",
                    message: "cannot abort an upload while completion is in progress".to_owned(),
                });
            }
            _ => {}
        }

        self.abort_and_release_tx(
            session.user_id,
            session.id,
            session.declared_size_bytes,
            &session.storage_bucket,
            &session.staging_key,
            "upload_aborted",
            false,
        )
        .await?;

        self.load_authorized_session(ctx, session.id)
            .await?
            .into_dto()
    }

    async fn load_authorized_session(
        &self,
        ctx: &AuthContext,
        upload_id: Uuid,
    ) -> Result<UploadSessionRow, AppError> {
        let principal = ctx.require_authenticated()?;
        let row: UploadSessionRow = sqlx::query_as(
            r#"
            SELECT
                id, user_id, node_id, target_path, overwrite, storage_bucket,
                staging_key, object_key, declared_content_type, declared_size_bytes,
                declared_checksum_sha256, ttl_seconds, metadata, status,
                expires_at, created_at, updated_at, completed_at
            FROM upload_sessions
            WHERE id = $1
            "#,
        )
        .bind(upload_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "load upload session"))?
        .ok_or_else(|| AppError::not_found("upload session not found"))?;

        if row.user_id != principal.user_id && !principal.role.is_admin() {
            return Err(AppError::not_found("upload session not found"));
        }
        Ok(row)
    }

    async fn load_node_dto(&self, node_id: Uuid) -> Result<api_types::FsNodeDto, AppError> {
        let row: FsNodeRow = sqlx::query_as(
            r#"
            SELECT
                id, kind, path, parent_path, name, owner_user_id, is_system,
                storage_bucket, object_key, storage_version_id, content_type,
                size_bytes, etag, checksum_sha256, checksum_verified, checksum_source,
                metadata, status, deletion_reason, version, expires_at,
                created_at, updated_at, deleted_at
            FROM fs_nodes
            WHERE id = $1
            "#,
        )
        .bind(node_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "load completed node"))?
        .ok_or_else(|| AppError::not_found("node not found"))?;
        row.into_dto()
    }

    async fn release_completing_lease(&self, upload_id: Uuid) {
        let _ = sqlx::query(
            r#"
            UPDATE upload_sessions
            SET status = 'pending', completing_lease_until = NULL, updated_at = now()
            WHERE id = $1 AND status = 'completing'
            "#,
        )
        .bind(upload_id)
        .execute(&self.pool)
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn abort_and_release_tx(
        &self,
        user_id: Uuid,
        upload_id: Uuid,
        size_bytes: i64,
        storage_bucket: &str,
        staging_key: &str,
        quota_reason: &str,
        from_completing: bool,
    ) -> Result<(), AppError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_db_err(e, "begin abort upload tx"))?;

        let updated: Option<Uuid> = if from_completing {
            sqlx::query_scalar(
                r#"
                UPDATE upload_sessions
                SET status = 'aborted', completing_lease_until = NULL, updated_at = now()
                WHERE id = $1 AND status IN ('pending', 'completing')
                RETURNING id
                "#,
            )
            .bind(upload_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_db_err(e, "abort completing upload session"))?
        } else {
            sqlx::query_scalar(
                r#"
                UPDATE upload_sessions
                SET status = 'aborted', completing_lease_until = NULL, updated_at = now()
                WHERE id = $1 AND status = 'pending'
                RETURNING id
                "#,
            )
            .bind(upload_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_db_err(e, "abort pending upload session"))?
        };

        if updated.is_some() {
            self.quota
                .release_reservation(&mut tx, user_id, upload_id, size_bytes, quota_reason)
                .await?;

            let cleanup_payload = StagingCleanupPayload {
                storage_bucket: storage_bucket.to_owned(),
                staging_key: staging_key.to_owned(),
                upload_id: Some(upload_id),
            };
            let key = format!("staging-cleanup:{upload_id}");
            enqueue_job(
                &mut tx,
                JOB_STAGING_CLEANUP,
                &cleanup_payload,
                Some(&key),
                DEFAULT_MAX_ATTEMPTS,
            )
            .await
            .map_err(|e| map_db_err(e, "enqueue staging.cleanup on abort"))?;
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err(e, "commit abort upload tx"))?;
        Ok(())
    }
}

fn validate_optional_sha256(raw: Option<&str>) -> Result<Option<String>, AppError> {
    match raw {
        None => Ok(None),
        Some(s) => normalize_sha256_hex(s)
            .map(Some)
            .ok_or_else(|| AppError::bad_request("checksum_sha256 must be 64 hex characters")),
    }
}

fn validate_metadata(raw: Option<serde_json::Value>) -> Result<serde_json::Value, AppError> {
    match raw {
        None => Ok(serde_json::json!({})),
        Some(v) if v.is_object() => Ok(v),
        Some(_) => Err(AppError::bad_request("metadata must be a JSON object")),
    }
}

fn node_id_from_blob_key(object_key: &str) -> Option<Uuid> {
    object_key
        .rsplit('/')
        .next()
        .and_then(|s| Uuid::parse_str(s).ok())
}
