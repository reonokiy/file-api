//! Upload orchestration service: native Presigned PUT via `staging/`, idempotent `complete`,
//! abort, and optional `proxy_upload` with inline SHA-256 verification.

use crate::auth::{scopes, AuthContext};
use crate::crypto::{
    constant_time_eq, mime_compatible, mime_matches_allowlist, normalize_mime_essence,
    normalize_object_path, normalize_sha256_hex, sanitize_filename, sha256_hex,
};
use crate::db_err::{
    build_object_key, build_staging_key, i64_to_u64, map_db_err, map_storage_err, pg_error_code,
    u64_to_i64,
};
use crate::files::FileRow;
use crate::jobs_enqueue::{
    enqueue_job, StagingCleanupPayload, DEFAULT_MAX_ATTEMPTS, JOB_STAGING_CLEANUP,
};
use crate::quota::{QuotaService, ReserveQuotaParams};
use api_types::{
    ActorType, AppError, BucketId, DeletionReason, FileDto, FileId, UploadCompleteRequest,
    UploadInitRequest, UploadInitResponse, UploadInstruction, UploadMode, UploadSessionDto,
    UploadStatus, UploadId, Visibility,
};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use storage::{ObjectStorage, StorageError};
use uuid::Uuid;

/// Input for optional server-proxied uploads (`POST /v1/files/proxy`).
#[derive(Debug, Clone)]
pub struct ProxyUploadRequest {
    pub bucket_id: BucketId,
    pub filename: String,
    pub path: Option<String>,
    pub content_type: String,
    pub data: Bytes,
    pub expected_sha256: Option<String>,
    pub ttl_seconds: Option<u64>,
    pub metadata: Option<serde_json::Value>,
}

/// Service orchestrating single Presigned PUT uploads (staging -> copy -> commit) and proxy uploads.
#[derive(Clone)]
pub struct UploadService {
    pool: PgPool,
    storage: Arc<dyn ObjectStorage>,
    quota: QuotaService,
    max_single_bytes: u64,
    presign_ttl: Duration,
    proxy_upload_enabled: bool,
    proxy_upload_max_bytes: u64,
}

impl std::fmt::Debug for UploadService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UploadService")
            .field("max_single_bytes", &self.max_single_bytes)
            .field("presign_ttl", &self.presign_ttl)
            .field("proxy_upload_enabled", &self.proxy_upload_enabled)
            .field("proxy_upload_max_bytes", &self.proxy_upload_max_bytes)
            .finish()
    }
}

#[derive(sqlx::FromRow)]
struct BucketPolicyRow {
    storage_bucket_ref: String,
    visibility: String,
    max_file_bytes: i64,
    allowed_mime_types: Option<Vec<String>>,
    default_ttl_seconds: Option<i64>,
    path_uniqueness: bool,
    quota_max_file_bytes: i64,
}

#[derive(sqlx::FromRow)]
struct UploadSessionRow {
    id: Uuid,
    project_id: Uuid,
    bucket_id: Uuid,
    file_id: Uuid,
    storage_bucket_ref: String,
    mode: String,
    staging_key: String,
    object_key: String,
    declared_size_bytes: i64,
    declared_content_type: String,
    declared_sha256: Option<String>,
    status: String,
    expires_at: DateTime<Utc>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    completed_at: Option<DateTime<Utc>>,
}

impl UploadSessionRow {
    fn into_dto(self) -> Result<UploadSessionDto, AppError> {
        let mode = UploadMode::from_str(&self.mode)
            .map_err(|e| AppError::internal(format!("invalid upload mode in db: {e}")))?;
        let status = UploadStatus::from_str(&self.status)
            .map_err(|e| AppError::internal(format!("invalid upload status in db: {e}")))?;
        Ok(UploadSessionDto {
            id: UploadId::from_uuid(self.id),
            project_id: api_types::ProjectId::from_uuid(self.project_id),
            bucket_id: BucketId::from_uuid(self.bucket_id),
            file_id: FileId::from_uuid(self.file_id),
            mode,
            declared_size_bytes: i64_to_u64(self.declared_size_bytes),
            declared_content_type: self.declared_content_type,
            status,
            expires_at: self.expires_at,
            created_at: self.created_at,
            updated_at: self.updated_at,
            completed_at: self.completed_at,
        })
    }
}

impl UploadService {
    #[must_use]
    pub fn new(
        pool: PgPool,
        storage: Arc<dyn ObjectStorage>,
        max_single_bytes: u64,
        presign_ttl: Duration,
        proxy_upload_enabled: bool,
        proxy_upload_max_bytes: u64,
    ) -> Self {
        Self {
            pool,
            storage,
            quota: QuotaService::new(),
            max_single_bytes,
            presign_ttl,
            proxy_upload_enabled,
            proxy_upload_max_bytes,
        }
    }

    /// Initializes a single Presigned PUT upload targeting `staging/{project}/{upload}`.
    ///
    /// - `mode: "multipart"` returns `501 not_implemented`.
    /// - `presign_put` runs outside the database transaction.
    pub async fn init(
        &self,
        ctx: &AuthContext,
        req: UploadInitRequest,
    ) -> Result<UploadInitResponse, AppError> {
        ctx.require_scope(scopes::FILES_WRITE)?;
        ctx.check_bucket_access(req.bucket_id.as_uuid())?;

        match req.mode {
            Some(UploadMode::Multipart) => {
                return Err(AppError::NotImplemented {
                    message: "multipart uploads are not supported in MVP".to_owned(),
                });
            }
            Some(UploadMode::Proxy) => {
                return Err(AppError::bad_request(
                    "use POST /v1/files/proxy for proxy uploads",
                ));
            }
            None | Some(UploadMode::Single) => {}
        }

        let policy = self
            .load_bucket_policy(ctx.project_id(), req.bucket_id.as_uuid())
            .await?;
        let visibility = Visibility::from_str(&policy.visibility)
            .map_err(|e| AppError::internal(format!("invalid visibility in db: {e}")))?;

        let content_type = validate_content_type(&req.content_type, policy.allowed_mime_types.as_deref())?;
        validate_size(
            req.size_bytes,
            i64_to_u64(policy.max_file_bytes),
            i64_to_u64(policy.quota_max_file_bytes),
            self.max_single_bytes,
        )?;
        let size_i64 = u64_to_i64(req.size_bytes, "size_bytes")?;

        let normalized_path = match req.path {
            Some(p) => Some(
                normalize_object_path(&p)
                    .map_err(|e| AppError::bad_request(e.to_string()))?,
            ),
            None => None,
        };
        ctx.check_prefix_access(normalized_path.as_deref())?;

        let filename = sanitize_filename(&req.filename);
        let declared_sha256 = validate_optional_sha256(req.checksum_sha256.as_deref())?;
        let metadata = validate_metadata(req.metadata)?;
        let unique_path_key = if policy.path_uniqueness {
            normalized_path.clone()
        } else {
            None
        };

        let now = Utc::now();
        let file_expires_at = compute_file_expires_at(
            now,
            req.ttl_seconds,
            policy.default_ttl_seconds.map(i64_to_u64),
        )?;
        let ttl_chrono = chrono::Duration::from_std(self.presign_ttl)
            .map_err(|_| AppError::internal("presign TTL exceeds chrono range"))?;
        let session_expires_at = now + ttl_chrono;

        let upload_id = Uuid::now_v7();
        let file_id = Uuid::now_v7();
        let staging_key = build_staging_key(ctx.project_id(), upload_id);
        let object_key = build_object_key(visibility, ctx.project_id(), req.bucket_id.as_uuid(), file_id, now);
        let checksum_source = declared_sha256.as_ref().map(|_| "client_declared");

        // TX1: reserve quota + create pending file + pending upload session.
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_db_err(e, "begin upload init tx"))?;

        if let Some(ref upk) = unique_path_key {
            let exists: bool = sqlx::query_scalar(
                r#"
                SELECT EXISTS(
                    SELECT 1 FROM files
                    WHERE bucket_id = $1 AND unique_path_key = $2 AND status IN ('pending', 'ready')
                )
                "#,
            )
            .bind(req.bucket_id.as_uuid())
            .bind(upk)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_db_err(e, "check path uniqueness"))?;
            if exists {
                return Err(AppError::Conflict {
                    code: "path_conflict",
                    message: format!("a file already exists at path '{upk}'"),
                });
            }
        }

        self.quota
            .reserve(
                &mut tx,
                ReserveQuotaParams {
                    project_id: ctx.project_id(),
                    file_id,
                    upload_id,
                    size_bytes: size_i64,
                    reason: "upload_reserve",
                },
            )
            .await?;

        sqlx::query(
            r#"
            INSERT INTO files (
                id, project_id, bucket_id, storage_bucket_ref, object_key,
                path, unique_path_key, filename, content_type, size_bytes,
                checksum_sha256, checksum_verified, checksum_source, metadata,
                status, version, expires_at, created_by_type, created_by_id
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, false, $12, $13, 'pending', 1, $14, $15, $16)
            "#,
        )
        .bind(file_id)
        .bind(ctx.project_id())
        .bind(req.bucket_id.as_uuid())
        .bind(&policy.storage_bucket_ref)
        .bind(&object_key)
        .bind(&normalized_path)
        .bind(&unique_path_key)
        .bind(&filename)
        .bind(&content_type)
        .bind(size_i64)
        .bind(&declared_sha256)
        .bind(checksum_source)
        .bind(&metadata)
        .bind(file_expires_at)
        .bind(ctx.actor_type().as_str())
        .bind(ctx.actor_id())
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            if pg_error_code(&e).as_deref() == Some("23505") {
                AppError::Conflict {
                    code: "path_conflict",
                    message: "a file already exists at the requested path".to_owned(),
                }
            } else {
                map_db_err(e, "insert pending file")
            }
        })?;

        sqlx::query(
            r#"
            INSERT INTO upload_sessions (
                id, project_id, bucket_id, file_id, storage_bucket_ref, mode,
                staging_key, object_key, declared_size_bytes, declared_content_type,
                declared_sha256, status, expires_at, created_by_type, created_by_id
            )
            VALUES ($1, $2, $3, $4, $5, 'single', $6, $7, $8, $9, $10, 'pending', $11, $12, $13)
            "#,
        )
        .bind(upload_id)
        .bind(ctx.project_id())
        .bind(req.bucket_id.as_uuid())
        .bind(file_id)
        .bind(&policy.storage_bucket_ref)
        .bind(&staging_key)
        .bind(&object_key)
        .bind(size_i64)
        .bind(&content_type)
        .bind(&declared_sha256)
        .bind(session_expires_at)
        .bind(ctx.actor_type().as_str())
        .bind(ctx.actor_id())
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err(e, "insert upload session"))?;

        tx.commit()
            .await
            .map_err(|e| map_db_err(e, "commit upload init tx"))?;

        // Presign PUT strictly outside DB transaction.
        let presigned = match self
            .storage
            .presign_put(
                &policy.storage_bucket_ref,
                &staging_key,
                &content_type,
                self.presign_ttl,
            )
            .await
        {
            Ok(req) => req,
            Err(err) => {
                // Compensate so reserved quota and pending rows do not leak.
                let _ = self
                    .abort_and_release_tx(
                        ctx.project_id(),
                        upload_id,
                        file_id,
                        size_i64,
                        &policy.storage_bucket_ref,
                        &staging_key,
                        DeletionReason::UploadAborted,
                        "presign_put_failed",
                        false,
                    )
                    .await;
                return Err(map_storage_err(err, "presign upload PUT"));
            }
        };

        // Defense in depth: never send Content-Length to browser clients.
        let headers: BTreeMap<String, String> = presigned
            .headers
            .into_iter()
            .filter(|(k, _)| !k.eq_ignore_ascii_case("content-length"))
            .collect();

        Ok(UploadInitResponse {
            upload_id: UploadId::from_uuid(upload_id),
            file_id: FileId::from_uuid(file_id),
            status: UploadStatus::Pending,
            upload: UploadInstruction::Single {
                method: presigned.method,
                url: presigned.url,
                headers,
                expires_at: presigned.expires_at,
            },
        })
    }

    /// Returns an upload session scoped to the caller's project and bucket access.
    pub async fn get(
        &self,
        ctx: &AuthContext,
        upload_id: UploadId,
    ) -> Result<UploadSessionDto, AppError> {
        if ctx.require_scope(scopes::FILES_READ).is_err() {
            ctx.require_scope(scopes::FILES_WRITE)?;
        }
        let row = self.load_session(ctx.project_id(), upload_id.as_uuid()).await?;
        ctx.check_bucket_access(row.bucket_id)?;
        row.into_dto()
    }

    /// Completes a staged upload idempotently:
    /// 1. Transitions `pending -> completing` with a 5-minute lease.
    /// 2. Outside DB TX: `stat(staging)` verifying size + MIME, `copy(staging -> object_key)`, `stat(object_key)`.
    /// 3. Final TX (`WHERE status = 'completing'`): marks `ready`/`completed`, commits quota, enqueues `staging.cleanup`.
    /// 4. If lease was lost concurrently (`rows_affected == 0`), compensating-deletes `object_key`.
    pub async fn complete(
        &self,
        ctx: &AuthContext,
        upload_id: UploadId,
        req: UploadCompleteRequest,
    ) -> Result<FileDto, AppError> {
        ctx.require_scope(scopes::FILES_WRITE)?;
        let session = self.load_session(ctx.project_id(), upload_id.as_uuid()).await?;
        ctx.check_bucket_access(session.bucket_id)?;

        if session.status == UploadStatus::Completed.as_str() {
            return self.load_file_dto(ctx.project_id(), session.file_id).await;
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
        if let (Some(decl), Some(comp)) = (&session.declared_sha256, &complete_sha256) {
            if !constant_time_eq(decl.as_bytes(), comp.as_bytes()) {
                return Err(AppError::UnprocessableEntity {
                    code: "checksum_mismatch",
                    message: "completion checksum_sha256 does not match declared checksum"
                        .to_owned(),
                });
            }
        }

        // Claim completing lease atomically.
        let claimed: Option<Uuid> = sqlx::query_scalar(
            r#"
            UPDATE upload_sessions
            SET
                status = 'completing',
                completing_lease_until = now() + interval '5 minutes',
                updated_at = now()
            WHERE id = $1
              AND project_id = $2
              AND status = 'pending'
              AND expires_at > now()
            RETURNING id
            "#,
        )
        .bind(session.id)
        .bind(ctx.project_id())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "claim completing lease"))?;

        if claimed.is_none() {
            let latest = self.load_session(ctx.project_id(), session.id).await?;
            return match latest.status.as_str() {
                "completed" => self.load_file_dto(ctx.project_id(), latest.file_id).await,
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
            .stat(&session.storage_bucket_ref, &session.staging_key, None)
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
                .hard_delete_all_versions(&session.storage_bucket_ref, &session.staging_key)
                .await;
            self.abort_and_release_tx(
                session.project_id,
                session.id,
                session.file_id,
                session.declared_size_bytes,
                &session.storage_bucket_ref,
                &session.staging_key,
                DeletionReason::QuotaMismatch,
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
                .hard_delete_all_versions(&session.storage_bucket_ref, &session.staging_key)
                .await;
            self.abort_and_release_tx(
                session.project_id,
                session.id,
                session.file_id,
                session.declared_size_bytes,
                &session.storage_bucket_ref,
                &session.staging_key,
                DeletionReason::PolicyViolation,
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

        // Promote staging -> immutable object_key (same bucket, zero egress).
        if let Err(err) = self
            .storage
            .copy(
                &session.storage_bucket_ref,
                &session.staging_key,
                &session.object_key,
            )
            .await
        {
            self.release_completing_lease(session.id).await;
            return Err(map_storage_err(err, "promote staged upload"));
        }

        // S3 copy does not return VersionId; stat committed object_key afterwards.
        let committed = match self
            .storage
            .stat(&session.storage_bucket_ref, &session.object_key, None)
            .await
        {
            Ok(meta) => meta,
            Err(err) => {
                let _ = self
                    .storage
                    .hard_delete_all_versions(&session.storage_bucket_ref, &session.object_key)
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
                    .hard_delete_all_versions(&session.storage_bucket_ref, &session.object_key)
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
            // Timed out and reaped concurrently — roll back and compensating-delete promoted object.
            let _ = tx.rollback().await;
            if let Err(del_err) = self
                .storage
                .hard_delete_all_versions(&session.storage_bucket_ref, &session.object_key)
                .await
            {
                tracing::error!(
                    error = %del_err,
                    bucket = %session.storage_bucket_ref,
                    object_key = %session.object_key,
                    upload_id = %session.id,
                    "compensating delete after lost completing lease failed"
                );
            }
            return Err(AppError::Conflict {
                code: "upload_lease_lost",
                message: "upload session expired or was reaped during completion".to_owned(),
            });
        }

        let effective_sha = complete_sha256.or(session.declared_sha256);
        let file_row: FileRow = sqlx::query_as(
            r#"
            UPDATE files
            SET
                status = 'ready',
                storage_version_id = $2,
                etag = $3,
                checksum_sha256 = COALESCE($4, checksum_sha256),
                checksum_source = CASE WHEN $4 IS NOT NULL THEN 'client_declared' ELSE checksum_source END,
                version = version + 1,
                updated_at = now()
            WHERE id = $1 AND status = 'pending'
            RETURNING
                id, project_id, bucket_id, storage_bucket_ref, object_key,
                storage_version_id, path, filename, content_type, size_bytes,
                etag, checksum_sha256, checksum_verified, checksum_source,
                metadata, status, deletion_reason, version, expires_at,
                created_by_type, created_by_id, created_at, updated_at, deleted_at
            "#,
        )
        .bind(session.file_id)
        .bind(committed.version_id)
        .bind(committed.etag.or(req.etag))
        .bind(effective_sha)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err(e, "mark file ready"))?
        .ok_or_else(|| {
            AppError::Conflict {
                code: "upload_lease_lost",
                message: "pending file record is no longer available".to_owned(),
            }
        })?;

        self.quota
            .commit(
                &mut tx,
                session.project_id,
                session.file_id,
                session.id,
                session.declared_size_bytes,
            )
            .await?;

        let cleanup_payload = StagingCleanupPayload {
            storage_bucket_ref: session.storage_bucket_ref.clone(),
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
        .map_err(|e| map_db_err(e, "enqueue staging cleanup"))?;

        if let Err(err) = tx.commit().await {
            // Best-effort compensation if commit outcome is definitively an error.
            let _ = self
                .storage
                .hard_delete_all_versions(&session.storage_bucket_ref, &session.object_key)
                .await;
            return Err(map_db_err(err, "commit upload complete tx"));
        }

        file_row.into_dto()
    }

    /// Aborts a pending upload session, releases reserved quota, and schedules staging cleanup.
    pub async fn abort(
        &self,
        ctx: &AuthContext,
        upload_id: UploadId,
    ) -> Result<UploadSessionDto, AppError> {
        ctx.require_scope(scopes::FILES_WRITE)?;
        let session = self.load_session(ctx.project_id(), upload_id.as_uuid()).await?;
        ctx.check_bucket_access(session.bucket_id)?;

        match session.status.as_str() {
            "aborted" => return session.into_dto(),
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
            "expired" => return session.into_dto(),
            _ => {}
        }

        self.abort_and_release_tx(
            session.project_id,
            session.id,
            session.file_id,
            session.declared_size_bytes,
            &session.storage_bucket_ref,
            &session.staging_key,
            DeletionReason::UploadAborted,
            "upload_aborted",
            false,
        )
        .await?;

        self.load_session(ctx.project_id(), session.id)
            .await?
            .into_dto()
    }

    /// Direct proxy upload (`<= PROXY_UPLOAD_MAX_BYTES`) verifying SHA-256 inline.
    pub async fn proxy_upload(
        &self,
        ctx: &AuthContext,
        req: ProxyUploadRequest,
    ) -> Result<FileDto, AppError> {
        if !self.proxy_upload_enabled {
            return Err(AppError::Forbidden {
                code: "proxy_upload_disabled",
                message: "proxy uploads are disabled on this server".to_owned(),
            });
        }
        ctx.require_scope(scopes::FILES_WRITE)?;
        ctx.check_bucket_access(req.bucket_id.as_uuid())?;

        let size_u64 = u64::try_from(req.data.len()).unwrap_or(u64::MAX);
        if size_u64 > self.proxy_upload_max_bytes {
            return Err(AppError::payload_too_large(format!(
                "proxy upload exceeds limit of {} bytes",
                self.proxy_upload_max_bytes
            )));
        }

        let policy = self
            .load_bucket_policy(ctx.project_id(), req.bucket_id.as_uuid())
            .await?;
        let visibility = Visibility::from_str(&policy.visibility)
            .map_err(|e| AppError::internal(format!("invalid visibility in db: {e}")))?;

        let content_type =
            validate_content_type(&req.content_type, policy.allowed_mime_types.as_deref())?;
        validate_size(
            size_u64,
            i64_to_u64(policy.max_file_bytes),
            i64_to_u64(policy.quota_max_file_bytes),
            self.proxy_upload_max_bytes,
        )?;
        let size_i64 = u64_to_i64(size_u64, "size_bytes")?;

        let normalized_path = match req.path {
            Some(p) => Some(
                normalize_object_path(&p).map_err(|e| AppError::bad_request(e.to_string()))?,
            ),
            None => None,
        };
        ctx.check_prefix_access(normalized_path.as_deref())?;

        let computed_sha = sha256_hex(&req.data);
        if let Some(expected) = validate_optional_sha256(req.expected_sha256.as_deref())? {
            if !constant_time_eq(computed_sha.as_bytes(), expected.as_bytes()) {
                return Err(AppError::UnprocessableEntity {
                    code: "checksum_mismatch",
                    message: "uploaded payload SHA-256 does not match expected checksum".to_owned(),
                });
            }
        }

        let filename = sanitize_filename(&req.filename);
        let metadata = validate_metadata(req.metadata)?;
        let unique_path_key = if policy.path_uniqueness {
            normalized_path.clone()
        } else {
            None
        };
        let now = Utc::now();
        let file_expires_at = compute_file_expires_at(
            now,
            req.ttl_seconds,
            policy.default_ttl_seconds.map(i64_to_u64),
        )?;

        let upload_id = Uuid::now_v7();
        let file_id = Uuid::now_v7();
        let staging_key = build_staging_key(ctx.project_id(), upload_id);
        let object_key =
            build_object_key(visibility, ctx.project_id(), req.bucket_id.as_uuid(), file_id, now);

        // TX1: reserve quota + create pending file + completing proxy upload session.
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_db_err(e, "begin proxy upload tx"))?;

        if let Some(ref upk) = unique_path_key {
            let exists: bool = sqlx::query_scalar(
                r#"
                SELECT EXISTS(
                    SELECT 1 FROM files
                    WHERE bucket_id = $1 AND unique_path_key = $2 AND status IN ('pending', 'ready')
                )
                "#,
            )
            .bind(req.bucket_id.as_uuid())
            .bind(upk)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_db_err(e, "check proxy path uniqueness"))?;
            if exists {
                return Err(AppError::Conflict {
                    code: "path_conflict",
                    message: format!("a file already exists at path '{upk}'"),
                });
            }
        }

        self.quota
            .reserve(
                &mut tx,
                ReserveQuotaParams {
                    project_id: ctx.project_id(),
                    file_id,
                    upload_id,
                    size_bytes: size_i64,
                    reason: "proxy_upload_reserve",
                },
            )
            .await?;

        sqlx::query(
            r#"
            INSERT INTO files (
                id, project_id, bucket_id, storage_bucket_ref, object_key,
                path, unique_path_key, filename, content_type, size_bytes,
                checksum_sha256, checksum_verified, checksum_source, metadata,
                status, version, expires_at, created_by_type, created_by_id
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, true, 'verified_proxy', $12, 'pending', 1, $13, $14, $15)
            "#,
        )
        .bind(file_id)
        .bind(ctx.project_id())
        .bind(req.bucket_id.as_uuid())
        .bind(&policy.storage_bucket_ref)
        .bind(&object_key)
        .bind(&normalized_path)
        .bind(&unique_path_key)
        .bind(&filename)
        .bind(&content_type)
        .bind(size_i64)
        .bind(&computed_sha)
        .bind(&metadata)
        .bind(file_expires_at)
        .bind(ctx.actor_type().as_str())
        .bind(ctx.actor_id())
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            if pg_error_code(&e).as_deref() == Some("23505") {
                AppError::Conflict {
                    code: "path_conflict",
                    message: "a file already exists at the requested path".to_owned(),
                }
            } else {
                map_db_err(e, "insert pending proxy file")
            }
        })?;

        sqlx::query(
            r#"
            INSERT INTO upload_sessions (
                id, project_id, bucket_id, file_id, storage_bucket_ref, mode,
                staging_key, object_key, declared_size_bytes, declared_content_type,
                declared_sha256, status, expires_at, completing_lease_until,
                created_by_type, created_by_id
            )
            VALUES ($1, $2, $3, $4, $5, 'proxy', $6, $7, $8, $9, $10, 'completing', now() + interval '5 minutes', now() + interval '5 minutes', $11, $12)
            "#,
        )
        .bind(upload_id)
        .bind(ctx.project_id())
        .bind(req.bucket_id.as_uuid())
        .bind(file_id)
        .bind(&policy.storage_bucket_ref)
        .bind(&staging_key)
        .bind(&object_key)
        .bind(size_i64)
        .bind(&content_type)
        .bind(&computed_sha)
        .bind(ctx.actor_type().as_str())
        .bind(ctx.actor_id())
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err(e, "insert proxy upload session"))?;

        tx.commit()
            .await
            .map_err(|e| map_db_err(e, "commit proxy upload reserve tx"))?;

        // Write directly to immutable object_key outside DB transaction.
        let put_meta = match self
            .storage
            .put_bytes(&policy.storage_bucket_ref, &object_key, &content_type, req.data)
            .await
        {
            Ok(meta) => meta,
            Err(err) => {
                let _ = self
                    .abort_and_release_tx(
                        ctx.project_id(),
                        upload_id,
                        file_id,
                        size_i64,
                        &policy.storage_bucket_ref,
                        &staging_key,
                        DeletionReason::UploadAborted,
                        "proxy_put_failed",
                        true,
                    )
                    .await;
                return Err(map_storage_err(err, "proxy put_bytes"));
            }
        };

        let (version_id, etag) = if put_meta.version_id.is_some() && put_meta.etag.is_some() {
            (put_meta.version_id, put_meta.etag)
        } else {
            match self
                .storage
                .stat(&policy.storage_bucket_ref, &object_key, None)
                .await
            {
                Ok(stat_meta) => (
                    stat_meta.version_id.or(put_meta.version_id),
                    stat_meta.etag.or(put_meta.etag),
                ),
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        object_key = %object_key,
                        "stat after proxy put_bytes failed; falling back to put_bytes metadata"
                    );
                    (put_meta.version_id, put_meta.etag)
                }
            }
        };

        // Final TX: commit ready file and quota usage.
        let mut tx = match self.pool.begin().await {
            Ok(tx) => tx,
            Err(err) => {
                let _ = self
                    .storage
                    .hard_delete_all_versions(&policy.storage_bucket_ref, &object_key)
                    .await;
                return Err(map_db_err(err, "begin proxy finalize tx"));
            }
        };

        let finalized: Option<Uuid> = sqlx::query_scalar(
            r#"
            UPDATE upload_sessions
            SET status = 'completed', completed_at = now(), completing_lease_until = NULL, updated_at = now()
            WHERE id = $1 AND status = 'completing'
            RETURNING id
            "#,
        )
        .bind(upload_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err(e, "finalize proxy upload session"))?;

        if finalized.is_none() {
            let _ = tx.rollback().await;
            let _ = self
                .storage
                .hard_delete_all_versions(&policy.storage_bucket_ref, &object_key)
                .await;
            return Err(AppError::Conflict {
                code: "upload_lease_lost",
                message: "proxy upload session lease expired before commit".to_owned(),
            });
        }

        let file_row: FileRow = sqlx::query_as(
            r#"
            UPDATE files
            SET
                status = 'ready',
                storage_version_id = $2,
                etag = $3,
                version = version + 1,
                updated_at = now()
            WHERE id = $1 AND status = 'pending'
            RETURNING
                id, project_id, bucket_id, storage_bucket_ref, object_key,
                storage_version_id, path, filename, content_type, size_bytes,
                etag, checksum_sha256, checksum_verified, checksum_source,
                metadata, status, deletion_reason, version, expires_at,
                created_by_type, created_by_id, created_at, updated_at, deleted_at
            "#,
        )
        .bind(file_id)
        .bind(version_id)
        .bind(etag)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err(e, "mark proxy file ready"))?;

        self.quota
            .commit(&mut tx, ctx.project_id(), file_id, upload_id, size_i64)
            .await?;

        if let Err(err) = tx.commit().await {
            let _ = self
                .storage
                .hard_delete_all_versions(&policy.storage_bucket_ref, &object_key)
                .await;
            return Err(map_db_err(err, "commit proxy finalize tx"));
        }

        file_row.into_dto()
    }

    async fn load_bucket_policy(
        &self,
        project_id: Uuid,
        bucket_id: Uuid,
    ) -> Result<BucketPolicyRow, AppError> {
        sqlx::query_as(
            r#"
            SELECT
                b.storage_bucket_ref,
                b.visibility,
                b.max_file_bytes,
                b.allowed_mime_types,
                b.default_ttl_seconds,
                b.path_uniqueness,
                p.quota_max_file_bytes
            FROM buckets b
            JOIN projects p ON p.id = b.project_id
            WHERE b.id = $1 AND b.project_id = $2
            "#,
        )
        .bind(bucket_id)
        .bind(project_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "load bucket policy"))?
        .ok_or_else(|| AppError::not_found("bucket not found"))
    }

    async fn load_session(
        &self,
        project_id: Uuid,
        upload_id: Uuid,
    ) -> Result<UploadSessionRow, AppError> {
        sqlx::query_as(
            r#"
            SELECT
                id, project_id, bucket_id, file_id, storage_bucket_ref, mode,
                staging_key, object_key, declared_size_bytes, declared_content_type,
                declared_sha256, status, expires_at, created_at, updated_at, completed_at
            FROM upload_sessions
            WHERE id = $1 AND project_id = $2
            "#,
        )
        .bind(upload_id)
        .bind(project_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "load upload session"))?
        .ok_or_else(|| AppError::not_found("upload session not found"))
    }

    async fn load_file_dto(&self, project_id: Uuid, file_id: Uuid) -> Result<FileDto, AppError> {
        let row: FileRow = sqlx::query_as(
            r#"
            SELECT
                id, project_id, bucket_id, storage_bucket_ref, object_key,
                storage_version_id, path, filename, content_type, size_bytes,
                etag, checksum_sha256, checksum_verified, checksum_source,
                metadata, status, deletion_reason, version, expires_at,
                created_by_type, created_by_id, created_at, updated_at, deleted_at
            FROM files
            WHERE id = $1 AND project_id = $2
            "#,
        )
        .bind(file_id)
        .bind(project_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "load completed file"))?
        .ok_or_else(|| AppError::not_found("file not found"))?;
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
        project_id: Uuid,
        upload_id: Uuid,
        file_id: Uuid,
        size_bytes: i64,
        storage_bucket_ref: &str,
        staging_key: &str,
        deletion_reason: DeletionReason,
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
            sqlx::query(
                r#"
                UPDATE files
                SET status = 'deleted', deletion_reason = $2, deleted_at = now(), updated_at = now()
                WHERE id = $1 AND status = 'pending'
                "#,
            )
            .bind(file_id)
            .bind(deletion_reason.as_str())
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err(e, "mark aborted file deleted"))?;

            self.quota
                .release(&mut tx, project_id, file_id, upload_id, size_bytes, quota_reason)
                .await?;

            let cleanup_payload = StagingCleanupPayload {
                storage_bucket_ref: storage_bucket_ref.to_owned(),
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
            .map_err(|e| map_db_err(e, "enqueue staging cleanup on abort"))?;
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err(e, "commit abort upload tx"))?;
        Ok(())
    }
}

fn validate_content_type(raw: &str, allowlist: Option<&[String]>) -> Result<String, AppError> {
    let essence = normalize_mime_essence(raw);
    if essence.is_empty() || !essence.contains('/') {
        return Err(AppError::bad_request("invalid content_type"));
    }
    if let Some(allowed) = allowlist {
        if !allowed.is_empty() && !mime_matches_allowlist(&essence, allowed) {
            return Err(AppError::unsupported_media_type(format!(
                "content_type '{essence}' is not allowed for this bucket"
            )));
        }
    }
    Ok(essence)
}

fn validate_size(
    size_bytes: u64,
    bucket_max: u64,
    project_max: u64,
    server_max: u64,
) -> Result<(), AppError> {
    let effective_max = bucket_max.min(project_max).min(server_max);
    if size_bytes > effective_max {
        return Err(AppError::payload_too_large(format!(
            "size_bytes ({size_bytes}) exceeds maximum allowed size ({effective_max})"
        )));
    }
    Ok(())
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

fn compute_file_expires_at(
    now: DateTime<Utc>,
    req_ttl: Option<u64>,
    bucket_default_ttl: Option<u64>,
) -> Result<Option<DateTime<Utc>>, AppError> {
    let Some(ttl_secs) = req_ttl.or(bucket_default_ttl) else {
        return Ok(None);
    };
    if ttl_secs == 0 {
        return Err(AppError::bad_request("ttl_seconds must be > 0"));
    }
    let delta = chrono::Duration::try_seconds(u64_to_i64(ttl_secs, "ttl_seconds")?)
        .ok_or_else(|| AppError::bad_request("ttl_seconds exceeds supported range"))?;
    Ok(Some(now + delta))
}

// Keep unused-import lints clean when ActorType is referenced in tests or future helpers.
#[allow(dead_code)]
fn _actor_type_check(_: ActorType) {}
