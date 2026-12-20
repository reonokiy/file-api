//! File metadata service, AuthZ-before-cache gate, cache-vs-direct download URL routing,
//! optimistic ETag updates, and transactional soft-delete -> async hard-delete enqueue.

use crate::auth::{scopes, AuthContext};
use crate::crypto::{
    build_content_disposition, effective_disposition, format_file_etag, normalize_object_path,
    sanitize_filename, strong_etag_matches, weak_etag_matches, DownloadUrlSigner, FileCursor,
    SignedDownloadParams,
};
use crate::db_err::{clamp_limit, i64_to_u64, map_db_err, map_storage_err};
use crate::jobs_enqueue::{
    enqueue_job, FileHardDeletePayload, DEFAULT_MAX_ATTEMPTS, JOB_FILE_HARD_DELETE,
};
use api_types::{
    ActorType, AppError, BucketId, ChecksumSource, ContentDisposition, DeletionReason,
    DeliveryMode, DownloadUrlRequest, DownloadUrlResponse, FileDto, FileId, FileStatus,
    PageResponse, PatchFileRequest, ProjectId, Visibility,
};
use cache::{CacheKey, SmallFileCache};
use chrono::{DateTime, Utc};
use sqlx::{PgPool, Postgres, QueryBuilder};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use storage::ObjectStorage;
use uuid::Uuid;

const MAX_DOWNLOAD_TTL_SECS: u64 = 86_400;

/// Query parameters for cursor-paginated file listings.
#[derive(Debug, Clone, Default)]
pub struct FileListParams {
    pub bucket_id: Option<BucketId>,
    pub prefix: Option<String>,
    pub status: Option<FileStatus>,
    pub limit: Option<u32>,
    pub cursor: Option<String>,
}

/// Authorized ready file metadata plus internal physical storage coordinates.
#[derive(Debug, Clone)]
pub struct ResolvedFile {
    pub dto: FileDto,
    pub storage_bucket_ref: String,
    pub object_key: String,
    pub storage_version_id: Option<String>,
    pub visibility: Visibility,
    pub etag: String,
}

impl ResolvedFile {
    /// Builds the immutable cache key used by `SmallFileCache`.
    #[must_use]
    pub fn cache_key(&self) -> CacheKey {
        CacheKey::new(self.dto.id.as_uuid(), self.storage_version_id.clone())
    }
}

#[derive(sqlx::FromRow)]
pub(crate) struct FileRow {
    pub id: Uuid,
    pub project_id: Uuid,
    pub bucket_id: Uuid,
    pub storage_bucket_ref: String,
    pub object_key: String,
    pub storage_version_id: Option<String>,
    pub path: Option<String>,
    pub filename: String,
    pub content_type: String,
    pub size_bytes: i64,
    pub etag: Option<String>,
    pub checksum_sha256: Option<String>,
    pub checksum_verified: bool,
    pub checksum_source: Option<String>,
    pub metadata: serde_json::Value,
    pub status: String,
    pub deletion_reason: Option<String>,
    pub version: i32,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_by_type: String,
    pub created_by_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}

impl FileRow {
    pub(crate) fn into_dto(self) -> Result<FileDto, AppError> {
        let status = FileStatus::from_str(&self.status)
            .map_err(|e| AppError::internal(format!("invalid file status in db: {e}")))?;
        let deletion_reason = self
            .deletion_reason
            .as_deref()
            .map(DeletionReason::from_str)
            .transpose()
            .map_err(|e| AppError::internal(format!("invalid deletion_reason in db: {e}")))?;
        let checksum_source = self
            .checksum_source
            .as_deref()
            .map(ChecksumSource::from_str)
            .transpose()
            .map_err(|e| AppError::internal(format!("invalid checksum_source in db: {e}")))?;
        let created_by_type = ActorType::from_str(&self.created_by_type)
            .map_err(|e| AppError::internal(format!("invalid actor_type in db: {e}")))?;
        Ok(FileDto {
            id: FileId::from_uuid(self.id),
            project_id: ProjectId::from_uuid(self.project_id),
            bucket_id: BucketId::from_uuid(self.bucket_id),
            path: self.path,
            filename: self.filename,
            content_type: self.content_type,
            size_bytes: i64_to_u64(self.size_bytes),
            etag: self.etag,
            checksum_sha256: self.checksum_sha256,
            checksum_verified: self.checksum_verified,
            checksum_source,
            metadata: self.metadata,
            status,
            deletion_reason,
            version: self.version,
            expires_at: self.expires_at,
            created_by_type,
            created_by_id: self.created_by_id,
            created_at: self.created_at,
            updated_at: self.updated_at,
            deleted_at: self.deleted_at,
        })
    }
}

#[derive(sqlx::FromRow)]
struct FileWithVisibilityRow {
    id: Uuid,
    project_id: Uuid,
    bucket_id: Uuid,
    storage_bucket_ref: String,
    object_key: String,
    storage_version_id: Option<String>,
    path: Option<String>,
    filename: String,
    content_type: String,
    size_bytes: i64,
    etag: Option<String>,
    checksum_sha256: Option<String>,
    checksum_verified: bool,
    checksum_source: Option<String>,
    metadata: serde_json::Value,
    status: String,
    deletion_reason: Option<String>,
    version: i32,
    expires_at: Option<DateTime<Utc>>,
    created_by_type: String,
    created_by_id: Option<Uuid>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    deleted_at: Option<DateTime<Utc>>,
    visibility: String,
}

impl FileWithVisibilityRow {
    fn into_resolved(self) -> Result<ResolvedFile, AppError> {
        let visibility = Visibility::from_str(&self.visibility)
            .map_err(|e| AppError::internal(format!("invalid bucket visibility in db: {e}")))?;
        let storage_bucket_ref = self.storage_bucket_ref.clone();
        let object_key = self.object_key.clone();
        let storage_version_id = self.storage_version_id.clone();
        let etag = format_file_etag(self.id, self.version);
        let file_row = FileRow {
            id: self.id,
            project_id: self.project_id,
            bucket_id: self.bucket_id,
            storage_bucket_ref: self.storage_bucket_ref,
            object_key: self.object_key,
            storage_version_id: self.storage_version_id,
            path: self.path,
            filename: self.filename,
            content_type: self.content_type,
            size_bytes: self.size_bytes,
            etag: self.etag,
            checksum_sha256: self.checksum_sha256,
            checksum_verified: self.checksum_verified,
            checksum_source: self.checksum_source,
            metadata: self.metadata,
            status: self.status,
            deletion_reason: self.deletion_reason,
            version: self.version,
            expires_at: self.expires_at,
            created_by_type: self.created_by_type,
            created_by_id: self.created_by_id,
            created_at: self.created_at,
            updated_at: self.updated_at,
            deleted_at: self.deleted_at,
        };
        Ok(ResolvedFile {
            dto: file_row.into_dto()?,
            storage_bucket_ref,
            object_key,
            storage_version_id,
            visibility,
            etag,
        })
    }
}

/// Service managing file metadata, deletion lifecycle, AuthZ-before-cache, and download URL routing.
#[derive(Clone)]
pub struct FileService {
    pool: PgPool,
    storage: Arc<dyn ObjectStorage>,
    cache: Arc<dyn SmallFileCache>,
    signer: DownloadUrlSigner,
    public_download_base_url: String,
    default_download_ttl: Duration,
}

impl std::fmt::Debug for FileService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileService")
            .field("public_download_base_url", &self.public_download_base_url)
            .field("default_download_ttl", &self.default_download_ttl)
            .finish()
    }
}

impl FileService {
    #[must_use]
    pub fn new(
        pool: PgPool,
        storage: Arc<dyn ObjectStorage>,
        cache: Arc<dyn SmallFileCache>,
        signer: DownloadUrlSigner,
        public_download_base_url: String,
        default_download_ttl: Duration,
    ) -> Self {
        Self {
            pool,
            storage,
            cache,
            signer,
            public_download_base_url: public_download_base_url.trim_end_matches('/').to_owned(),
            default_download_ttl,
        }
    }

    #[must_use]
    pub fn signer(&self) -> &DownloadUrlSigner {
        &self.signer
    }

    /// Lists files using keyset pagination ordered by `(created_at DESC, id DESC)`.
    pub async fn list(
        &self,
        ctx: &AuthContext,
        params: FileListParams,
    ) -> Result<PageResponse<FileDto>, AppError> {
        ctx.require_scope(scopes::FILES_READ)?;
        let limit = clamp_limit(params.limit);

        if let Some(bucket_id) = params.bucket_id {
            ctx.check_bucket_access(bucket_id.as_uuid())?;
        }

        let allowed_bucket_ids = ctx.allowed_bucket_ids().map(|s| s.to_vec());
        if let Some(ref ids) = allowed_bucket_ids {
            if ids.is_empty() {
                return Ok(PageResponse::new(Vec::new(), limit, None));
            }
        }

        let allowed_prefixes = ctx.allowed_prefixes().map(|s| s.to_vec());
        if let Some(ref prefixes) = allowed_prefixes {
            if prefixes.is_empty() {
                return Ok(PageResponse::new(Vec::new(), limit, None));
            }
        }

        let normalized_prefix = match params.prefix.as_deref() {
            Some(p) if !p.is_empty() => {
                Some(normalize_object_path(p).map_err(|e| AppError::bad_request(e.to_string()))?)
            }
            _ => None,
        };

        let cursor = match params.cursor.as_deref() {
            Some(c) if !c.is_empty() => Some(
                FileCursor::decode(c)
                    .map_err(|e| AppError::bad_request(format!("invalid cursor: {e}")))?,
            ),
            _ => None,
        };

        let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
            r#"
            SELECT
                id, project_id, bucket_id, storage_bucket_ref, object_key,
                storage_version_id, path, filename, content_type, size_bytes,
                etag, checksum_sha256, checksum_verified, checksum_source,
                metadata, status, deletion_reason, version, expires_at,
                created_by_type, created_by_id, created_at, updated_at, deleted_at
            FROM files
            WHERE project_id = 
            "#,
        );
        qb.push_bind(ctx.project_id());

        if let Some(bucket_id) = params.bucket_id {
            qb.push(" AND bucket_id = ");
            qb.push_bind(bucket_id.as_uuid());
        } else if let Some(ids) = allowed_bucket_ids {
            qb.push(" AND bucket_id = ANY(");
            qb.push_bind(ids);
            qb.push(")");
        }

        if let Some(status) = params.status {
            qb.push(" AND status = ");
            qb.push_bind(status.as_str());
        } else {
            qb.push(" AND status <> 'deleted'");
        }

        if let Some(ref pfx) = normalized_prefix {
            let like_pat = format!("{}/%", escape_like(pfx));
            qb.push(" AND (path = ");
            qb.push_bind(pfx.clone());
            qb.push(" OR path LIKE ");
            qb.push_bind(like_pat);
            qb.push(" ESCAPE '\\')");
        }

        if let Some(ref prefixes) = allowed_prefixes {
            if !prefixes.iter().any(String::is_empty) {
                qb.push(" AND (");
                for (idx, pfx) in prefixes.iter().enumerate() {
                    if idx > 0 {
                        qb.push(" OR ");
                    }
                    let like_pat = format!("{}/%", escape_like(pfx));
                    qb.push("(path = ");
                    qb.push_bind(pfx.clone());
                    qb.push(" OR path LIKE ");
                    qb.push_bind(like_pat);
                    qb.push(" ESCAPE '\\')");
                }
                qb.push(")");
            }
        }

        if let Some(cur) = cursor {
            qb.push(" AND (created_at, id) < (");
            qb.push_bind(cur.created_at);
            qb.push(", ");
            qb.push_bind(cur.id);
            qb.push(")");
        }

        qb.push(" ORDER BY created_at DESC, id DESC LIMIT ");
        qb.push_bind(i64::from(limit) + 1);

        let rows: Vec<FileRow> = qb
            .build_query_as()
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_db_err(e, "list files"))?;

        let has_more = rows.len() > limit as usize;
        let mut items = Vec::with_capacity(limit as usize);
        let mut last_cursor = None;
        for row in rows.into_iter().take(limit as usize) {
            last_cursor = Some(FileCursor::new(row.created_at, row.id));
            items.push(row.into_dto()?);
        }
        let next_cursor = if has_more {
            last_cursor
                .map(|c| c.encode())
                .transpose()
                .map_err(|e| AppError::internal(e.to_string()))?
        } else {
            None
        };
        Ok(PageResponse::new(items, limit, next_cursor))
    }

    /// Fetches file metadata and strong ETag.
    pub async fn get(
        &self,
        ctx: &AuthContext,
        file_id: FileId,
    ) -> Result<(FileDto, String), AppError> {
        ctx.require_scope(scopes::FILES_READ)?;
        let resolved = self.fetch_with_visibility(ctx.project_id(), file_id.as_uuid()).await?;
        ctx.check_bucket_access(resolved.dto.bucket_id.as_uuid())?;
        ctx.check_prefix_access(resolved.dto.path.as_deref())?;
        Ok((resolved.dto, resolved.etag))
    }

    /// Conditional GET helper returning `Ok(None)` when `If-None-Match` matches (`304 Not Modified`).
    pub async fn get_if_none_match(
        &self,
        ctx: &AuthContext,
        file_id: FileId,
        if_none_match: Option<&str>,
    ) -> Result<Option<(FileDto, String)>, AppError> {
        let (dto, etag) = self.get(ctx, file_id).await?;
        if let Some(raw_inm) = if_none_match {
            if weak_etag_matches(raw_inm, &etag) {
                return Ok(None);
            }
        }
        Ok(Some((dto, etag)))
    }

    /// Updates mutable file metadata (`filename`, `metadata`, `expires_at`).
    /// Rejects `visibility` changes with `422 visibility_change_not_supported`.
    pub async fn patch(
        &self,
        ctx: &AuthContext,
        file_id: FileId,
        if_match: Option<&str>,
        req: PatchFileRequest,
    ) -> Result<(FileDto, String), AppError> {
        ctx.require_scope(scopes::FILES_WRITE)?;
        let current = self.fetch_with_visibility(ctx.project_id(), file_id.as_uuid()).await?;
        ctx.check_bucket_access(current.dto.bucket_id.as_uuid())?;
        ctx.check_prefix_access(current.dto.path.as_deref())?;

        if current.dto.status == FileStatus::Deleted {
            return Err(AppError::not_found("file not found"));
        }

        if let Some(requested_vis) = req.visibility {
            if requested_vis != current.visibility {
                return Err(AppError::UnprocessableEntity {
                    code: "visibility_change_not_supported",
                    message: "changing file visibility is not supported in MVP".to_owned(),
                });
            }
        }

        if let Some(raw_if_match) = if_match {
            if !strong_etag_matches(raw_if_match, &current.etag) {
                return Err(AppError::precondition_failed(
                    "file ETag does not match If-Match precondition",
                ));
            }
        }

        let filename = match req.filename {
            Some(f) => sanitize_filename(&f),
            None => current.dto.filename,
        };
        let metadata = match req.metadata {
            Some(m) if m.is_object() => m,
            Some(_) => return Err(AppError::bad_request("metadata must be a JSON object")),
            None => current.dto.metadata,
        };
        let expires_at = req.expires_at.or(current.dto.expires_at);

        let row: FileRow = sqlx::query_as(
            r#"
            UPDATE files
            SET
                filename = $4,
                metadata = $5,
                expires_at = $6,
                version = version + 1,
                updated_at = now()
            WHERE id = $1 AND project_id = $2 AND version = $3 AND status <> 'deleted'
            RETURNING
                id, project_id, bucket_id, storage_bucket_ref, object_key,
                storage_version_id, path, filename, content_type, size_bytes,
                etag, checksum_sha256, checksum_verified, checksum_source,
                metadata, status, deletion_reason, version, expires_at,
                created_by_type, created_by_id, created_at, updated_at, deleted_at
            "#,
        )
        .bind(file_id.as_uuid())
        .bind(ctx.project_id())
        .bind(current.dto.version)
        .bind(&filename)
        .bind(&metadata)
        .bind(expires_at)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "patch file"))?
        .ok_or_else(|| {
            AppError::precondition_failed("file was modified concurrently; reload and retry")
        })?;

        let etag = format_file_etag(row.id, row.version);
        Ok((row.into_dto()?, etag))
    }

    /// Transitions a ready file to `deleting`, enqueues `file.hard_delete` in the same TX,
    /// and evicts it from `SmallFileCache` immediately after commit. Returns `FileDto` for `202 Accepted`.
    pub async fn delete(&self, ctx: &AuthContext, file_id: FileId) -> Result<FileDto, AppError> {
        ctx.require_scope(scopes::FILES_DELETE)?;

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_db_err(e, "begin file delete tx"))?;

        let existing: FileRow = sqlx::query_as(
            r#"
            SELECT
                id, project_id, bucket_id, storage_bucket_ref, object_key,
                storage_version_id, path, filename, content_type, size_bytes,
                etag, checksum_sha256, checksum_verified, checksum_source,
                metadata, status, deletion_reason, version, expires_at,
                created_by_type, created_by_id, created_at, updated_at, deleted_at
            FROM files
            WHERE id = $1 AND project_id = $2
            FOR UPDATE
            "#,
        )
        .bind(file_id.as_uuid())
        .bind(ctx.project_id())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err(e, "lock file for delete"))?
        .ok_or_else(|| AppError::not_found("file not found"))?;

        ctx.check_bucket_access(existing.bucket_id)?;
        ctx.check_prefix_access(existing.path.as_deref())?;

        match existing.status.as_str() {
            "deleted" => return Err(AppError::not_found("file not found")),
            "pending" => {
                return Err(AppError::Conflict {
                    code: "file_not_ready",
                    message: "cannot delete a pending upload; abort the upload session instead"
                        .to_owned(),
                });
            }
            "deleting" => {
                let cache_key = CacheKey::new(existing.id, existing.storage_version_id.clone());
                let dto = existing.into_dto()?;
                tx.commit()
                    .await
                    .map_err(|e| map_db_err(e, "commit idempotent file delete tx"))?;
                self.cache.remove(&cache_key).await;
                return Ok(dto);
            }
            _ => {}
        }

        let updated: FileRow = sqlx::query_as(
            r#"
            UPDATE files
            SET
                status = 'deleting',
                deletion_reason = $2,
                version = version + 1,
                updated_at = now()
            WHERE id = $1 AND status = 'ready'
            RETURNING
                id, project_id, bucket_id, storage_bucket_ref, object_key,
                storage_version_id, path, filename, content_type, size_bytes,
                etag, checksum_sha256, checksum_verified, checksum_source,
                metadata, status, deletion_reason, version, expires_at,
                created_by_type, created_by_id, created_at, updated_at, deleted_at
            "#,
        )
        .bind(file_id.as_uuid())
        .bind(DeletionReason::UserDeleted.as_str())
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err(e, "mark file deleting"))?;

        let payload = FileHardDeletePayload {
            file_id: updated.id,
            project_id: updated.project_id,
            storage_bucket_ref: updated.storage_bucket_ref.clone(),
            object_key: updated.object_key.clone(),
            storage_version_id: updated.storage_version_id.clone(),
            size_bytes: updated.size_bytes,
        };
        let idem_key = format!("hard-delete:{}", updated.id);
        enqueue_job(
            &mut tx,
            JOB_FILE_HARD_DELETE,
            &payload,
            Some(&idem_key),
            DEFAULT_MAX_ATTEMPTS,
        )
        .await
        .map_err(|e| map_db_err(e, "enqueue file hard delete"))?;

        let cache_key = CacheKey::new(updated.id, updated.storage_version_id.clone());
        let dto = updated.into_dto()?;

        tx.commit()
            .await
            .map_err(|e| map_db_err(e, "commit file delete tx"))?;

        // Evict immediately after DB status flips to 'deleting' (blocks all new reads).
        self.cache.remove(&cache_key).await;

        Ok(dto)
    }

    /// AuthZ-before-cache gate for control-plane downloads (`/v1/files/{id}/content`).
    pub async fn resolve_ready_file(
        &self,
        ctx: &AuthContext,
        file_id: FileId,
    ) -> Result<ResolvedFile, AppError> {
        ctx.require_scope(scopes::FILES_READ)?;
        let resolved = self.fetch_with_visibility(ctx.project_id(), file_id.as_uuid()).await?;
        ctx.check_bucket_access(resolved.dto.bucket_id.as_uuid())?;
        ctx.check_prefix_access(resolved.dto.path.as_deref())?;
        ensure_ready_and_unexpired(&resolved)?;
        Ok(resolved)
    }

    /// DB readiness gate for the isolated download listener (`:8081/c/{file_id}`)
    /// after constant-time HMAC signature verification has succeeded.
    pub async fn resolve_ready_file_by_signed_id(
        &self,
        file_id: Uuid,
    ) -> Result<ResolvedFile, AppError> {
        let row: FileWithVisibilityRow = sqlx::query_as(
            r#"
            SELECT
                f.id, f.project_id, f.bucket_id, f.storage_bucket_ref, f.object_key,
                f.storage_version_id, f.path, f.filename, f.content_type, f.size_bytes,
                f.etag, f.checksum_sha256, f.checksum_verified, f.checksum_source,
                f.metadata, f.status, f.deletion_reason, f.version, f.expires_at,
                f.created_by_type, f.created_by_id, f.created_at, f.updated_at, f.deleted_at,
                b.visibility
            FROM files f
            JOIN buckets b ON b.id = f.bucket_id
            WHERE f.id = $1
            "#,
        )
        .bind(file_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "resolve signed download file"))?
        .ok_or_else(|| AppError::not_found("file not found"))?;

        let resolved = row.into_resolved()?;
        ensure_ready_and_unexpired(&resolved)?;
        Ok(resolved)
    }

    /// Generates a download URL routed either to the isolated cache listener (`<= max_object_bytes`)
    /// or directly to object storage via Presigned GET (`> max_object_bytes`).
    pub async fn create_download_url(
        &self,
        ctx: &AuthContext,
        file_id: FileId,
        req: DownloadUrlRequest,
    ) -> Result<DownloadUrlResponse, AppError> {
        let resolved = self.resolve_ready_file(ctx, file_id).await?;
        let ttl = clamp_download_ttl(req.ttl_seconds, self.default_download_ttl);
        let requested_disp = req.disposition.unwrap_or(ContentDisposition::Attachment);
        let disp = effective_disposition(requested_disp, &resolved.dto.content_type, false);
        let filename = sanitize_filename(req.filename.as_deref().unwrap_or(&resolved.dto.filename));

        if resolved.dto.size_bytes <= self.cache.max_object_bytes() as u64 {
            let ttl_chrono = chrono::Duration::from_std(ttl)
                .map_err(|_| AppError::internal("download TTL exceeds chrono range"))?;
            let expires_at = Utc::now() + ttl_chrono;
            let params = SignedDownloadParams {
                file_id: resolved.dto.id.as_uuid(),
                version_id: resolved.storage_version_id.clone(),
                exp: expires_at.timestamp(),
                disp,
                filename,
            };
            let url = self
                .signer
                .build_download_url(&self.public_download_base_url, &params);
            Ok(DownloadUrlResponse {
                url,
                expires_at,
                method: "GET".to_owned(),
                delivery: Some(DeliveryMode::Cache),
            })
        } else {
            self.presign_direct_download(&resolved, disp, &filename, ttl)
                .await
        }
    }

    /// Generates a direct object-storage Presigned GET URL with safe `Content-Disposition`.
    /// Used both for large files (`> CACHE_MAX_OBJECT_BYTES`) and cache overload `302` fallback.
    pub async fn presign_direct_download(
        &self,
        resolved: &ResolvedFile,
        disp: ContentDisposition,
        filename: &str,
        ttl: Duration,
    ) -> Result<DownloadUrlResponse, AppError> {
        let safe_disp = effective_disposition(disp, &resolved.dto.content_type, false);
        let header_val = build_content_disposition(safe_disp, filename);
        let presigned = self
            .storage
            .presign_get(
                &resolved.storage_bucket_ref,
                &resolved.object_key,
                resolved.storage_version_id.as_deref(),
                Some(&header_val),
                ttl,
            )
            .await
            .map_err(|e| map_storage_err(e, "presign download GET"))?;
        Ok(DownloadUrlResponse {
            url: presigned.url,
            expires_at: presigned.expires_at,
            method: presigned.method,
            delivery: Some(DeliveryMode::Direct),
        })
    }

    async fn fetch_with_visibility(
        &self,
        project_id: Uuid,
        file_id: Uuid,
    ) -> Result<ResolvedFile, AppError> {
        let row: FileWithVisibilityRow = sqlx::query_as(
            r#"
            SELECT
                f.id, f.project_id, f.bucket_id, f.storage_bucket_ref, f.object_key,
                f.storage_version_id, f.path, f.filename, f.content_type, f.size_bytes,
                f.etag, f.checksum_sha256, f.checksum_verified, f.checksum_source,
                f.metadata, f.status, f.deletion_reason, f.version, f.expires_at,
                f.created_by_type, f.created_by_id, f.created_at, f.updated_at, f.deleted_at,
                b.visibility
            FROM files f
            JOIN buckets b ON b.id = f.bucket_id
            WHERE f.id = $1 AND f.project_id = $2
            "#,
        )
        .bind(file_id)
        .bind(project_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "fetch file with visibility"))?
        .ok_or_else(|| AppError::not_found("file not found"))?;
        row.into_resolved()
    }
}

fn ensure_ready_and_unexpired(resolved: &ResolvedFile) -> Result<(), AppError> {
    if resolved.dto.status != FileStatus::Ready {
        return Err(AppError::not_found("file is not available for download"));
    }
    if let Some(exp) = resolved.dto.expires_at {
        if exp <= Utc::now() {
            return Err(AppError::not_found("file has expired"));
        }
    }
    Ok(())
}

fn clamp_download_ttl(requested_secs: Option<u64>, default_ttl: Duration) -> Duration {
    match requested_secs {
        Some(secs) => Duration::from_secs(secs.clamp(1, MAX_DOWNLOAD_TTL_SECS)),
        None => default_ttl,
    }
}

fn escape_like(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}
