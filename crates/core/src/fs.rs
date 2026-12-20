//! Virtual Filesystem (VFS) service: list, stat, mkdir, move, delete, 1-step proxy PUT,
//! AuthZ-before-cache content resolution, and download URL routing.

use crate::auth::AuthContext;
use crate::crypto::{
    ancestor_paths, build_content_disposition, constant_time_eq, effective_disposition,
    format_node_etag, is_strict_ancestor, normalize_fs_path, normalize_sha256_hex,
    path_matches_dir_prefix, resolve_content_type, resolve_me_path, sanitize_filename, sha256_hex,
    split_parent_and_name, weak_etag_matches, DownloadUrlSigner, FsListCursor,
    SignedDownloadParams,
};
use crate::db_err::{
    build_blob_key, build_staging_key, clamp_limit, escape_like, i64_to_u64, map_db_err,
    map_storage_err, pg_error_code, u64_to_i64,
};
use crate::jobs_enqueue::{
    enqueue_job, BlobHardDeletePayload, DEFAULT_MAX_ATTEMPTS, JOB_BLOB_HARD_DELETE,
};
use crate::permissions::{
    anonymous_can_list_dir, anonymous_can_read_file, anonymous_can_traverse_dir,
    can_traverse_dir_for_ctx, effective_permission_for_ctx, AclService,
};
use crate::quota::{QuotaService, ReserveQuotaParams};
use api_types::{
    AppError, ChecksumSource, ContentDisposition, DeleteNodeResponse, DeletionReason,
    DeliveryMode, DownloadUrlRequest, DownloadUrlResponse, FsListResponse, FsNodeDto,
    NetworkZone, NodeId, NodeKind, NodeStatus, PageMeta, Permission, UserId,
};
use bytes::Bytes;
use cache::{CacheKey, SmallFileCache};
use chrono::{DateTime, Utc};
use sqlx::{PgPool, Postgres, Transaction};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use storage::ObjectStorage;
use uuid::Uuid;

const MAX_DOWNLOAD_TTL_SECS: u64 = 86_400;

/// Parameters for 1-step server-proxied file upload (`PUT /v1/fs/content`).
#[derive(Debug, Clone)]
pub struct PutContentRequest {
    pub path: String,
    pub content_type: Option<String>,
    pub overwrite: bool,
    pub data: Bytes,
    pub expected_sha256: Option<String>,
    pub ttl_seconds: Option<u64>,
    pub metadata: Option<serde_json::Value>,
}

/// Authorized active file node plus internal physical storage coordinates.
#[derive(Debug, Clone)]
pub struct ResolvedNode {
    pub dto: FsNodeDto,
    pub storage_bucket: String,
    pub object_key: String,
    pub storage_version_id: Option<String>,
    pub etag: String,
}

impl ResolvedNode {
    /// Builds the immutable cache key used by `SmallFileCache`.
    #[must_use]
    pub fn cache_key(&self) -> CacheKey {
        CacheKey::new(self.dto.id.as_uuid(), self.storage_version_id.clone())
    }
}

#[derive(sqlx::FromRow)]
pub(crate) struct FsNodeRow {
    pub id: Uuid,
    pub kind: String,
    pub path: String,
    pub parent_path: Option<String>,
    pub name: String,
    pub owner_user_id: Option<Uuid>,
    pub is_system: bool,
    pub storage_bucket: Option<String>,
    pub object_key: Option<String>,
    pub storage_version_id: Option<String>,
    pub content_type: Option<String>,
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
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}

impl FsNodeRow {
    pub(crate) fn into_dto(self) -> Result<FsNodeDto, AppError> {
        let kind = NodeKind::from_str(&self.kind)
            .map_err(|e| AppError::internal(format!("invalid node kind in db: {e}")))?;
        let status = NodeStatus::from_str(&self.status)
            .map_err(|e| AppError::internal(format!("invalid node status in db: {e}")))?;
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
        Ok(FsNodeDto {
            id: NodeId::from_uuid(self.id),
            kind,
            path: self.path,
            parent_path: self.parent_path,
            name: self.name,
            owner_user_id: self.owner_user_id.map(UserId::from_uuid),
            is_system: self.is_system,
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
            created_at: self.created_at,
            updated_at: self.updated_at,
            deleted_at: self.deleted_at,
        })
    }

    fn into_resolved_file(self) -> Result<ResolvedNode, AppError> {
        let etag = format_node_etag(self.id, self.version);
        let storage_bucket = self
            .storage_bucket
            .clone()
            .ok_or_else(|| AppError::internal("file node missing storage_bucket"))?;
        let object_key = self
            .object_key
            .clone()
            .ok_or_else(|| AppError::internal("file node missing object_key"))?;
        let storage_version_id = self.storage_version_id.clone();
        Ok(ResolvedNode {
            dto: self.into_dto()?,
            storage_bucket,
            object_key,
            storage_version_id,
            etag,
        })
    }
}

/// Ensures every directory along `dir_path` exists inside `tx`.
/// Returns `409 path_is_file` if any segment is already an active file node.
pub(crate) async fn ensure_dir_tree_tx(
    tx: &mut Transaction<'_, Postgres>,
    dir_path: &str,
    owner_user_id: Option<Uuid>,
) -> Result<(), AppError> {
    for anc in ancestor_paths(dir_path) {
        let existing_kind: Option<String> = sqlx::query_scalar(
            "SELECT kind FROM fs_nodes WHERE path = $1 AND status = 'active' FOR SHARE",
        )
        .bind(&anc)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| map_db_err(e, "check ancestor directory"))?;

        match existing_kind.as_deref() {
            Some("dir") => continue,
            Some("file") => {
                return Err(AppError::Conflict {
                    code: "path_is_file",
                    message: format!("path segment '{anc}' is an existing file, not a directory"),
                });
            }
            Some(other) => {
                return Err(AppError::internal(format!("unknown node kind '{other}'")));
            }
            None => {}
        }

        let (parent_path, name) = split_parent_and_name(&anc);
        let is_system = matches!(
            anc.as_str(),
            "/" | "/shared" | "/users" | "/public" | "/internal"
        );
        sqlx::query(
            r#"
            INSERT INTO fs_nodes (
                id, kind, path, parent_path, name, owner_user_id, is_system, status
            )
            VALUES ($1, 'dir', $2, $3, $4, $5, $6, 'active')
            ON CONFLICT (path) WHERE status = 'active' DO NOTHING
            "#,
        )
        .bind(Uuid::now_v7())
        .bind(&anc)
        .bind(parent_path.as_deref())
        .bind(&name)
        .bind(if is_system { None } else { owner_user_id })
        .bind(is_system)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_db_err(e, "auto-create parent directory"))?;
    }
    Ok(())
}

/// Retires an existing active file row (`active -> deleting`, `deletion_reason`),
/// releases its quota immediately, enqueues `blob.hard_delete`, and returns its cache key.
pub(crate) async fn retire_file_node_tx(
    tx: &mut Transaction<'_, Postgres>,
    quota: &QuotaService,
    node: &FsNodeRow,
    reason: DeletionReason,
    quota_reason: &str,
) -> Result<CacheKey, AppError> {
    sqlx::query(
        r#"
        UPDATE fs_nodes
        SET
            status = 'deleting',
            deletion_reason = $2,
            version = version + 1,
            updated_at = now()
        WHERE id = $1 AND status = 'active'
        "#,
    )
    .bind(node.id)
    .bind(reason.as_str())
    .execute(&mut **tx)
    .await
    .map_err(|e| map_db_err(e, "retire file node"))?;

    quota
        .release_node_usage(tx, node.owner_user_id, node.id, node.size_bytes, quota_reason)
        .await?;

    if let (Some(bucket), Some(object_key)) = (&node.storage_bucket, &node.object_key) {
        let payload = BlobHardDeletePayload {
            node_id: node.id,
            owner_user_id: node.owner_user_id,
            storage_bucket: bucket.clone(),
            object_key: object_key.clone(),
            storage_version_id: node.storage_version_id.clone(),
            size_bytes: node.size_bytes,
        };
        let key = format!("hard-delete:{}", node.id);
        enqueue_job(tx, JOB_BLOB_HARD_DELETE, &payload, Some(&key), DEFAULT_MAX_ATTEMPTS)
            .await
            .map_err(|e| map_db_err(e, "enqueue blob.hard_delete"))?;
    }

    Ok(CacheKey::new(node.id, node.storage_version_id.clone()))
}

/// Virtual filesystem service enforcing directory ACLs and `/me` resolution on every operation.
#[derive(Clone)]
pub struct FsService {
    pool: PgPool,
    storage: Arc<dyn ObjectStorage>,
    cache: Arc<dyn SmallFileCache>,
    acls: AclService,
    quota: QuotaService,
    signer: DownloadUrlSigner,
    storage_bucket: String,
    default_download_ttl: Duration,
    system_quota_bytes: i64,
    max_concurrent_pending_uploads: i32,
    proxy_upload_enabled: bool,
    proxy_upload_max_bytes: u64,
}

impl std::fmt::Debug for FsService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FsService")
            .field("storage_bucket", &self.storage_bucket)
            .field("proxy_upload_enabled", &self.proxy_upload_enabled)
            .field("proxy_upload_max_bytes", &self.proxy_upload_max_bytes)
            .finish()
    }
}

impl FsService {
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        pool: PgPool,
        storage: Arc<dyn ObjectStorage>,
        cache: Arc<dyn SmallFileCache>,
        acls: AclService,
        signer: DownloadUrlSigner,
        storage_bucket: String,
        default_download_ttl: Duration,
        system_quota_bytes: i64,
        max_concurrent_pending_uploads: i32,
        proxy_upload_enabled: bool,
        proxy_upload_max_bytes: u64,
    ) -> Self {
        Self {
            pool,
            storage,
            cache,
            acls,
            quota: QuotaService::new(),
            signer,
            storage_bucket,
            default_download_ttl,
            system_quota_bytes,
            max_concurrent_pending_uploads,
            proxy_upload_enabled,
            proxy_upload_max_bytes,
        }
    }

    /// Normalizes `raw_path` and resolves `/me` / `/me/...` to `/users/{handle}[/...]`.
    /// Rejects `/me` and `/me/...` with `401 Unauthorized` for anonymous callers.
    pub fn resolve_path(ctx: &AuthContext, raw_path: &str) -> Result<String, AppError> {
        let norm = normalize_fs_path(raw_path).map_err(|e| AppError::bad_request(e.to_string()))?;
        if norm == "/me" || norm.starts_with("/me/") {
            let principal = ctx.require_authenticated()?;
            return Ok(resolve_me_path(&norm, principal.user_handle));
        }
        match ctx.user_handle() {
            Some(handle) => Ok(resolve_me_path(&norm, handle)),
            None => Ok(norm),
        }
    }

    /// Lists entries inside a directory, hiding unreadable siblings while preserving
    /// navigation along ancestor branches that lead to readable descendants.
    /// Anonymous callers on `External` always get `401`; on `Internal` they may list
    /// `/` (revealing only `/internal`) and `/internal` subtrees (excluding expired files).
    pub async fn list(
        &self,
        ctx: &AuthContext,
        raw_path: &str,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> Result<FsListResponse, AppError> {
        let path = Self::resolve_path(ctx, raw_path)?;
        let limit = clamp_limit(limit);

        let (anon_zone, rules, effective_permission) = match ctx {
            AuthContext::Anonymous { zone } => {
                if !anonymous_can_traverse_dir(*zone, &path) {
                    return Err(AppError::unauthorized("authentication required"));
                }
                let eff = if anonymous_can_list_dir(*zone, &path) {
                    Permission::Read
                } else {
                    Permission::None
                };
                (Some(*zone), Vec::new(), eff)
            }
            _ => {
                let principal = ctx.require_authenticated()?;
                let rules = self
                    .acls
                    .load_rules_for_principal(principal.role, principal.user_id)
                    .await?;
                let effective_permission = effective_permission_for_ctx(ctx, &path, &rules);
                if !can_traverse_dir_for_ctx(ctx, &path, &rules) {
                    return Err(AppError::Forbidden {
                        code: "permission_denied",
                        message: format!("read access denied for '{path}'"),
                    });
                }
                (None, rules, effective_permission)
            }
        };

        let target_kind: Option<String> = sqlx::query_scalar(
            "SELECT kind FROM fs_nodes WHERE path = $1 AND status = 'active'",
        )
        .bind(&path)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "stat directory for list"))?;

        match target_kind.as_deref() {
            None => return Err(AppError::not_found(format!("directory '{path}' not found"))),
            Some("file") => {
                return Err(AppError::BadRequest {
                    code: "not_a_directory",
                    message: format!("'{path}' is a file, not a directory"),
                });
            }
            Some(_) => {}
        }

        let mut last_cursor = match cursor.filter(|s| !s.is_empty()) {
            Some(tok) => Some(
                FsListCursor::decode(tok)
                    .map_err(|e| AppError::bad_request(format!("invalid cursor: {e}")))?,
            ),
            None => None,
        };

        let is_anonymous = anon_zone.is_some();
        let target_count = (limit as usize) + 1;
        let batch_size = i64::from(limit).clamp(50, 200);
        let mut visible: Vec<FsNodeDto> = Vec::with_capacity(target_count);

        loop {
            let rows: Vec<FsNodeRow> = sqlx::query_as(
                r#"
                SELECT
                    id, kind, path, parent_path, name, owner_user_id, is_system,
                    storage_bucket, object_key, storage_version_id, content_type,
                    size_bytes, etag, checksum_sha256, checksum_verified, checksum_source,
                    metadata, status, deletion_reason, version, expires_at,
                    created_at, updated_at, deleted_at
                FROM fs_nodes
                WHERE parent_path = $1
                  AND status = 'active'
                  AND (NOT $5::bool OR expires_at IS NULL OR expires_at > now())
                  AND ($2::text IS NULL OR (kind, name) > ($2, $3))
                ORDER BY kind ASC, name ASC
                LIMIT $4
                "#,
            )
            .bind(&path)
            .bind(last_cursor.as_ref().map(|c| c.kind.as_str()))
            .bind(last_cursor.as_ref().map(|c| c.name.as_str()))
            .bind(batch_size)
            .bind(is_anonymous)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_db_err(e, "list directory entries"))?;

            let fetched_len = rows.len();
            if fetched_len == 0 {
                break;
            }

            for row in rows {
                last_cursor = Some(FsListCursor::new(row.kind.clone(), row.name.clone()));
                let allowed = match anon_zone {
                    Some(zone) => {
                        if path == "/" {
                            row.kind == "dir"
                                && row.path == "/internal"
                                && anonymous_can_traverse_dir(zone, &row.path)
                        } else {
                            anonymous_can_list_dir(zone, &path)
                        }
                    }
                    None => {
                        if row.kind == "dir" {
                            can_traverse_dir_for_ctx(ctx, &row.path, &rules)
                        } else {
                            effective_permission_for_ctx(ctx, &row.path, &rules).can_read()
                        }
                    }
                };
                if allowed {
                    let dto = if is_anonymous {
                        sanitize_node_for_anonymous(row.into_dto()?)
                    } else {
                        row.into_dto()?
                    };
                    visible.push(dto);
                    if visible.len() >= target_count {
                        break;
                    }
                }
            }

            if visible.len() >= target_count || (fetched_len as i64) < batch_size {
                break;
            }
        }

        let has_more = visible.len() > limit as usize;
        visible.truncate(limit as usize);
        let next_cursor = if has_more {
            visible
                .last()
                .map(|n| FsListCursor::new(n.kind.as_str(), n.name.clone()).encode())
                .transpose()
                .map_err(|e| AppError::internal(e.to_string()))?
        } else {
            None
        };

        Ok(FsListResponse {
            path,
            effective_permission,
            data: visible,
            page: PageMeta {
                next_cursor,
                has_more,
                limit,
            },
        })
    }

    /// Returns metadata and strong ETag for a file or directory node.
    /// Anonymous callers are restricted strictly by listener zone (file-only under `/public/...`,
    /// dirs and files under `/internal` on `Internal`, `401` elsewhere, `404` for missing/expired).
    pub async fn stat(
        &self,
        ctx: &AuthContext,
        raw_path: &str,
    ) -> Result<(FsNodeDto, String), AppError> {
        let path = Self::resolve_path(ctx, raw_path)?;

        if let AuthContext::Anonymous { zone } = ctx {
            return self.stat_anonymous(*zone, &path).await;
        }

        let principal = ctx.require_authenticated()?;
        let rules = self
            .acls
            .load_rules_for_principal(principal.role, principal.user_id)
            .await?;

        let row: FsNodeRow = sqlx::query_as(
            r#"
            SELECT
                id, kind, path, parent_path, name, owner_user_id, is_system,
                storage_bucket, object_key, storage_version_id, content_type,
                size_bytes, etag, checksum_sha256, checksum_verified, checksum_source,
                metadata, status, deletion_reason, version, expires_at,
                created_at, updated_at, deleted_at
            FROM fs_nodes
            WHERE path = $1 AND status = 'active'
            "#,
        )
        .bind(&path)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "stat node"))?
        .ok_or_else(|| {
            if !can_traverse_dir_for_ctx(ctx, &path, &rules) {
                AppError::Forbidden {
                    code: "permission_denied",
                    message: format!("access denied for '{path}'"),
                }
            } else {
                AppError::not_found(format!("path '{path}' not found"))
            }
        })?;

        let allowed = if row.kind == "dir" {
            can_traverse_dir_for_ctx(ctx, &path, &rules)
        } else {
            effective_permission_for_ctx(ctx, &path, &rules).can_read()
        };
        if !allowed {
            return Err(AppError::Forbidden {
                code: "permission_denied",
                message: format!("access denied for '{path}'"),
            });
        }

        let etag = format_node_etag(row.id, row.version);
        Ok((row.into_dto()?, etag))
    }

    async fn stat_anonymous(
        &self,
        zone: NetworkZone,
        path: &str,
    ) -> Result<(FsNodeDto, String), AppError> {
        let can_list_here = anonymous_can_list_dir(zone, path);
        let can_read_file_here = anonymous_can_read_file(zone, path);

        if !can_list_here && !can_read_file_here {
            return Err(AppError::unauthorized("authentication required"));
        }

        let file_only = !can_list_here;
        let row: FsNodeRow = sqlx::query_as(
            r#"
            SELECT
                id, kind, path, parent_path, name, owner_user_id, is_system,
                storage_bucket, object_key, storage_version_id, content_type,
                size_bytes, etag, checksum_sha256, checksum_verified, checksum_source,
                metadata, status, deletion_reason, version, expires_at,
                created_at, updated_at, deleted_at
            FROM fs_nodes
            WHERE path = $1
              AND status = 'active'
              AND (NOT $2::bool OR kind = 'file')
              AND (expires_at IS NULL OR expires_at > now())
            "#,
        )
        .bind(path)
        .bind(file_only)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "stat node (anonymous)"))?
        .ok_or_else(|| AppError::not_found(format!("path '{path}' not found")))?;

        let etag = format_node_etag(row.id, row.version);
        Ok((sanitize_node_for_anonymous(row.into_dto()?), etag))
    }

    /// Conditional stat helper returning `Ok(None)` when `If-None-Match` matches (`304`).
    pub async fn stat_if_none_match(
        &self,
        ctx: &AuthContext,
        raw_path: &str,
        if_none_match: Option<&str>,
    ) -> Result<Option<(FsNodeDto, String)>, AppError> {
        let (dto, etag) = self.stat(ctx, raw_path).await?;
        if let Some(raw_inm) = if_none_match {
            if weak_etag_matches(raw_inm, &etag) {
                return Ok(None);
            }
        }
        Ok(Some((dto, etag)))
    }

    /// Creates a directory (and any missing parent directories) idempotently.
    pub async fn mkdir(&self, ctx: &AuthContext, raw_path: &str) -> Result<FsNodeDto, AppError> {
        let principal = ctx.require_authenticated()?;
        let path = Self::resolve_path(ctx, raw_path)?;
        if path == "/" {
            return Err(AppError::bad_request("cannot mkdir root '/'"));
        }
        let rules = self
            .acls
            .load_rules_for_principal(principal.role, principal.user_id)
            .await?;

        if !effective_permission_for_ctx(ctx, &path, &rules).can_write() {
            return Err(AppError::Forbidden {
                code: "permission_denied",
                message: format!("write access denied for '{path}'"),
            });
        }

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_db_err(e, "begin mkdir tx"))?;

        ensure_dir_tree_tx(&mut tx, &path, Some(principal.user_id)).await?;

        let row: FsNodeRow = sqlx::query_as(
            r#"
            SELECT
                id, kind, path, parent_path, name, owner_user_id, is_system,
                storage_bucket, object_key, storage_version_id, content_type,
                size_bytes, etag, checksum_sha256, checksum_verified, checksum_source,
                metadata, status, deletion_reason, version, expires_at,
                created_at, updated_at, deleted_at
            FROM fs_nodes
            WHERE path = $1 AND status = 'active'
            "#,
        )
        .bind(&path)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err(e, "fetch created directory"))?;

        tx.commit()
            .await
            .map_err(|e| map_db_err(e, "commit mkdir tx"))?;
        row.into_dto()
    }

    /// Moves or renames a file or directory strictly inside PostgreSQL (zero object-storage copy).
    pub async fn move_node(
        &self,
        ctx: &AuthContext,
        from_raw: &str,
        to_raw: &str,
        overwrite: bool,
    ) -> Result<FsNodeDto, AppError> {
        let principal = ctx.require_authenticated()?;
        let from_path = Self::resolve_path(ctx, from_raw)?;
        let to_path = Self::resolve_path(ctx, to_raw)?;

        if from_path == "/" || to_path == "/" {
            return Err(AppError::Forbidden {
                code: "system_path_protected",
                message: "root directory '/' cannot be moved or overwritten".to_owned(),
            });
        }

        let rules = self
            .acls
            .load_rules_for_principal(principal.role, principal.user_id)
            .await?;

        let (from_parent, _) = split_parent_and_name(&from_path);
        let (to_parent, to_name) = split_parent_and_name(&to_path);

        // Require write on source node/parent and destination node/parent.
        let can_write_from = effective_permission_for_ctx(ctx, &from_path, &rules).can_write()
            && from_parent
                .as_deref()
                .is_none_or(|p| effective_permission_for_ctx(ctx, p, &rules).can_write());
        if !can_write_from {
            return Err(AppError::Forbidden {
                code: "permission_denied",
                message: format!("write access denied on source '{from_path}'"),
            });
        }
        let can_write_to = effective_permission_for_ctx(ctx, &to_path, &rules).can_write()
            && to_parent
                .as_deref()
                .is_none_or(|p| effective_permission_for_ctx(ctx, p, &rules).can_write());
        if !can_write_to {
            return Err(AppError::Forbidden {
                code: "permission_denied",
                message: format!("write access denied on destination '{to_path}'"),
            });
        }

        if from_path == to_path {
            let (dto, _) = self.stat(ctx, &from_path).await?;
            return Ok(dto);
        }

        if is_strict_ancestor(&from_path, &to_path) || path_matches_dir_prefix(&to_path, &from_path)
        {
            return Err(AppError::BadRequest {
                code: "invalid_move_target",
                message: "cannot move a directory into itself or one of its descendants".to_owned(),
            });
        }

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_db_err(e, "begin move tx"))?;

        let src: FsNodeRow = sqlx::query_as(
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
        .bind(&from_path)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err(e, "lock source node for move"))?
            .ok_or_else(|| AppError::not_found(format!("source path '{from_path}' not found")))?;

        if src.is_system {
            return Err(AppError::Forbidden {
                code: "system_path_protected",
                message: format!("system directory '{from_path}' cannot be moved"),
            });
        }

        // If moving a dir, make sure no descendant is protected as is_system.
        if src.kind == "dir" {
            let like_pat = format!("{}/%", escape_like(&from_path));
            let has_sys_child: bool = sqlx::query_scalar(
                r#"
                SELECT EXISTS(
                    SELECT 1 FROM fs_nodes
                    WHERE status = 'active'
                      AND is_system = true
                      AND path LIKE $1 ESCAPE '\'
                )
                "#,
            )
            .bind(&like_pat)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_db_err(e, "check system descendants before move"))?;
            if has_sys_child {
                return Err(AppError::Forbidden {
                    code: "system_path_protected",
                    message: "cannot move a directory containing system directories".to_owned(),
                });
            }
        }

        if let Some(ref dest_parent) = to_parent {
            ensure_dir_tree_tx(&mut tx, dest_parent, Some(principal.user_id)).await?;
        }

        let mut cache_to_evict = None;
        let existing_dest: Option<FsNodeRow> = sqlx::query_as(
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
        .bind(&to_path)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err(e, "lock destination node for move"))?;

        if let Some(dest) = existing_dest {
            if src.kind == "dir" || dest.kind == "dir" || !overwrite {
                return Err(AppError::Conflict {
                    code: "path_conflict",
                    message: format!("destination '{to_path}' already exists"),
                });
            }
            if dest.is_system {
                return Err(AppError::Forbidden {
                    code: "system_path_protected",
                    message: format!("system path '{to_path}' cannot be overwritten"),
                });
            }
            cache_to_evict = Some(
                retire_file_node_tx(
                    &mut tx,
                    &self.quota,
                    &dest,
                    DeletionReason::Overwritten,
                    "node_overwritten",
                )
                .await?,
            );
        }

        let moved: FsNodeRow = sqlx::query_as(
            r#"
            UPDATE fs_nodes
            SET
                path = $2,
                parent_path = $3,
                name = $4,
                version = version + 1,
                updated_at = now()
            WHERE id = $1
            RETURNING
                id, kind, path, parent_path, name, owner_user_id, is_system,
                storage_bucket, object_key, storage_version_id, content_type,
                size_bytes, etag, checksum_sha256, checksum_verified, checksum_source,
                metadata, status, deletion_reason, version, expires_at,
                created_at, updated_at, deleted_at
            "#,
        )
            .bind(src.id)
            .bind(&to_path)
            .bind(to_parent.as_deref())
            .bind(&to_name)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_db_err(e, "move fs_node"))?;

        if src.kind == "dir" {
            let like_pat = format!("{}/%", escape_like(&from_path));
            sqlx::query(
                r#"
                UPDATE fs_nodes
                SET
                    path = $2 || substr(path, char_length($1) + 1),
                    parent_path = $2 || substr(parent_path, char_length($1) + 1),
                    version = version + 1,
                    updated_at = now()
                WHERE status = 'active'
                  AND path LIKE $3 ESCAPE '\'
                "#,
            )
            .bind(&from_path)
            .bind(&to_path)
            .bind(&like_pat)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err(e, "rewrite descendant paths on move"))?;
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err(e, "commit move tx"))?;

        if let Some(key) = cache_to_evict {
            self.cache.remove(&key).await;
        }

        moved.into_dto()
    }

    /// Deletes a file or directory. Non-empty directories require `recursive = true`.
    /// Rejects `is_system = true` nodes and descendants with `403 system_path_protected`.
    pub async fn delete(
        &self,
        ctx: &AuthContext,
        raw_path: &str,
        recursive: bool,
    ) -> Result<DeleteNodeResponse, AppError> {
        let principal = ctx.require_authenticated()?;
        let path = Self::resolve_path(ctx, raw_path)?;
        if path == "/" {
            return Err(AppError::Forbidden {
                code: "system_path_protected",
                message: "root directory '/' cannot be deleted".to_owned(),
            });
        }

        let rules = self
            .acls
            .load_rules_for_principal(principal.role, principal.user_id)
            .await?;
        if !effective_permission_for_ctx(ctx, &path, &rules).can_write() {
            return Err(AppError::Forbidden {
                code: "permission_denied",
                message: format!("write access denied for '{path}'"),
            });
        }

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_db_err(e, "begin delete tx"))?;

        let node: FsNodeRow = sqlx::query_as(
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
        .bind(&path)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err(e, "lock node for delete"))?
            .ok_or_else(|| AppError::not_found(format!("path '{path}' not found")))?;

        if node.is_system {
            return Err(AppError::Forbidden {
                code: "system_path_protected",
                message: format!("system directory '{path}' cannot be deleted"),
            });
        }

        let mut cache_keys_to_evict = Vec::new();
        let mut deleted_nodes = 0u64;
        let mut deleted_files = 0u64;
        let final_status;

        if node.kind == "file" {
            let ck = retire_file_node_tx(
                &mut tx,
                &self.quota,
                &node,
                DeletionReason::UserDeleted,
                "user_deleted",
            )
            .await?;
            cache_keys_to_evict.push(ck);
            deleted_nodes = 1;
            deleted_files = 1;
            final_status = NodeStatus::Deleting;
        } else {
            let like_pat = format!("{}/%", escape_like(&path));
            let descendants: Vec<FsNodeRow> = sqlx::query_as(
                r#"
                SELECT
                    id, kind, path, parent_path, name, owner_user_id, is_system,
                    storage_bucket, object_key, storage_version_id, content_type,
                    size_bytes, etag, checksum_sha256, checksum_verified, checksum_source,
                    metadata, status, deletion_reason, version, expires_at,
                    created_at, updated_at, deleted_at
                FROM fs_nodes
                WHERE status = 'active' AND path LIKE $1 ESCAPE '\'
                FOR UPDATE
                "#,
            )
                .bind(&like_pat)
                .fetch_all(&mut *tx)
                .await
                .map_err(|e| map_db_err(e, "lock directory descendants for delete"))?;

            if !descendants.is_empty() && !recursive {
                return Err(AppError::Conflict {
                    code: "directory_not_empty",
                    message: format!(
                        "directory '{path}' is not empty; pass recursive=true to delete it"
                    ),
                });
            }

            if descendants.iter().any(|d| d.is_system) {
                return Err(AppError::Forbidden {
                    code: "system_path_protected",
                    message: "cannot delete a directory containing system directories".to_owned(),
                });
            }

            let mut dir_ids = vec![node.id];
            for desc in &descendants {
                if desc.kind == "file" {
                    let ck = retire_file_node_tx(
                        &mut tx,
                        &self.quota,
                        desc,
                        DeletionReason::UserDeleted,
                        "user_deleted",
                    )
                    .await?;
                    cache_keys_to_evict.push(ck);
                    deleted_files += 1;
                } else {
                    dir_ids.push(desc.id);
                }
                deleted_nodes += 1;
            }
            deleted_nodes += 1;

            sqlx::query(
                r#"
                UPDATE fs_nodes
                SET
                    status = 'deleted',
                    deletion_reason = $2,
                    deleted_at = now(),
                    version = version + 1,
                    updated_at = now()
                WHERE id = ANY($1)
                "#,
            )
            .bind(&dir_ids)
            .bind(DeletionReason::UserDeleted.as_str())
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err(e, "mark deleted directories"))?;

            final_status = if deleted_files > 0 {
                NodeStatus::Deleting
            } else {
                NodeStatus::Deleted
            };
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err(e, "commit delete tx"))?;

        for ck in cache_keys_to_evict {
            self.cache.remove(&ck).await;
        }

        Ok(DeleteNodeResponse {
            path,
            deleted_nodes,
            deleted_files,
            status: final_status,
        })
    }

    /// 1-step server-proxied file upload (`<= PROXY_UPLOAD_MAX_BYTES`) with inline SHA-256
    /// verification, automatic parent mkdir, and atomic overwrite support.
    pub async fn put_content(
        &self,
        ctx: &AuthContext,
        req: PutContentRequest,
    ) -> Result<(FsNodeDto, bool), AppError> {
        let principal = ctx.require_authenticated()?;
        if !self.proxy_upload_enabled {
            return Err(AppError::Forbidden {
                code: "proxy_upload_disabled",
                message: "direct proxy uploads are disabled on this server".to_owned(),
            });
        }

        let target_path = Self::resolve_path(ctx, &req.path)?;
        if target_path == "/" {
            return Err(AppError::Conflict {
                code: "path_is_directory",
                message: "cannot write file content to root '/'".to_owned(),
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

        let size_u64 = u64::try_from(req.data.len()).unwrap_or(u64::MAX);
        if size_u64 > self.proxy_upload_max_bytes {
            return Err(AppError::payload_too_large(format!(
                "upload exceeds proxy limit of {} bytes; use POST /v1/fs/uploads",
                self.proxy_upload_max_bytes
            )));
        }
        let size_i64 = u64_to_i64(size_u64, "size_bytes")?;

        let content_type = resolve_content_type(&target_path, req.content_type.as_deref())
            .ok_or_else(|| AppError::bad_request("invalid content_type"))?;

        let computed_sha = sha256_hex(&req.data);
        if let Some(ref raw_sha) = req.expected_sha256 {
            let expected = normalize_sha256_hex(raw_sha)
                .ok_or_else(|| AppError::bad_request("checksum_sha256 must be 64 hex characters"))?;
            if !constant_time_eq(computed_sha.as_bytes(), expected.as_bytes()) {
                return Err(AppError::UnprocessableEntity {
                    code: "checksum_mismatch",
                    message: "uploaded payload SHA-256 does not match expected checksum".to_owned(),
                });
            }
        }

        let metadata = match req.metadata {
            None => serde_json::json!({}),
            Some(v) if v.is_object() => v,
            Some(_) => return Err(AppError::bad_request("metadata must be a JSON object")),
        };

        let now = Utc::now();
        let file_expires_at = compute_expires_at(now, req.ttl_seconds)?;
        let upload_id = Uuid::now_v7();
        let node_id = Uuid::now_v7();
        let staging_key = build_staging_key(upload_id);
        let object_key = build_blob_key(node_id, now);
        let ttl_i64 = req
            .ttl_seconds
            .map(|t| u64_to_i64(t, "ttl_seconds"))
            .transpose()?;

        // TX1: preflight path check + reserve quota + insert completing upload_session.
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_db_err(e, "begin put_content reserve tx"))?;

        let existing_kind: Option<String> = sqlx::query_scalar(
            "SELECT kind FROM fs_nodes WHERE path = $1 AND status = 'active'",
        )
        .bind(&target_path)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err(e, "check existing target path"))?;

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
                    reason: "proxy_upload_reserve",
                },
            )
            .await?;

        sqlx::query(
            r#"
            INSERT INTO upload_sessions (
                id, user_id, node_id, target_path, overwrite, storage_bucket,
                staging_key, object_key, declared_content_type, declared_size_bytes,
                declared_checksum_sha256, ttl_seconds, metadata, status,
                expires_at, completing_lease_until
            )
            VALUES (
                $1, $2, NULL, $3, $4, $5,
                $6, $7, $8, $9,
                $10, $11, $12, 'completing',
                now() + interval '5 minutes', now() + interval '5 minutes'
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
        .bind(&computed_sha)
        .bind(ttl_i64)
        .bind(&metadata)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err(e, "insert proxy upload session"))?;

        tx.commit()
            .await
            .map_err(|e| map_db_err(e, "commit put_content reserve tx"))?;

        // Write immutable blob outside DB TX.
        let put_meta = match self
            .storage
            .put_bytes(&self.storage_bucket, &object_key, &content_type, req.data)
            .await
        {
            Ok(meta) => meta,
            Err(err) => {
                self.abort_proxy_reservation(
                    principal.user_id,
                    upload_id,
                    size_i64,
                    "proxy_put_failed",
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
                .stat(&self.storage_bucket, &object_key, None)
                .await
            {
                Ok(stat_meta) => (
                    stat_meta.version_id.or(put_meta.version_id),
                    stat_meta.etag.or(put_meta.etag),
                ),
                Err(_) => (put_meta.version_id, put_meta.etag),
            }
        };

        // Final TX: guard lease, auto-mkdir parents, atomic overwrite, insert node, commit quota.
        let mut tx = match self.pool.begin().await {
            Ok(tx) => tx,
            Err(err) => {
                let _ = self
                    .storage
                    .hard_delete_all_versions(&self.storage_bucket, &object_key)
                    .await;
                self.abort_proxy_reservation(
                    principal.user_id,
                    upload_id,
                    size_i64,
                    "proxy_tx_failed",
                )
                .await;
                return Err(map_db_err(err, "begin put_content finalize tx"));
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
                .hard_delete_all_versions(&self.storage_bucket, &object_key)
                .await;
            return Err(AppError::Conflict {
                code: "upload_lease_lost",
                message: "upload session lease expired before commit".to_owned(),
            });
        }

        let (parent_path, name) = split_parent_and_name(&target_path);
        if let Some(ref parent) = parent_path {
            if let Err(err) = ensure_dir_tree_tx(&mut tx, parent, Some(principal.user_id)).await {
                let _ = tx.rollback().await;
                let _ = self
                    .storage
                    .hard_delete_all_versions(&self.storage_bucket, &object_key)
                    .await;
                self.abort_proxy_reservation(
                    principal.user_id,
                    upload_id,
                    size_i64,
                    "parent_is_file",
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
            .bind(&target_path)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_db_err(e, "lock target path for put_content"))?;

        let mut old_cache_key = None;
        let overwritten = if let Some(existing) = existing_node {
            if existing.kind == "dir" {
                let _ = tx.rollback().await;
                let _ = self
                    .storage
                    .hard_delete_all_versions(&self.storage_bucket, &object_key)
                    .await;
                self.abort_proxy_reservation(
                    principal.user_id,
                    upload_id,
                    size_i64,
                    "target_is_dir",
                )
                .await;
                return Err(AppError::Conflict {
                    code: "path_is_directory",
                    message: format!("'{target_path}' is an existing directory"),
                });
            }
            if !req.overwrite {
                let _ = tx.rollback().await;
                let _ = self
                    .storage
                    .hard_delete_all_versions(&self.storage_bucket, &object_key)
                    .await;
                self.abort_proxy_reservation(
                    principal.user_id,
                    upload_id,
                    size_i64,
                    "path_conflict",
                )
                .await;
                return Err(AppError::Conflict {
                    code: "path_conflict",
                    message: format!("a file already exists at '{target_path}'"),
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

        let row: FsNodeRow = sqlx::query_as(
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
                $10, $11, $12, true, 'verified_proxy',
                $13, 'active', 1, $14
            )
            RETURNING
                id, kind, path, parent_path, name, owner_user_id, is_system,
                storage_bucket, object_key, storage_version_id, content_type,
                size_bytes, etag, checksum_sha256, checksum_verified, checksum_source,
                metadata, status, deletion_reason, version, expires_at,
                created_at, updated_at, deleted_at
            "#,
        )
            .bind(node_id)
            .bind(&target_path)
            .bind(parent_path.as_deref())
            .bind(&name)
            .bind(principal.user_id)
            .bind(&self.storage_bucket)
            .bind(&object_key)
            .bind(&version_id)
            .bind(&content_type)
            .bind(size_i64)
            .bind(&etag)
            .bind(&computed_sha)
            .bind(&metadata)
            .bind(file_expires_at)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| {
                if pg_error_code(&e).as_deref() == Some("23505") {
                    AppError::Conflict {
                        code: "path_conflict",
                        message: format!("concurrent write conflicted at '{target_path}'"),
                    }
                } else {
                    map_db_err(e, "insert fs_node for put_content")
                }
            })?;

        sqlx::query("UPDATE upload_sessions SET node_id = $2 WHERE id = $1")
            .bind(upload_id)
            .bind(node_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err(e, "link upload_session node_id"))?;

        self.quota
            .commit(&mut tx, principal.user_id, node_id, upload_id, size_i64)
            .await?;

        if let Err(err) = tx.commit().await {
            let _ = self
                .storage
                .hard_delete_all_versions(&self.storage_bucket, &object_key)
                .await;
            return Err(map_db_err(err, "commit put_content finalize tx"));
        }

        if let Some(old_key) = old_cache_key {
            self.cache.remove(&old_key).await;
        }

        Ok((row.into_dto()?, overwritten))
    }

    /// Generates an isolated cached download URL (`<= cache_max_object_bytes`) rooted at
    /// `download_base_url`, or a direct presigned GET URL (`> cache_max_object_bytes`).
    pub async fn create_download_url(
        &self,
        ctx: &AuthContext,
        req: DownloadUrlRequest,
        download_base_url: &str,
    ) -> Result<DownloadUrlResponse, AppError> {
        let resolved = self.resolve_download_by_path(ctx, &req.path).await?;
        let ttl = clamp_download_ttl(req.ttl_seconds, self.default_download_ttl);
        let requested_disp = req.disposition.unwrap_or(ContentDisposition::Attachment);
        let disp = effective_disposition(
            requested_disp,
            resolved
                .dto
                .content_type
                .as_deref()
                .unwrap_or("application/octet-stream"),
            false,
        );
        let filename = sanitize_filename(req.filename.as_deref().unwrap_or(&resolved.dto.name));

        if resolved.dto.size_bytes <= self.cache.max_object_bytes() as u64 {
            let ttl_chrono = chrono::Duration::try_seconds(
                i64::try_from(ttl.as_secs()).unwrap_or(MAX_DOWNLOAD_TTL_SECS as i64),
            )
            .ok_or_else(|| AppError::internal("download TTL exceeds chrono range"))?;
            let expires_at = Utc::now() + ttl_chrono;
            let params = SignedDownloadParams {
                node_id: resolved.dto.id.as_uuid(),
                version_id: resolved.storage_version_id.clone(),
                exp: expires_at.timestamp(),
                disp,
                filename,
            };
            let base = download_base_url.trim_end_matches('/');
            let url = self.signer.build_download_url(base, &params);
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

    /// AuthZ-before-cache gate for `GET /v1/fs/content` and `POST /v1/fs/download-url`.
    pub async fn resolve_download_by_path(
        &self,
        ctx: &AuthContext,
        raw_path: &str,
    ) -> Result<ResolvedNode, AppError> {
        let path = Self::resolve_path(ctx, raw_path)?;

        if let AuthContext::Anonymous { zone } = ctx {
            if !anonymous_can_read_file(*zone, &path) {
                return Err(AppError::unauthorized("authentication required"));
            }
            let row: FsNodeRow = sqlx::query_as(
                r#"
                SELECT
                    id, kind, path, parent_path, name, owner_user_id, is_system,
                    storage_bucket, object_key, storage_version_id, content_type,
                    size_bytes, etag, checksum_sha256, checksum_verified, checksum_source,
                    metadata, status, deletion_reason, version, expires_at,
                    created_at, updated_at, deleted_at
                FROM fs_nodes
                WHERE path = $1 AND status = 'active'
                "#,
            )
            .bind(&path)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| map_db_err(e, "resolve file node by path (anonymous)"))?
            .ok_or_else(|| AppError::not_found(format!("file '{path}' not found")))?;

            if row.kind != "file" {
                return Err(AppError::not_found(format!("file '{path}' not found")));
            }
            let mut resolved = row.into_resolved_file()?;
            ensure_active_and_unexpired(&resolved)?;
            resolved.dto = sanitize_node_for_anonymous(resolved.dto);
            return Ok(resolved);
        }

        let principal = ctx.require_authenticated()?;
        let rules = self
            .acls
            .load_rules_for_principal(principal.role, principal.user_id)
            .await?;
        if !effective_permission_for_ctx(ctx, &path, &rules).can_read() {
            return Err(AppError::Forbidden {
                code: "permission_denied",
                message: format!("read access denied for '{path}'"),
            });
        }

        let row: FsNodeRow = sqlx::query_as(
            r#"
            SELECT
                id, kind, path, parent_path, name, owner_user_id, is_system,
                storage_bucket, object_key, storage_version_id, content_type,
                size_bytes, etag, checksum_sha256, checksum_verified, checksum_source,
                metadata, status, deletion_reason, version, expires_at,
                created_at, updated_at, deleted_at
            FROM fs_nodes
            WHERE path = $1 AND status = 'active'
            "#,
        )
        .bind(&path)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "resolve file node by path"))?
            .ok_or_else(|| AppError::not_found(format!("file '{path}' not found")))?;

        if row.kind != "file" {
            return Err(AppError::BadRequest {
                code: "not_a_file",
                message: format!("'{path}' is a directory, not a file"),
            });
        }
        let resolved = row.into_resolved_file()?;
        ensure_active_and_unexpired(&resolved)?;
        Ok(resolved)
    }

    /// DB readiness gate for the isolated download listener (`:8081/c/{node_id}`)
    /// after constant-time HMAC signature verification has succeeded.
    pub async fn resolve_download_by_signed_id(
        &self,
        node_id: Uuid,
    ) -> Result<ResolvedNode, AppError> {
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
        .map_err(|e| map_db_err(e, "resolve signed download node"))?
            .ok_or_else(|| AppError::not_found("file not found"))?;

        if row.kind != "file" {
            return Err(AppError::not_found("file not found"));
        }
        let resolved = row.into_resolved_file()?;
        ensure_active_and_unexpired(&resolved)?;
        Ok(resolved)
    }

    /// Generates a direct object-storage Presigned GET URL with safe `Content-Disposition`.
    pub async fn presign_direct_download(
        &self,
        resolved: &ResolvedNode,
        disp: ContentDisposition,
        filename: &str,
        ttl: Duration,
    ) -> Result<DownloadUrlResponse, AppError> {
        let ct = resolved
            .dto
            .content_type
            .as_deref()
            .unwrap_or("application/octet-stream");
        let safe_disp = effective_disposition(disp, ct, false);
        let header_val = build_content_disposition(safe_disp, filename);
        let presigned = self
            .storage
            .presign_get(
                &resolved.storage_bucket,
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

    async fn abort_proxy_reservation(
        &self,
        user_id: Uuid,
        upload_id: Uuid,
        size_bytes: i64,
        quota_reason: &str,
    ) {
        let Ok(mut tx) = self.pool.begin().await else {
            return;
        };
        let _ = sqlx::query(
            r#"
            UPDATE upload_sessions
            SET status = 'aborted', completing_lease_until = NULL, updated_at = now()
            WHERE id = $1 AND status IN ('pending', 'completing')
            "#,
        )
        .bind(upload_id)
        .execute(&mut *tx)
        .await;
        let _ = self
            .quota
            .release_reservation(&mut tx, user_id, upload_id, size_bytes, quota_reason)
            .await;
        let _ = tx.commit().await;
    }
}

fn sanitize_node_for_anonymous(mut dto: FsNodeDto) -> FsNodeDto {
    dto.owner_user_id = None;
    dto.metadata = serde_json::json!({});
    dto
}

fn ensure_active_and_unexpired(resolved: &ResolvedNode) -> Result<(), AppError> {
    if resolved.dto.status != NodeStatus::Active {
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

pub(crate) fn compute_expires_at(
    now: DateTime<Utc>,
    ttl_seconds: Option<u64>,
) -> Result<Option<DateTime<Utc>>, AppError> {
    let Some(ttl_secs) = ttl_seconds else {
        return Ok(None);
    };
    if ttl_secs == 0 {
        return Err(AppError::bad_request("ttl_seconds must be > 0"));
    }
    let delta = chrono::Duration::try_seconds(u64_to_i64(ttl_secs, "ttl_seconds")?)
        .ok_or_else(|| AppError::bad_request("ttl_seconds exceeds supported range"))?;
    Ok(Some(now + delta))
}
