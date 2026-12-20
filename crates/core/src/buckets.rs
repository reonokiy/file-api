//! Logical bucket CRUD service with cursor pagination, optimistic ETag concurrency, and safe delete.

use crate::auth::{scopes, AuthContext};
use crate::crypto::{format_bucket_etag, normalize_mime_essence, strong_etag_matches};
use crate::db_err::{clamp_limit, i64_to_u64, map_db_err, pg_error_code, u64_to_i64};
use api_types::{
    AppError, BucketDto, BucketId, CreateBucketRequest, IdCursor, PageResponse,
    PatchBucketRequest, ProjectId, Visibility,
};
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use std::str::FromStr;
use uuid::Uuid;

/// Bucket DTO paired with internal physical storage reference and strong ETag.
#[derive(Debug, Clone)]
pub struct BucketRecord {
    pub dto: BucketDto,
    pub storage_bucket_ref: String,
    pub etag: String,
}

#[derive(sqlx::FromRow)]
struct BucketRow {
    id: Uuid,
    project_id: Uuid,
    name: String,
    storage_bucket_ref: String,
    region: String,
    visibility: String,
    max_file_bytes: i64,
    allowed_mime_types: Option<Vec<String>>,
    default_ttl_seconds: Option<i64>,
    cors_origins: Vec<String>,
    path_uniqueness: bool,
    version: i32,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl BucketRow {
    fn into_record(self) -> Result<BucketRecord, AppError> {
        let visibility = Visibility::from_str(&self.visibility)
            .map_err(|e| AppError::internal(format!("invalid visibility in database: {e}")))?;
        let etag = format_bucket_etag(self.id, self.version);
        let dto = BucketDto {
            id: BucketId::from_uuid(self.id),
            project_id: ProjectId::from_uuid(self.project_id),
            name: self.name,
            region: self.region,
            visibility,
            max_file_bytes: i64_to_u64(self.max_file_bytes),
            allowed_mime_types: self.allowed_mime_types,
            default_ttl_seconds: self.default_ttl_seconds.map(i64_to_u64),
            cors_origins: self.cors_origins,
            path_uniqueness: self.path_uniqueness,
            version: self.version,
            created_at: self.created_at,
            updated_at: self.updated_at,
        };
        Ok(BucketRecord {
            dto,
            storage_bucket_ref: self.storage_bucket_ref,
            etag,
        })
    }
}

/// Service managing logical buckets scoped to a project.
#[derive(Debug, Clone)]
pub struct BucketService {
    pool: PgPool,
    default_region: String,
    default_private_bucket_ref: String,
    default_public_bucket_ref: String,
    default_max_file_bytes: u64,
}

impl BucketService {
    #[must_use]
    pub fn new(
        pool: PgPool,
        default_region: String,
        default_private_bucket_ref: String,
        default_public_bucket_ref: String,
        default_max_file_bytes: u64,
    ) -> Self {
        Self {
            pool,
            default_region,
            default_private_bucket_ref,
            default_public_bucket_ref,
            default_max_file_bytes,
        }
    }

    pub async fn list(
        &self,
        ctx: &AuthContext,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> Result<PageResponse<BucketDto>, AppError> {
        ctx.require_scope(scopes::BUCKETS_READ)?;
        let limit = clamp_limit(limit);
        let cursor_id = match cursor {
            Some(c) if !c.is_empty() => Some(
                IdCursor::decode(c)
                    .map_err(|e| AppError::bad_request(format!("invalid cursor: {e}")))?
                    .id,
            ),
            _ => None,
        };

        let allowed_ids: Option<Vec<Uuid>> = ctx.allowed_bucket_ids().map(|s| s.to_vec());
        if let Some(ref ids) = allowed_ids {
            if ids.is_empty() {
                return Ok(PageResponse::new(Vec::new(), limit, None));
            }
        }

        let fetch_limit = i64::from(limit) + 1;
        let rows: Vec<BucketRow> = sqlx::query_as(
            r#"
            SELECT
                id, project_id, name, storage_bucket_ref, region, visibility,
                max_file_bytes, allowed_mime_types, default_ttl_seconds, cors_origins,
                path_uniqueness, version, created_at, updated_at
            FROM buckets
            WHERE project_id = $1
              AND ($2::uuid IS NULL OR id < $2)
              AND ($3::uuid[] IS NULL OR id = ANY($3))
            ORDER BY id DESC
            LIMIT $4
            "#,
        )
        .bind(ctx.project_id())
        .bind(cursor_id)
        .bind(allowed_ids)
        .bind(fetch_limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "list buckets"))?;

        let has_more = rows.len() > limit as usize;
        let mut items = Vec::with_capacity(limit as usize);
        let mut last_id = None;
        for row in rows.into_iter().take(limit as usize) {
            last_id = Some(row.id);
            items.push(row.into_record()?.dto);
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

    pub async fn create(
        &self,
        ctx: &AuthContext,
        req: CreateBucketRequest,
    ) -> Result<BucketRecord, AppError> {
        ctx.require_scope(scopes::BUCKETS_ADMIN)?;
        let name = req.name.trim();
        validate_bucket_name(name)?;

        let region = req
            .region
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.default_region);

        let max_file_bytes_u64 = req.max_file_bytes.unwrap_or(self.default_max_file_bytes);
        if max_file_bytes_u64 == 0 {
            return Err(AppError::bad_request("max_file_bytes must be > 0"));
        }
        let max_file_bytes = u64_to_i64(max_file_bytes_u64, "max_file_bytes")?;

        let default_ttl_seconds = match req.default_ttl_seconds {
            Some(0) => return Err(AppError::bad_request("default_ttl_seconds must be > 0")),
            Some(ttl) => Some(u64_to_i64(ttl, "default_ttl_seconds")?),
            None => None,
        };
        let allowed_mime_types = normalize_mime_allowlist(req.allowed_mime_types)?;

        let storage_bucket_ref = match req.visibility {
            Visibility::Private => &self.default_private_bucket_ref,
            Visibility::Public => &self.default_public_bucket_ref,
        };

        let row: BucketRow = sqlx::query_as(
            r#"
            INSERT INTO buckets (
                id, project_id, name, storage_bucket_ref, region, visibility,
                max_file_bytes, allowed_mime_types, default_ttl_seconds,
                cors_origins, path_uniqueness, version
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 1)
            RETURNING
                id, project_id, name, storage_bucket_ref, region, visibility,
                max_file_bytes, allowed_mime_types, default_ttl_seconds, cors_origins,
                path_uniqueness, version, created_at, updated_at
            "#,
        )
        .bind(Uuid::now_v7())
        .bind(ctx.project_id())
        .bind(name)
        .bind(storage_bucket_ref)
        .bind(region)
        .bind(req.visibility.as_str())
        .bind(max_file_bytes)
        .bind(&allowed_mime_types)
        .bind(default_ttl_seconds)
        .bind(&req.cors_origins)
        .bind(req.path_uniqueness)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| {
            if pg_error_code(&e).as_deref() == Some("23505") {
                AppError::Conflict {
                    code: "bucket_exists",
                    message: format!("bucket '{name}' already exists in this project"),
                }
            } else {
                map_db_err(e, "create bucket")
            }
        })?;

        row.into_record()
    }

    pub async fn get(&self, ctx: &AuthContext, bucket_id: BucketId) -> Result<BucketRecord, AppError> {
        ctx.require_scope(scopes::BUCKETS_READ)?;
        ctx.check_bucket_access(bucket_id.as_uuid())?;
        self.fetch_internal(ctx.project_id(), bucket_id.as_uuid()).await
    }

    /// Internal lookup scoped to `project_id` (used by upload/file services after scope checks).
    pub(crate) async fn fetch_internal(
        &self,
        project_id: Uuid,
        bucket_id: Uuid,
    ) -> Result<BucketRecord, AppError> {
        let row: BucketRow = sqlx::query_as(
            r#"
            SELECT
                id, project_id, name, storage_bucket_ref, region, visibility,
                max_file_bytes, allowed_mime_types, default_ttl_seconds, cors_origins,
                path_uniqueness, version, created_at, updated_at
            FROM buckets
            WHERE id = $1 AND project_id = $2
            "#,
        )
        .bind(bucket_id)
        .bind(project_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "get bucket"))?
        .ok_or_else(|| AppError::not_found("bucket not found"))?;
        row.into_record()
    }

    pub async fn patch(
        &self,
        ctx: &AuthContext,
        bucket_id: BucketId,
        if_match: Option<&str>,
        req: PatchBucketRequest,
    ) -> Result<BucketRecord, AppError> {
        ctx.require_scope(scopes::BUCKETS_ADMIN)?;
        ctx.check_bucket_access(bucket_id.as_uuid())?;

        let existing = self.fetch_internal(ctx.project_id(), bucket_id.as_uuid()).await?;
        if let Some(raw_if_match) = if_match {
            if !strong_etag_matches(raw_if_match, &existing.etag) {
                return Err(AppError::precondition_failed(
                    "bucket ETag does not match If-Match precondition",
                ));
            }
        }

        let max_file_bytes = match req.max_file_bytes {
            Some(0) => return Err(AppError::bad_request("max_file_bytes must be > 0")),
            Some(v) => u64_to_i64(v, "max_file_bytes")?,
            None => u64_to_i64(existing.dto.max_file_bytes, "max_file_bytes")?,
        };
        let allowed_mime_types = match req.allowed_mime_types {
            Some(list) => normalize_mime_allowlist(Some(list))?,
            None => existing.dto.allowed_mime_types,
        };
        let default_ttl_seconds = match req.default_ttl_seconds {
            Some(0) => return Err(AppError::bad_request("default_ttl_seconds must be > 0")),
            Some(ttl) => Some(u64_to_i64(ttl, "default_ttl_seconds")?),
            None => existing
                .dto
                .default_ttl_seconds
                .map(|v| u64_to_i64(v, "default_ttl_seconds"))
                .transpose()?,
        };
        let cors_origins = req.cors_origins.unwrap_or(existing.dto.cors_origins);
        let path_uniqueness = req.path_uniqueness.unwrap_or(existing.dto.path_uniqueness);

        let row: BucketRow = sqlx::query_as(
            r#"
            UPDATE buckets
            SET
                max_file_bytes = $4,
                allowed_mime_types = $5,
                default_ttl_seconds = $6,
                cors_origins = $7,
                path_uniqueness = $8,
                version = version + 1,
                updated_at = now()
            WHERE id = $1 AND project_id = $2 AND version = $3
            RETURNING
                id, project_id, name, storage_bucket_ref, region, visibility,
                max_file_bytes, allowed_mime_types, default_ttl_seconds, cors_origins,
                path_uniqueness, version, created_at, updated_at
            "#,
        )
        .bind(bucket_id.as_uuid())
        .bind(ctx.project_id())
        .bind(existing.dto.version)
        .bind(max_file_bytes)
        .bind(&allowed_mime_types)
        .bind(default_ttl_seconds)
        .bind(&cors_origins)
        .bind(path_uniqueness)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "update bucket"))?
        .ok_or_else(|| {
            AppError::precondition_failed("bucket was modified concurrently; reload and retry")
        })?;

        row.into_record()
    }

    pub async fn delete(&self, ctx: &AuthContext, bucket_id: BucketId) -> Result<(), AppError> {
        ctx.require_scope(scopes::BUCKETS_ADMIN)?;
        ctx.check_bucket_access(bucket_id.as_uuid())?;

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_db_err(e, "begin bucket delete tx"))?;

        let exists: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM buckets WHERE id = $1 AND project_id = $2 FOR UPDATE",
        )
        .bind(bucket_id.as_uuid())
        .bind(ctx.project_id())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err(e, "lock bucket for delete"))?;

        if exists.is_none() {
            return Err(AppError::not_found("bucket not found"));
        }

        let has_active_files: bool = sqlx::query_scalar(
            r#"
            SELECT EXISTS(
                SELECT 1 FROM files
                WHERE bucket_id = $1 AND status IN ('pending', 'ready', 'deleting')
            )
            "#,
        )
        .bind(bucket_id.as_uuid())
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err(e, "check active files in bucket"))?;

        if has_active_files {
            return Err(AppError::Conflict {
                code: "bucket_not_empty",
                message: "bucket still contains pending, ready, or deleting files".to_owned(),
            });
        }

        sqlx::query("DELETE FROM buckets WHERE id = $1 AND project_id = $2")
            .bind(bucket_id.as_uuid())
            .bind(ctx.project_id())
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                if pg_error_code(&e).as_deref() == Some("23503") {
                    AppError::Conflict {
                        code: "bucket_not_empty",
                        message: "bucket cannot be deleted while referenced by historical file records"
                            .to_owned(),
                    }
                } else {
                    map_db_err(e, "delete bucket")
                }
            })?;

        tx.commit()
            .await
            .map_err(|e| map_db_err(e, "commit bucket delete tx"))?;
        Ok(())
    }
}

/// Validates a logical bucket name (lowercase alphanumeric + hyphens, 1..=63 chars).
pub fn validate_bucket_name(name: &str) -> Result<(), AppError> {
    if name.is_empty() || name.len() > 63 {
        return Err(AppError::bad_request(
            "bucket name must be between 1 and 63 characters",
        ));
    }
    if name.starts_with('-') || name.ends_with('-') {
        return Err(AppError::bad_request(
            "bucket name must not start or end with '-'",
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(AppError::bad_request(
            "bucket name may contain only lowercase ASCII letters, digits, and hyphens",
        ));
    }
    Ok(())
}

fn normalize_mime_allowlist(raw: Option<Vec<String>>) -> Result<Option<Vec<String>>, AppError> {
    let Some(list) = raw else {
        return Ok(None);
    };
    let mut normalized = Vec::with_capacity(list.len());
    for item in list {
        let essence = normalize_mime_essence(&item);
        if essence.is_empty() || !essence.contains('/') {
            return Err(AppError::bad_request(format!(
                "invalid MIME pattern '{item}' in allowed_mime_types"
            )));
        }
        normalized.push(essence);
    }
    Ok(Some(normalized))
}
