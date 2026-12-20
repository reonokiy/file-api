//! Idempotent bootstrap seeding for default project, quota row, owner admin user, and bucket.

use crate::config::AppConfig;
use crate::crypto::hash_password;
use crate::db_err::{map_db_err, u64_to_i64};
use crate::quota::QuotaService;
use api_types::{AppError, BucketId, ProjectId, Role, UserId};
use sqlx::PgPool;
use uuid::Uuid;

/// Identifiers created or resolved by [`seed_defaults`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedResult {
    pub project_id: ProjectId,
    pub user_id: UserId,
    pub bucket_id: Option<BucketId>,
}

/// Idempotently seeds the default project, zero-initialized `quota_usage`, bootstrap admin user,
/// `project_members(owner)` link, and optional default logical bucket (`default`).
pub async fn seed_defaults(pool: &PgPool, config: &AppConfig) -> Result<SeedResult, AppError> {
    let email = config.admin_bootstrap_email.trim().to_ascii_lowercase();
    let password = config.admin_bootstrap_password.clone();
    if email.is_empty() || password.is_empty() {
        return Err(AppError::bad_request(
            "admin bootstrap email and password must not be empty",
        ));
    }

    let password_hash = tokio::task::spawn_blocking(move || hash_password(&password))
        .await
        .map_err(|e| AppError::internal(format!("password hashing task failed: {e}")))?
        .map_err(|e| AppError::internal(e.to_string()))?;

    let mut tx = pool
        .begin()
        .await
        .map_err(|e| map_db_err(e, "begin seed transaction"))?;

    // 1. Default project
    let project_uuid: Uuid = sqlx::query_scalar(
        r#"
        INSERT INTO projects (id, slug, name, quota_bytes, quota_max_file_bytes, max_concurrent_pending_uploads)
        VALUES ($1, $2, $3, $4, $5, 50)
        ON CONFLICT (slug) DO UPDATE SET slug = EXCLUDED.slug
        RETURNING id
        "#,
    )
    .bind(Uuid::now_v7())
    .bind(&config.seed_project_slug)
    .bind(&config.seed_project_name)
    .bind(config.seed_default_quota_bytes)
    .bind(config.seed_default_quota_max_file_bytes)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| map_db_err(e, "seed default project"))?;

    // 2. Zero-initialized quota_usage row
    QuotaService::new()
        .ensure_project_row(&mut tx, project_uuid)
        .await?;

    // 3. Default admin user (does not overwrite existing password hash on re-seed)
    let user_uuid: Uuid = sqlx::query_scalar(
        r#"
        INSERT INTO users (id, email, password_hash, display_name, is_active)
        VALUES ($1, $2, $3, $4, true)
        ON CONFLICT (email) DO UPDATE SET email = EXCLUDED.email
        RETURNING id
        "#,
    )
    .bind(Uuid::now_v7())
    .bind(&email)
    .bind(&password_hash)
    .bind("Administrator")
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| map_db_err(e, "seed admin user"))?;

    // 4. Owner membership
    sqlx::query(
        r#"
        INSERT INTO project_members (project_id, user_id, role)
        VALUES ($1, $2, $3)
        ON CONFLICT (project_id, user_id) DO NOTHING
        "#,
    )
    .bind(project_uuid)
    .bind(user_uuid)
    .bind(Role::Owner.as_str())
    .execute(&mut *tx)
    .await
    .map_err(|e| map_db_err(e, "seed owner membership"))?;

    // 5. Optional default logical bucket
    let bucket_id = if !config.default_storage_bucket_ref.trim().is_empty() {
        let max_file_bytes = u64_to_i64(config.upload_max_single_bytes, "upload_max_single_bytes")?;
        let bucket_uuid: Uuid = sqlx::query_scalar(
            r#"
            INSERT INTO buckets (
                id, project_id, name, storage_bucket_ref, region, visibility,
                max_file_bytes, cors_origins, path_uniqueness
            )
            VALUES ($1, $2, 'default', $3, $4, 'private', $5, $6, false)
            ON CONFLICT (project_id, name) DO UPDATE SET name = EXCLUDED.name
            RETURNING id
            "#,
        )
        .bind(Uuid::now_v7())
        .bind(project_uuid)
        .bind(config.default_storage_bucket_ref.trim())
        .bind(config.s3_region.trim())
        .bind(max_file_bytes)
        .bind(&config.cors_allowed_origins)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err(e, "seed default bucket"))?;
        Some(BucketId::from_uuid(bucket_uuid))
    } else {
        None
    };

    tx.commit()
        .await
        .map_err(|e| map_db_err(e, "commit seed transaction"))?;

    Ok(SeedResult {
        project_id: ProjectId::from_uuid(project_uuid),
        user_id: UserId::from_uuid(user_uuid),
        bucket_id,
    })
}
