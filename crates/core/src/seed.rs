//! Idempotent bootstrap seeding for default project, quota row, owner admin users, and bucket.

use crate::config::AppConfig;
use crate::db_err::{map_db_err, u64_to_i64};
use crate::quota::QuotaService;
use api_types::{AppError, BucketId, ProjectId, Role, UserId};
use sqlx::PgPool;
use uuid::Uuid;

/// Identifiers created or resolved by [`seed_defaults`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedResult {
    pub project_id: ProjectId,
    pub user_ids: Vec<UserId>,
    pub bucket_id: Option<BucketId>,
}

/// Idempotently seeds the default project, zero-initialized `quota_usage`, passwordless
/// bootstrap owner users (linked on first OIDC login by verified email), and optional default bucket.
pub async fn seed_defaults(pool: &PgPool, config: &AppConfig) -> Result<SeedResult, AppError> {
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

    // 3. Passwordless pre-authorized admin users (bound to OIDC subject on first verified login)
    let mut user_ids = Vec::with_capacity(config.seed_admin_emails.len());
    for raw_email in &config.seed_admin_emails {
        let email = raw_email.trim().to_ascii_lowercase();
        if email.is_empty() {
            continue;
        }
        let user_uuid: Uuid = sqlx::query_scalar(
            r#"
            INSERT INTO users (id, email, display_name, is_active)
            VALUES ($1, $2, NULL, true)
            ON CONFLICT (email) DO UPDATE SET email = EXCLUDED.email
            RETURNING id
            "#,
        )
        .bind(Uuid::now_v7())
        .bind(&email)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err(e, "seed admin user"))?;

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

        user_ids.push(UserId::from_uuid(user_uuid));
    }

    // 4. Optional default logical bucket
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
        user_ids,
        bucket_id,
    })
}
