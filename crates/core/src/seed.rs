//! Idempotent bootstrap seeding for system directories (`/`, `/shared`, `/users`, `/public`, `/internal`),
//! `'system'` quota row, and pre-seeded admin users with handles and home directories.

use crate::config::AppConfig;
use crate::db_err::map_db_err;
use crate::quota::{QuotaService, SYSTEM_SCOPE};
use crate::users::{allocate_unique_handle, ensure_system_roots, ensure_user_home_and_quota};
use api_types::{AppError, Role, UserId};
use sqlx::PgPool;
use uuid::Uuid;

/// Summary of records created or resolved by [`seed_defaults`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedResult {
    pub admin_user_ids: Vec<UserId>,
}

/// Idempotently seeds `/`, `/shared`, `/users`, `/public`, `/internal` (`is_system = true`),
/// `'system'` quota usage row, and passwordless pre-authorized admin users (linked on first OIDC
/// login by verified email).
pub async fn seed_defaults(pool: &PgPool, config: &AppConfig) -> Result<SeedResult, AppError> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| map_db_err(e, "begin seed transaction"))?;

    // Serialize concurrent replica boots so seeding roots/quota/admins never hits 23505.
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(732_419_851_001_i64)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_db_err(e, "acquire seed advisory lock"))?;

    // 1. Core system directories
    ensure_system_roots(&mut tx).await?;

    // 2. System quota row
    QuotaService::new()
        .ensure_scope_row(&mut tx, SYSTEM_SCOPE)
        .await?;

    // 3. Pre-seeded admin users with handles, home directories, and quota rows
    let mut admin_user_ids = Vec::with_capacity(config.seed_admin_emails.len());
    for raw_email in &config.seed_admin_emails {
        let email = raw_email.trim().to_ascii_lowercase();
        if email.is_empty() {
            continue;
        }

        #[derive(sqlx::FromRow)]
        struct ExistingUser {
            id: Uuid,
            handle: String,
        }

        let existing: Option<ExistingUser> =
            sqlx::query_as("SELECT id, handle FROM users WHERE email = $1")
                .bind(&email)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_db_err(e, "lookup seeded admin user"))?;

        let (user_uuid, handle) = if let Some(u) = existing {
            sqlx::query("UPDATE users SET role = $2, updated_at = now() WHERE id = $1 AND role <> $2")
                .bind(u.id)
                .bind(Role::Admin.as_str())
                .execute(&mut *tx)
                .await
                .map_err(|e| map_db_err(e, "promote seeded admin role"))?;
            (u.id, u.handle)
        } else {
            let handle = allocate_unique_handle(&mut tx, &email, "admin").await?;
            let id = Uuid::now_v7();
            sqlx::query(
                r#"
                INSERT INTO users (id, email, handle, display_name, role, is_active, quota_bytes)
                VALUES ($1, $2, $3, NULL, $4, true, $5)
                "#,
            )
            .bind(id)
            .bind(&email)
            .bind(&handle)
            .bind(Role::Admin.as_str())
            .bind(config.default_user_quota_bytes)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err(e, "insert seeded admin user"))?;
            (id, handle)
        };

        ensure_user_home_and_quota(&mut tx, user_uuid, &handle).await?;
        admin_user_ids.push(UserId::from_uuid(user_uuid));
    }

    tx.commit()
        .await
        .map_err(|e| map_db_err(e, "commit seed transaction"))?;

    Ok(SeedResult { admin_user_ids })
}
