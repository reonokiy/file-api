//! Audit log writer (with automatic secret redaction) and admin-only lister.

use crate::auth::AuthContext;
use crate::db_err::{clamp_limit, map_db_err};
use api_types::{ActorType, AppError, AuditLogDto, IdCursor, PageResponse, ProjectId};
use chrono::{DateTime, Utc};
use sqlx::{PgPool, Postgres, Transaction};
use std::net::IpAddr;
use std::str::FromStr;
use uuid::Uuid;

const REDACTED_KEYS: &[&str] = &[
    "secret",
    "password",
    "password_hash",
    "token",
    "csrf_token",
    "authorization",
    "api_key",
    "access_key",
    "access_key_id",
    "secret_access_key",
    "signature",
    "sig",
];

/// Entry appended to `audit_logs`.
#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub project_id: Option<Uuid>,
    pub actor_type: ActorType,
    pub actor_id: Option<Uuid>,
    pub action: String,
    pub resource_type: String,
    pub resource_id: Option<Uuid>,
    pub request_id: Option<String>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub diff: Option<serde_json::Value>,
}

/// Recursively replaces secret-bearing JSON field values with `"[REDACTED]"`.
#[must_use]
pub fn redact_secrets(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let cleaned = map
                .into_iter()
                .map(|(k, v)| {
                    let lower = k.to_ascii_lowercase();
                    if REDACTED_KEYS.iter().any(|rk| lower == *rk || lower.ends_with(&format!("_{rk}"))) {
                        (k, serde_json::Value::String("[REDACTED]".to_owned()))
                    } else {
                        (k, redact_secrets(v))
                    }
                })
                .collect();
            serde_json::Value::Object(cleaned)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.into_iter().map(redact_secrets).collect())
        }
        other => other,
    }
}

/// Service recording and listing project audit logs.
#[derive(Debug, Clone)]
pub struct AuditService {
    pool: PgPool,
}

impl AuditService {
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Writes an audit log record using the connection pool.
    pub async fn record(&self, entry: AuditEntry) -> Result<Uuid, AppError> {
        let id = Uuid::now_v7();
        let diff = entry.diff.map(redact_secrets);
        let parsed_ip = entry
            .ip
            .as_deref()
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
            .map(|a| a.to_string());

        sqlx::query(
            r#"
            INSERT INTO audit_logs (
                id, project_id, actor_type, actor_id, action, resource_type,
                resource_id, request_id, ip, user_agent, diff
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::inet, $10, $11)
            "#,
        )
        .bind(id)
        .bind(entry.project_id)
        .bind(entry.actor_type.as_str())
        .bind(entry.actor_id)
        .bind(&entry.action)
        .bind(&entry.resource_type)
        .bind(entry.resource_id)
        .bind(entry.request_id.as_deref())
        .bind(parsed_ip.as_deref())
        .bind(entry.user_agent.as_deref())
        .bind(diff)
        .execute(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "record audit log"))?;
        Ok(id)
    }

    /// Writes an audit log record inside an existing database transaction.
    pub async fn record_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        entry: AuditEntry,
    ) -> Result<Uuid, AppError> {
        let id = Uuid::now_v7();
        let diff = entry.diff.map(redact_secrets);
        let parsed_ip = entry
            .ip
            .as_deref()
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
            .map(|a| a.to_string());

        sqlx::query(
            r#"
            INSERT INTO audit_logs (
                id, project_id, actor_type, actor_id, action, resource_type,
                resource_id, request_id, ip, user_agent, diff
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::inet, $10, $11)
            "#,
        )
        .bind(id)
        .bind(entry.project_id)
        .bind(entry.actor_type.as_str())
        .bind(entry.actor_id)
        .bind(&entry.action)
        .bind(&entry.resource_type)
        .bind(entry.resource_id)
        .bind(entry.request_id.as_deref())
        .bind(parsed_ip.as_deref())
        .bind(entry.user_agent.as_deref())
        .bind(diff)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_db_err(e, "record audit log in tx"))?;
        Ok(id)
    }

    /// Lists audit logs for the authenticated admin session's project.
    pub async fn list(
        &self,
        ctx: &AuthContext,
        limit: Option<u32>,
        cursor: Option<&str>,
        resource_type: Option<&str>,
        resource_id: Option<Uuid>,
    ) -> Result<PageResponse<AuditLogDto>, AppError> {
        ctx.require_admin_session()?;
        let limit = clamp_limit(limit);
        let cursor_id = match cursor {
            Some(c) if !c.is_empty() => Some(
                IdCursor::decode(c)
                    .map_err(|e| AppError::bad_request(format!("invalid cursor: {e}")))?
                    .id,
            ),
            _ => None,
        };

        #[derive(sqlx::FromRow)]
        struct AuditRow {
            id: Uuid,
            project_id: Option<Uuid>,
            actor_type: String,
            actor_id: Option<Uuid>,
            action: String,
            resource_type: String,
            resource_id: Option<Uuid>,
            request_id: Option<String>,
            ip: Option<String>,
            user_agent: Option<String>,
            diff: Option<serde_json::Value>,
            created_at: DateTime<Utc>,
        }

        let fetch_limit = i64::from(limit) + 1;
        let rows: Vec<AuditRow> = sqlx::query_as(
            r#"
            SELECT
                id, project_id, actor_type, actor_id, action, resource_type,
                resource_id, request_id, host(ip) AS ip, user_agent, diff, created_at
            FROM audit_logs
            WHERE project_id = $1
              AND ($2::uuid IS NULL OR id < $2)
              AND ($3::text IS NULL OR resource_type = $3)
              AND ($4::uuid IS NULL OR resource_id = $4)
            ORDER BY id DESC
            LIMIT $5
            "#,
        )
        .bind(ctx.project_id())
        .bind(cursor_id)
        .bind(resource_type)
        .bind(resource_id)
        .bind(fetch_limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "list audit logs"))?;

        let has_more = rows.len() > limit as usize;
        let mut items = Vec::with_capacity(limit as usize);
        let mut last_id = None;
        for row in rows.into_iter().take(limit as usize) {
            last_id = Some(row.id);
            let actor_type = ActorType::from_str(&row.actor_type)
                .map_err(|e| AppError::internal(format!("invalid actor_type in database: {e}")))?;
            items.push(AuditLogDto {
                id: row.id,
                project_id: row.project_id.map(ProjectId::from_uuid),
                actor_type,
                actor_id: row.actor_id,
                action: row.action,
                resource_type: row.resource_type,
                resource_id: row.resource_id,
                request_id: row.request_id,
                ip: row.ip,
                user_agent: row.user_agent,
                diff: row.diff,
                created_at: row.created_at,
            });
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
}
