//! HTTP `Idempotency-Key` claim, replay, conflict detection, and persistence (24h TTL).

use crate::crypto::{constant_time_eq, sha256_bytes};
use crate::db_err::map_db_err;
use api_types::AppError;
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

const IDEMPOTENCY_TTL_HOURS: i64 = 24;
const MAX_IDEMPOTENCY_KEY_LEN: usize = 255;

/// Outcome of claiming an `Idempotency-Key` before executing a mutating handler.
#[derive(Debug, Clone)]
pub enum IdempotencyOutcome {
    /// No prior record (or expired record replaced); proceed with executing the request.
    Proceed,
    /// Completed response found for identical request payload; replay directly.
    Replay {
        status_code: u16,
        body: Option<serde_json::Value>,
        headers: Option<serde_json::Value>,
    },
    /// Same key is currently being processed by another in-flight request.
    InProgress,
    /// Same key was previously used with a different request body hash.
    PayloadMismatch,
}

/// Response snapshot persisted for idempotent replay.
#[derive(Debug, Clone, Copy)]
pub struct StoredIdempotencyResponse<'a> {
    pub status_code: u16,
    pub body: Option<&'a serde_json::Value>,
    pub headers: Option<&'a serde_json::Value>,
}

/// Service storing idempotency records scoped by `(project_id, actor_id:method:path_template:key)`.
#[derive(Debug, Clone)]
pub struct IdempotencyService {
    pool: PgPool,
}

impl IdempotencyService {
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Formats the scoped DB key preventing cross-actor/method/route collisions.
    #[must_use]
    pub fn scoped_key(
        actor_scope: &str,
        method: &str,
        path_template: &str,
        client_key: &str,
    ) -> String {
        format!(
            "{actor_scope}:{}:{path_template}:{client_key}",
            method.to_ascii_uppercase()
        )
    }

    /// Attempts to claim an idempotency slot with a 24-hour TTL.
    pub async fn claim(
        &self,
        project_id: Uuid,
        actor_scope: &str,
        method: &str,
        path_template: &str,
        client_key: &str,
        request_body: &[u8],
    ) -> Result<IdempotencyOutcome, AppError> {
        let client_key = client_key.trim();
        if client_key.is_empty() || client_key.len() > MAX_IDEMPOTENCY_KEY_LEN {
            return Err(AppError::bad_request(
                "Idempotency-Key must be between 1 and 255 characters",
            ));
        }

        let scoped_key = Self::scoped_key(actor_scope, method, path_template, client_key);
        let request_hash = sha256_bytes(request_body).to_vec();
        let method_upper = method.to_ascii_uppercase();
        let expires_at = Utc::now() + chrono::Duration::hours(IDEMPOTENCY_TTL_HOURS);

        let inserted = sqlx::query(
            r#"
            INSERT INTO idempotency_keys (
                project_id, key, request_method, request_path, request_hash, expires_at
            )
            VALUES ($1, $2, $3, $4, $5, $6)
            ON CONFLICT (project_id, key) DO NOTHING
            "#,
        )
        .bind(project_id)
        .bind(&scoped_key)
        .bind(&method_upper)
        .bind(path_template)
        .bind(&request_hash)
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "claim idempotency key"))?
        .rows_affected();

        if inserted == 1 {
            return Ok(IdempotencyOutcome::Proceed);
        }

        #[derive(sqlx::FromRow)]
        struct ExistingRow {
            request_hash: Vec<u8>,
            status_code: Option<i32>,
            response_body: Option<serde_json::Value>,
            response_headers: Option<serde_json::Value>,
            expires_at: DateTime<Utc>,
        }

        let existing: Option<ExistingRow> = sqlx::query_as(
            r#"
            SELECT request_hash, status_code, response_body, response_headers, expires_at
            FROM idempotency_keys
            WHERE project_id = $1 AND key = $2
            "#,
        )
        .bind(project_id)
        .bind(&scoped_key)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "lookup existing idempotency key"))?;

        let Some(row) = existing else {
            // Raced with a release/prune; ask caller to treat as in-progress or retry.
            return Ok(IdempotencyOutcome::InProgress);
        };

        if row.expires_at <= Utc::now() {
            let replaced = sqlx::query(
                r#"
                UPDATE idempotency_keys
                SET
                    request_method = $3,
                    request_path = $4,
                    request_hash = $5,
                    status_code = NULL,
                    response_body = NULL,
                    response_headers = NULL,
                    created_at = now(),
                    expires_at = $6
                WHERE project_id = $1 AND key = $2 AND expires_at <= now()
                "#,
            )
            .bind(project_id)
            .bind(&scoped_key)
            .bind(&method_upper)
            .bind(path_template)
            .bind(&request_hash)
            .bind(expires_at)
            .execute(&self.pool)
            .await
            .map_err(|e| map_db_err(e, "replace expired idempotency key"))?
            .rows_affected();

            return if replaced == 1 {
                Ok(IdempotencyOutcome::Proceed)
            } else {
                Ok(IdempotencyOutcome::InProgress)
            };
        }

        if !constant_time_eq(&row.request_hash, &request_hash) {
            return Ok(IdempotencyOutcome::PayloadMismatch);
        }

        match row.status_code {
            None => Ok(IdempotencyOutcome::InProgress),
            Some(code) => Ok(IdempotencyOutcome::Replay {
                status_code: u16::try_from(code).unwrap_or(200),
                body: row.response_body,
                headers: row.response_headers,
            }),
        }
    }

    /// Converts [`IdempotencyOutcome::InProgress`] and [`IdempotencyOutcome::PayloadMismatch`]
    /// into standard API errors (`409 request_in_progress` and `422 idempotency_key_payload_mismatch`).
    pub fn check_outcome_error(outcome: &IdempotencyOutcome) -> Result<(), AppError> {
        match outcome {
            IdempotencyOutcome::InProgress => Err(AppError::Conflict {
                code: "request_in_progress",
                message: "a request with this Idempotency-Key is currently in progress".to_owned(),
            }),
            IdempotencyOutcome::PayloadMismatch => Err(AppError::UnprocessableEntity {
                code: "idempotency_key_payload_mismatch",
                message: "Idempotency-Key was already used with a different request payload"
                    .to_owned(),
            }),
            IdempotencyOutcome::Proceed | IdempotencyOutcome::Replay { .. } => Ok(()),
        }
    }

    /// Stores the final HTTP response for a claimed idempotency slot.
    pub async fn store(
        &self,
        project_id: Uuid,
        actor_scope: &str,
        method: &str,
        path_template: &str,
        client_key: &str,
        response: StoredIdempotencyResponse<'_>,
    ) -> Result<(), AppError> {
        let scoped_key = Self::scoped_key(actor_scope, method, path_template, client_key.trim());
        sqlx::query(
            r#"
            UPDATE idempotency_keys
            SET status_code = $3, response_body = $4, response_headers = $5
            WHERE project_id = $1 AND key = $2
            "#,
        )
        .bind(project_id)
        .bind(&scoped_key)
        .bind(i32::from(response.status_code))
        .bind(response.body)
        .bind(response.headers)
        .execute(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "store idempotency response"))?;
        Ok(())
    }

    /// Deletes an incomplete claim (e.g. on transient 5xx) so the client can safely retry.
    pub async fn release(
        &self,
        project_id: Uuid,
        actor_scope: &str,
        method: &str,
        path_template: &str,
        client_key: &str,
    ) -> Result<(), AppError> {
        let scoped_key = Self::scoped_key(actor_scope, method, path_template, client_key.trim());
        sqlx::query(
            "DELETE FROM idempotency_keys WHERE project_id = $1 AND key = $2 AND status_code IS NULL",
        )
        .bind(project_id)
        .bind(&scoped_key)
        .execute(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "release idempotency key"))?;
        Ok(())
    }
}
