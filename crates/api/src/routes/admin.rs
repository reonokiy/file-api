//! Admin-only control-plane endpoints (`/v1/admin/*`).
//! Strictly requires a human session with `Role::Admin`; API keys and members receive `403`.

use crate::error::ApiError;
use crate::extractors::{
    AdminSessionAuth, AdminSessionCsrfAuth, AppJson, AppPath, AppQuery, RequestMeta,
};
use crate::state::AppState;
use api_types::{
    AclId, ActorType, AdminUsageResponse, AppError, AuditLogDto, AuditOutcome,
    CreateDirectoryAclRequest, DirectoryAclDto, JobDto, JobStatus, PageResponse, PatchUserRequest,
    PermissionCheckResponse, ProblemDetails, UserDto, UserId,
};
use axum::extract::State;
use axum::Json;
use file_api_core::{AuditEntry, AuthContext};
use http::StatusCode;
use serde::Deserialize;
use std::str::FromStr;
use utoipa::IntoParams;
use uuid::Uuid;

/// Flat query parameters for `GET /v1/admin/users`.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ListUsersQuery {
    pub limit: Option<u32>,
    pub cursor: Option<String>,
}

/// Flat query parameters for `GET /v1/admin/acls`.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ListAclsQuery {
    pub path_prefix: Option<String>,
}

/// Flat query parameters for `GET /v1/admin/permissions/check`.
#[derive(Debug, Clone, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct PermissionCheckQuery {
    pub user_id: UserId,
    pub path: String,
}

/// Flat query parameters for `GET /v1/admin/audit-logs`.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AuditLogsQuery {
    pub limit: Option<u32>,
    pub cursor: Option<String>,
    pub resource_type: Option<String>,
    pub resource_id: Option<String>,
    pub resource_path: Option<String>,
}

/// Flat query parameters for `GET /v1/admin/jobs`.
#[derive(Debug, Clone, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct JobsQuery {
    pub status: Option<JobStatus>,
    pub queue: Option<String>,
    pub limit: Option<u32>,
    pub cursor: Option<String>,
}

/// List all users with quota utilization (admin only).
#[utoipa::path(
    get,
    path = "/v1/admin/users",
    operation_id = "adminListUsers",
    tag = "admin",
    params(ListUsersQuery),
    security(("adminSession" = [])),
    responses(
        (status = 200, description = "Paginated users", body = PageResponse<UserDto>),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Admin session required", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn list_users(
    State(state): State<AppState>,
    AdminSessionAuth(principal): AdminSessionAuth,
    meta: RequestMeta,
    AppQuery(query): AppQuery<ListUsersQuery>,
) -> Result<Json<PageResponse<UserDto>>, ApiError> {
    let ctx = AuthContext::Session(principal);
    let page = state
        .users
        .list(&ctx, query.limit, query.cursor.as_deref())
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id, Some(meta.instance)))?;
    Ok(Json(page))
}

/// Update a user's display name, role, active state, or quota bytes (admin only).
#[utoipa::path(
    patch,
    path = "/v1/admin/users/{user_id}",
    operation_id = "adminPatchUser",
    tag = "admin",
    params(("user_id" = UserId, Path, description = "Prefixed user identifier")),
    request_body = PatchUserRequest,
    security(("adminSession" = [])),
    responses(
        (status = 200, description = "Updated user", body = UserDto),
        (status = 400, description = "Invalid input", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Admin session + CSRF required", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "User not found", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn patch_user(
    State(state): State<AppState>,
    AdminSessionCsrfAuth(principal): AdminSessionCsrfAuth,
    meta: RequestMeta,
    AppPath(user_id): AppPath<UserId>,
    AppJson(req): AppJson<PatchUserRequest>,
) -> Result<Json<UserDto>, ApiError> {
    let ctx = AuthContext::Session(principal.clone());
    let dto = state
        .users
        .patch(&ctx, user_id, req)
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id.clone(), Some(meta.instance.clone())))?;

    let _ = state
        .audit
        .record(AuditEntry {
            actor_type: ActorType::User,
            actor_id: Some(principal.user_id),
            action: "admin.user.update".to_owned(),
            resource_type: "user".to_owned(),
            resource_id: Some(dto.id.as_uuid()),
            resource_path: Some(dto.home_path.clone()),
            outcome: AuditOutcome::Success,
            metadata: Some(serde_json::json!({
                "role": dto.role,
                "is_active": dto.is_active,
                "quota_bytes": dto.quota_bytes,
            })),
            request_id: meta.request_id,
            ip: meta.ip,
            user_agent: meta.user_agent,
        })
        .await;

    Ok(Json(dto))
}

/// List directory ACL rules (admin only).
#[utoipa::path(
    get,
    path = "/v1/admin/acls",
    operation_id = "adminListAcls",
    tag = "admin",
    params(ListAclsQuery),
    security(("adminSession" = [])),
    responses(
        (status = 200, description = "Directory ACL rules", body = Vec<DirectoryAclDto>),
        (status = 400, description = "Invalid path_prefix", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Admin session required", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn list_acls(
    State(state): State<AppState>,
    AdminSessionAuth(principal): AdminSessionAuth,
    meta: RequestMeta,
    AppQuery(query): AppQuery<ListAclsQuery>,
) -> Result<Json<Vec<DirectoryAclDto>>, ApiError> {
    let ctx = AuthContext::Session(principal);
    let rules = state
        .acls
        .list(&ctx, query.path_prefix.as_deref())
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id, Some(meta.instance)))?;
    Ok(Json(rules))
}

/// Create or update (upsert) a directory ACL rule (admin only).
#[utoipa::path(
    post,
    path = "/v1/admin/acls",
    operation_id = "adminCreateAcl",
    tag = "admin",
    request_body = CreateDirectoryAclRequest,
    security(("adminSession" = [])),
    responses(
        (status = 201, description = "ACL rule created or updated", body = DirectoryAclDto),
        (status = 400, description = "Invalid rule", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Admin session + CSRF required", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "Target user not found", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn create_acl(
    State(state): State<AppState>,
    AdminSessionCsrfAuth(principal): AdminSessionCsrfAuth,
    meta: RequestMeta,
    AppJson(req): AppJson<CreateDirectoryAclRequest>,
) -> Result<(StatusCode, Json<DirectoryAclDto>), ApiError> {
    let ctx = AuthContext::Session(principal.clone());
    let dto = state
        .acls
        .create(&ctx, req)
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id.clone(), Some(meta.instance.clone())))?;

    let _ = state
        .audit
        .record(AuditEntry {
            actor_type: ActorType::User,
            actor_id: Some(principal.user_id),
            action: "admin.acl.upsert".to_owned(),
            resource_type: "acl".to_owned(),
            resource_id: Some(dto.id.as_uuid()),
            resource_path: Some(dto.path_prefix.clone()),
            outcome: AuditOutcome::Success,
            metadata: Some(serde_json::json!({
                "subject_type": dto.subject_type,
                "subject_role": dto.subject_role,
                "subject_user_id": dto.subject_user_id,
                "permission": dto.permission,
            })),
            request_id: meta.request_id,
            ip: meta.ip,
            user_agent: meta.user_agent,
        })
        .await;

    Ok((StatusCode::CREATED, Json(dto)))
}

/// Delete a directory ACL rule (admin only).
#[utoipa::path(
    delete,
    path = "/v1/admin/acls/{acl_id}",
    operation_id = "adminDeleteAcl",
    tag = "admin",
    params(("acl_id" = AclId, Path, description = "Prefixed ACL rule identifier")),
    security(("adminSession" = [])),
    responses(
        (status = 204, description = "ACL rule deleted"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Admin session + CSRF required", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "ACL rule not found", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn delete_acl(
    State(state): State<AppState>,
    AdminSessionCsrfAuth(principal): AdminSessionCsrfAuth,
    meta: RequestMeta,
    AppPath(acl_id): AppPath<AclId>,
) -> Result<StatusCode, ApiError> {
    let ctx = AuthContext::Session(principal.clone());
    let dto = state
        .acls
        .delete(&ctx, acl_id)
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id.clone(), Some(meta.instance.clone())))?;

    let _ = state
        .audit
        .record(AuditEntry {
            actor_type: ActorType::User,
            actor_id: Some(principal.user_id),
            action: "admin.acl.delete".to_owned(),
            resource_type: "acl".to_owned(),
            resource_id: Some(dto.id.as_uuid()),
            resource_path: Some(dto.path_prefix),
            outcome: AuditOutcome::Success,
            metadata: None,
            request_id: meta.request_id,
            ip: meta.ip,
            user_agent: meta.user_agent,
        })
        .await;

    Ok(StatusCode::NO_CONTENT)
}

/// Explain the effective permission a target user has on a given VFS path (admin only).
#[utoipa::path(
    get,
    path = "/v1/admin/permissions/check",
    operation_id = "adminCheckPermission",
    tag = "admin",
    params(PermissionCheckQuery),
    security(("adminSession" = [])),
    responses(
        (status = 200, description = "Effective permission evaluation", body = PermissionCheckResponse),
        (status = 400, description = "Invalid path or user_id", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Admin session required", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 404, description = "User not found", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn check_permission(
    State(state): State<AppState>,
    AdminSessionAuth(principal): AdminSessionAuth,
    meta: RequestMeta,
    AppQuery(query): AppQuery<PermissionCheckQuery>,
) -> Result<Json<PermissionCheckResponse>, ApiError> {
    let ctx = AuthContext::Session(principal);
    let resp = state
        .acls
        .check(&ctx, query.user_id, &query.path)
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id, Some(meta.instance)))?;
    Ok(Json(resp))
}

/// Return system quota utilization, cache statistics, and entity counts (admin only).
#[utoipa::path(
    get,
    path = "/v1/admin/usage",
    operation_id = "adminUsage",
    tag = "admin",
    security(("adminSession" = [])),
    responses(
        (status = 200, description = "System usage and cache stats", body = AdminUsageResponse),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Admin session required", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn usage(
    State(state): State<AppState>,
    AdminSessionAuth(principal): AdminSessionAuth,
    meta: RequestMeta,
) -> Result<Json<AdminUsageResponse>, ApiError> {
    let ctx = AuthContext::Session(principal);
    let data = state
        .admin
        .usage(&ctx)
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id, Some(meta.instance)))?;
    Ok(Json(data))
}

/// List audit logs using cursor pagination (admin only).
#[utoipa::path(
    get,
    path = "/v1/admin/audit-logs",
    operation_id = "adminListAuditLogs",
    tag = "admin",
    params(AuditLogsQuery),
    security(("adminSession" = [])),
    responses(
        (status = 200, description = "Audit log page", body = PageResponse<AuditLogDto>),
        (status = 400, description = "Invalid query", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Admin session required", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn list_audit_logs(
    State(state): State<AppState>,
    AdminSessionAuth(principal): AdminSessionAuth,
    meta: RequestMeta,
    AppQuery(query): AppQuery<AuditLogsQuery>,
) -> Result<Json<PageResponse<AuditLogDto>>, ApiError> {
    let resource_id = match query.resource_id.as_deref() {
        Some(raw) if !raw.is_empty() => Some(Uuid::from_str(raw).map_err(|_| {
            ApiError::with_context(
                AppError::bad_request("resource_id must be a valid UUID"),
                meta.request_id.clone(),
                Some(meta.instance.clone()),
            )
        })?),
        _ => None,
    };

    let ctx = AuthContext::Session(principal);
    let page = state
        .audit
        .list(
            &ctx,
            query.limit,
            query.cursor.as_deref(),
            query.resource_type.as_deref().filter(|s| !s.is_empty()),
            resource_id,
            query.resource_path.as_deref().filter(|s| !s.is_empty()),
        )
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id, Some(meta.instance)))?;
    Ok(Json(page))
}

/// List background worker jobs using cursor pagination (admin only).
#[utoipa::path(
    get,
    path = "/v1/admin/jobs",
    operation_id = "adminListJobs",
    tag = "admin",
    params(JobsQuery),
    security(("adminSession" = [])),
    responses(
        (status = 200, description = "Background job page", body = PageResponse<JobDto>),
        (status = 400, description = "Invalid query", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 401, description = "Unauthorized", body = ProblemDetails, content_type = "application/problem+json"),
        (status = 403, description = "Admin session required", body = ProblemDetails, content_type = "application/problem+json")
    )
)]
pub async fn list_jobs(
    State(state): State<AppState>,
    AdminSessionAuth(principal): AdminSessionAuth,
    meta: RequestMeta,
    AppQuery(query): AppQuery<JobsQuery>,
) -> Result<Json<PageResponse<JobDto>>, ApiError> {
    let ctx = AuthContext::Session(principal);
    let page = state
        .admin
        .list_jobs(
            &ctx,
            query.status,
            query.queue.as_deref().filter(|s| !s.is_empty()),
            query.limit,
            query.cursor.as_deref(),
        )
        .await
        .map_err(|e| ApiError::with_context(e, meta.request_id, Some(meta.instance)))?;
    Ok(Json(page))
}
