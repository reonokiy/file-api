//! Pure VFS directory ACL evaluation engine and `AclService` CRUD/check helpers.

use crate::auth::AuthContext;
use crate::crypto::{is_strict_ancestor, normalize_fs_path, path_matches_dir_prefix};
use crate::db_err::map_db_err;
use api_types::{
    AclId, AclSubjectType, AppError, CreateDirectoryAclRequest, DirectoryAclDto, NetworkZone,
    Permission, PermissionCheckResponse, Role, UserId,
};
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use std::str::FromStr;
use uuid::Uuid;

/// Normalized in-memory representation of a `directory_acls` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AclRule {
    pub id: Uuid,
    pub path_prefix: String,
    pub subject_type: AclSubjectType,
    pub subject_role: Option<Role>,
    pub subject_user_id: Option<Uuid>,
    pub permission: Permission,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl AclRule {
    #[must_use]
    pub fn to_dto(&self) -> DirectoryAclDto {
        DirectoryAclDto {
            id: AclId::from_uuid(self.id),
            path_prefix: self.path_prefix.clone(),
            subject_type: self.subject_type,
            subject_role: self.subject_role,
            subject_user_id: self.subject_user_id.map(UserId::from_uuid),
            permission: self.permission,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }

    fn matches_principal(&self, role: Role, user_id: Uuid) -> bool {
        match self.subject_type {
            AclSubjectType::User => self.subject_user_id == Some(user_id),
            AclSubjectType::Role => self.subject_role == Some(role),
        }
    }
}

/// Detailed result of evaluating a user's permission on a normalized VFS path (before API key narrowing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionEvaluation<'a> {
    pub permission: Permission,
    /// `"admin_role"`, `"db_rule"`, or `"builtin_default"`.
    pub source: &'static str,
    pub matched_rule: Option<&'a AclRule>,
}

/// Pure permission evaluator implementing:
/// 1. `Role::Admin` always evaluates to `Permission::Write`.
/// 2. Longest-prefix match (segment-boundary safe) across matching DB rules.
/// 3. Equal prefix length tie-break: `user` beats `role`.
/// 4. DB rule beats built-in defaults.
/// 5. Built-in defaults for `Role::Member`:
///    - `write` on `/users/{handle}`
///    - `read` on `/shared`, `/public`, and `/internal`
///    - `none` everywhere else (`/`, `/users`, `/users/{other}`, ...).
#[must_use]
pub fn evaluate_permission_detailed<'a>(
    role: Role,
    user_id: Uuid,
    user_handle: &str,
    normalized_path: &str,
    rules: &'a [AclRule],
) -> PermissionEvaluation<'a> {
    if role.is_admin() {
        return PermissionEvaluation {
            permission: Permission::Write,
            source: "admin_role",
            matched_rule: None,
        };
    }

    let mut best: Option<((usize, u8), &'a AclRule)> = None;
    for rule in rules {
        if !rule.matches_principal(role, user_id) {
            continue;
        }
        if !path_matches_dir_prefix(normalized_path, &rule.path_prefix) {
            continue;
        }
        let subject_rank = match rule.subject_type {
            AclSubjectType::User => 1,
            AclSubjectType::Role => 0,
        };
        let key = (rule.path_prefix.len(), subject_rank);
        if best.is_none_or(|(best_key, _)| key > best_key) {
            best = Some((key, rule));
        }
    }

    if let Some((_, rule)) = best {
        return PermissionEvaluation {
            permission: rule.permission,
            source: "db_rule",
            matched_rule: Some(rule),
        };
    }

    let home_prefix = format!("/users/{user_handle}");
    let permission = if path_matches_dir_prefix(normalized_path, &home_prefix) {
        Permission::Write
    } else if path_matches_dir_prefix(normalized_path, "/shared")
        || path_matches_dir_prefix(normalized_path, "/public")
        || path_matches_dir_prefix(normalized_path, "/internal")
    {
        Permission::Read
    } else {
        Permission::None
    };

    PermissionEvaluation {
        permission,
        source: "builtin_default",
        matched_rule: None,
    }
}

/// Convenience wrapper returning only the evaluated [`Permission`].
#[must_use]
pub fn evaluate_permission(
    role: Role,
    user_id: Uuid,
    user_handle: &str,
    normalized_path: &str,
    rules: &[AclRule],
) -> Permission {
    evaluate_permission_detailed(role, user_id, user_handle, normalized_path, rules).permission
}

/// Intersects a user's effective permission with an API key's maximum permission and prefix allowlist.
/// Empty `allowed_prefixes` means no extra prefix restriction beyond the owning user.
#[must_use]
pub fn intersect_api_key_permission(
    user_perm: Permission,
    key_permission: Permission,
    allowed_prefixes: &[String],
    normalized_path: &str,
) -> Permission {
    if !allowed_prefixes.is_empty()
        && !allowed_prefixes
            .iter()
            .any(|prefix| path_matches_dir_prefix(normalized_path, prefix))
    {
        return Permission::None;
    }
    user_perm.min(key_permission)
}

/// Evaluates effective permission for an authenticated [`AuthContext`] (user session or API key).
#[must_use]
pub fn effective_permission_for_principal(
    role: Role,
    user_id: Uuid,
    user_handle: &str,
    normalized_path: &str,
    rules: &[AclRule],
    key_restriction: Option<(Permission, &[String])>,
) -> Permission {
    let user_perm = evaluate_permission(role, user_id, user_handle, normalized_path, rules);
    match key_restriction {
        Some((key_perm, prefixes)) => {
            intersect_api_key_permission(user_perm, key_perm, prefixes, normalized_path)
        }
        None => user_perm,
    }
}

/// Evaluates effective permission for `ctx` against `normalized_path`.
/// Anonymous callers always receive `Permission::None` here; use the dedicated
/// `anonymous_can_*` helpers for listener-zone public/internal access rules.
#[must_use]
pub fn effective_permission_for_ctx(
    ctx: &AuthContext,
    normalized_path: &str,
    rules: &[AclRule],
) -> Permission {
    let Ok(principal) = ctx.require_authenticated() else {
        return Permission::None;
    };
    effective_permission_for_principal(
        principal.role,
        principal.user_id,
        principal.user_handle,
        normalized_path,
        rules,
        principal.api_key_restriction,
    )
}

/// Returns `true` if an anonymous caller on `zone` may read or stat a file at `normalized_path`.
/// Bare zone roots (`/public`, `/internal`) return `false`.
#[must_use]
pub fn anonymous_can_read_file(zone: NetworkZone, normalized_path: &str) -> bool {
    let in_public_file =
        path_matches_dir_prefix(normalized_path, "/public") && normalized_path != "/public";
    match zone {
        NetworkZone::External => in_public_file,
        NetworkZone::Internal => {
            let in_internal_file = path_matches_dir_prefix(normalized_path, "/internal")
                && normalized_path != "/internal";
            in_public_file || in_internal_file
        }
    }
}

/// Returns `true` if an anonymous caller on `zone` may list directory contents at `normalized_path`.
#[must_use]
pub fn anonymous_can_list_dir(zone: NetworkZone, normalized_path: &str) -> bool {
    match zone {
        NetworkZone::External => false,
        NetworkZone::Internal => path_matches_dir_prefix(normalized_path, "/internal"),
    }
}

/// Returns `true` if an anonymous caller on `zone` may traverse `normalized_path`
/// (either listing `/internal` subtrees or seeing the traversable `/internal` branch from `/`).
#[must_use]
pub fn anonymous_can_traverse_dir(zone: NetworkZone, normalized_path: &str) -> bool {
    match zone {
        NetworkZone::External => false,
        NetworkZone::Internal => {
            normalized_path == "/" || path_matches_dir_prefix(normalized_path, "/internal")
        }
    }
}

/// Returns `true` if `dir_path` is readable directly OR sits strictly above at least one
/// reachable readable/writable path (allowing navigation without leaking unreadable siblings).
#[must_use]
pub fn can_traverse_dir(
    role: Role,
    user_id: Uuid,
    user_handle: &str,
    dir_path: &str,
    rules: &[AclRule],
    key_restriction: Option<(Permission, &[String])>,
) -> bool {
    if effective_permission_for_principal(
        role,
        user_id,
        user_handle,
        dir_path,
        rules,
        key_restriction,
    )
    .can_read()
    {
        return true;
    }

    // 1. Check API key explicit prefixes strictly beneath `dir_path`.
    //    (e.g., admin key restricted to ["/shared/team"], or member key restricted to ["/users/alice/docs"])
    if let Some((_, allowed_prefixes)) = key_restriction {
        for pfx in allowed_prefixes {
            if is_strict_ancestor(dir_path, pfx)
                && effective_permission_for_principal(
                    role,
                    user_id,
                    user_handle,
                    pfx,
                    rules,
                    key_restriction,
                )
                .can_read()
            {
                return true;
            }
        }
    }

    // 2. Check built-in default roots for `member` (`/shared`, `/public`, `/internal`, and `/users/{handle}`).
    if !role.is_admin() {
        let home_prefix = format!("/users/{user_handle}");
        for root in ["/shared", "/public", "/internal", home_prefix.as_str()] {
            if is_strict_ancestor(dir_path, root)
                && effective_permission_for_principal(
                    role,
                    user_id,
                    user_handle,
                    root,
                    rules,
                    key_restriction,
                )
                .can_read()
            {
                return true;
            }
        }
    }

    // 3. Check DB ACL rules granting read/write on descendants beneath `dir_path`.
    for rule in rules {
        if !rule.matches_principal(role, user_id) || !rule.permission.can_read() {
            continue;
        }
        if is_strict_ancestor(dir_path, &rule.path_prefix)
            && effective_permission_for_principal(
                role,
                user_id,
                user_handle,
                &rule.path_prefix,
                rules,
                key_restriction,
            )
            .can_read()
        {
            return true;
        }
    }

    false
}

/// Convenience wrapper checking traversal for an authenticated [`AuthContext`].
/// Returns `false` for anonymous contexts (use [`anonymous_can_traverse_dir`] instead).
#[must_use]
pub fn can_traverse_dir_for_ctx(ctx: &AuthContext, dir_path: &str, rules: &[AclRule]) -> bool {
    let Ok(principal) = ctx.require_authenticated() else {
        return false;
    };
    can_traverse_dir(
        principal.role,
        principal.user_id,
        principal.user_handle,
        dir_path,
        rules,
        principal.api_key_restriction,
    )
}

#[derive(sqlx::FromRow)]
struct AclRow {
    id: Uuid,
    path_prefix: String,
    subject_type: String,
    subject_role: Option<String>,
    subject_user_id: Option<Uuid>,
    permission: String,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl AclRow {
    fn into_rule(self) -> Result<AclRule, AppError> {
        let subject_type = AclSubjectType::from_str(&self.subject_type)
            .map_err(|e| AppError::internal(format!("invalid acl subject_type in db: {e}")))?;
        let subject_role = self
            .subject_role
            .as_deref()
            .map(Role::from_str)
            .transpose()
            .map_err(|e| AppError::internal(format!("invalid acl subject_role in db: {e}")))?;
        let permission = Permission::from_str(&self.permission)
            .map_err(|e| AppError::internal(format!("invalid acl permission in db: {e}")))?;
        Ok(AclRule {
            id: self.id,
            path_prefix: self.path_prefix,
            subject_type,
            subject_role,
            subject_user_id: self.subject_user_id,
            permission,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}

/// Service managing `directory_acls` rules and admin permission checks.
#[derive(Debug, Clone)]
pub struct AclService {
    pool: PgPool,
}

impl AclService {
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Loads all ACL rules applicable to `(role, user_id)`.
    pub async fn load_rules_for_principal(
        &self,
        role: Role,
        user_id: Uuid,
    ) -> Result<Vec<AclRule>, AppError> {
        let rows: Vec<AclRow> = sqlx::query_as(
            r#"
            SELECT
                id, path_prefix, subject_type, subject_role,
                subject_user_id, permission, created_at, updated_at
            FROM directory_acls
            WHERE (subject_type = 'role' AND subject_role = $1)
               OR (subject_type = 'user' AND subject_user_id = $2)
            ORDER BY length(path_prefix) DESC, id ASC
            "#,
        )
        .bind(role.as_str())
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "load directory ACL rules"))?;

        rows.into_iter().map(AclRow::into_rule).collect()
    }

    /// Lists all directory ACL rules (admin only), optionally filtered by exact `path_prefix`.
    pub async fn list(
        &self,
        ctx: &AuthContext,
        path_prefix: Option<&str>,
    ) -> Result<Vec<DirectoryAclDto>, AppError> {
        ctx.require_admin_session()?;
        let normalized_filter = match path_prefix.filter(|s| !s.is_empty()) {
            Some(raw) => {
                Some(normalize_fs_path(raw).map_err(|e| AppError::bad_request(e.to_string()))?)
            }
            None => None,
        };

        let rows: Vec<AclRow> = sqlx::query_as(
            r#"
            SELECT
                id, path_prefix, subject_type, subject_role,
                subject_user_id, permission, created_at, updated_at
            FROM directory_acls
            WHERE ($1::text IS NULL OR path_prefix = $1)
            ORDER BY path_prefix ASC, subject_type ASC, created_at ASC
            "#,
        )
        .bind(normalized_filter.as_deref())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "list directory ACLs"))?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(row.into_rule()?.to_dto());
        }
        Ok(out)
    }

    /// Creates or updates (upserts) a directory ACL rule (admin only).
    pub async fn create(
        &self,
        ctx: &AuthContext,
        req: CreateDirectoryAclRequest,
    ) -> Result<DirectoryAclDto, AppError> {
        ctx.require_admin_session()?;
        let path_prefix = normalize_fs_path(&req.path_prefix)
            .map_err(|e| AppError::bad_request(e.to_string()))?;

        let row: AclRow = match req.subject_type {
            AclSubjectType::Role => {
                let role = req.subject_role.ok_or_else(|| {
                    AppError::bad_request(
                        "subject_role is required when subject_type is 'role'",
                    )
                })?;
                if req.subject_user_id.is_some() {
                    return Err(AppError::bad_request(
                        "subject_user_id must be omitted when subject_type is 'role'",
                    ));
                }
                sqlx::query_as(
                    r#"
                    INSERT INTO directory_acls (
                        id, path_prefix, subject_type, subject_role, subject_user_id, permission
                    )
                    VALUES ($1, $2, 'role', $3, NULL, $4)
                    ON CONFLICT (path_prefix, subject_role) WHERE subject_type = 'role'
                    DO UPDATE SET permission = EXCLUDED.permission, updated_at = now()
                    RETURNING
                        id, path_prefix, subject_type, subject_role,
                        subject_user_id, permission, created_at, updated_at
                    "#,
                )
                .bind(Uuid::now_v7())
                .bind(&path_prefix)
                .bind(role.as_str())
                .bind(req.permission.as_str())
                .fetch_one(&self.pool)
                .await
                .map_err(|e| map_db_err(e, "upsert role directory ACL"))?
            }
            AclSubjectType::User => {
                let user_id = req.subject_user_id.ok_or_else(|| {
                    AppError::bad_request(
                        "subject_user_id is required when subject_type is 'user'",
                    )
                })?;
                if req.subject_role.is_some() {
                    return Err(AppError::bad_request(
                        "subject_role must be omitted when subject_type is 'user'",
                    ));
                }
                let exists: bool =
                    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE id = $1)")
                        .bind(user_id.as_uuid())
                        .fetch_one(&self.pool)
                        .await
                        .map_err(|e| map_db_err(e, "check ACL target user exists"))?;
                if !exists {
                    return Err(AppError::not_found("target user not found"));
                }

                sqlx::query_as(
                    r#"
                    INSERT INTO directory_acls (
                        id, path_prefix, subject_type, subject_role, subject_user_id, permission
                    )
                    VALUES ($1, $2, 'user', NULL, $3, $4)
                    ON CONFLICT (path_prefix, subject_user_id) WHERE subject_type = 'user'
                    DO UPDATE SET permission = EXCLUDED.permission, updated_at = now()
                    RETURNING
                        id, path_prefix, subject_type, subject_role,
                        subject_user_id, permission, created_at, updated_at
                    "#,
                )
                .bind(Uuid::now_v7())
                .bind(&path_prefix)
                .bind(user_id.as_uuid())
                .bind(req.permission.as_str())
                .fetch_one(&self.pool)
                .await
                .map_err(|e| map_db_err(e, "upsert user directory ACL"))?
            }
        };

        Ok(row.into_rule()?.to_dto())
    }

    /// Deletes a directory ACL rule by ID (admin only).
    pub async fn delete(&self, ctx: &AuthContext, acl_id: AclId) -> Result<DirectoryAclDto, AppError> {
        ctx.require_admin_session()?;
        let row: AclRow = sqlx::query_as(
            r#"
            DELETE FROM directory_acls
            WHERE id = $1
            RETURNING
                id, path_prefix, subject_type, subject_role,
                subject_user_id, permission, created_at, updated_at
            "#,
        )
        .bind(acl_id.as_uuid())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "delete directory ACL"))?
        .ok_or_else(|| AppError::not_found("directory ACL rule not found"))?;

        Ok(row.into_rule()?.to_dto())
    }

    /// Explains the effective permission a target user holds on `raw_path` (admin only).
    pub async fn check(
        &self,
        ctx: &AuthContext,
        user_id: UserId,
        raw_path: &str,
    ) -> Result<PermissionCheckResponse, AppError> {
        ctx.require_admin_session()?;
        let normalized_path =
            normalize_fs_path(raw_path).map_err(|e| AppError::bad_request(e.to_string()))?;

        #[derive(sqlx::FromRow)]
        struct UserRow {
            id: Uuid,
            handle: String,
            role: String,
        }

        let user: UserRow =
            sqlx::query_as("SELECT id, handle, role FROM users WHERE id = $1")
                .bind(user_id.as_uuid())
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| map_db_err(e, "lookup user for permission check"))?
                .ok_or_else(|| AppError::not_found("user not found"))?;

        let role = Role::from_str(&user.role)
            .map_err(|e| AppError::internal(format!("invalid user role in db: {e}")))?;
        let resolved_path = crate::crypto::resolve_me_path(&normalized_path, &user.handle);
        let rules = self.load_rules_for_principal(role, user.id).await?;
        let eval = evaluate_permission_detailed(role, user.id, &user.handle, &resolved_path, &rules);

        Ok(PermissionCheckResponse {
            user_id,
            path: resolved_path,
            effective_permission: eval.permission,
            source: eval.source.to_owned(),
            matched_rule: eval.matched_rule.map(AclRule::to_dto),
        })
    }
}
