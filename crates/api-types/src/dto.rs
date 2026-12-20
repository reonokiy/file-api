use crate::enums::{
    AclSubjectType, ActorType, ApiKeyEnvironment, AuditOutcome, ChecksumSource, ContentDisposition,
    DeletionReason, DeliveryMode, JobStatus, NetworkZone, NodeKind, NodeStatus, Permission, Role,
    UploadStatus,
};
use crate::ids::{AclId, ApiKeyId, NodeId, UploadId, UserId};
use crate::pagination::PageMeta;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use utoipa::ToSchema;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Virtual Filesystem Nodes
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct FsNodeDto {
    pub id: NodeId,
    pub kind: NodeKind,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_path: Option<String>,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_user_id: Option<UserId>,
    pub is_system: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    pub size_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checksum_sha256: Option<String>,
    pub checksum_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checksum_source: Option<ChecksumSource>,
    pub metadata: serde_json::Value,
    pub status: NodeStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deletion_reason: Option<DeletionReason>,
    pub version: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct FsListResponse {
    pub path: String,
    pub effective_permission: Permission,
    pub data: Vec<FsNodeDto>,
    pub page: PageMeta,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct MkdirRequest {
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct MoveNodeRequest {
    pub from_path: String,
    pub to_path: String,
    #[serde(default)]
    pub overwrite: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DeleteNodeResponse {
    pub path: String,
    pub deleted_nodes: u64,
    pub deleted_files: u64,
    pub status: NodeStatus,
}

// ---------------------------------------------------------------------------
// Uploads (Direct Presigned PUT)
// ---------------------------------------------------------------------------

const fn default_overwrite_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct UploadInitRequest {
    pub path: String,
    pub size_bytes: u64,
    /// Optional MIME type; inferred from `path` via `mime_guess` (fallback `application/octet-stream`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    /// Defaults to `true` (atomically replaces an existing file at `path`).
    #[serde(default = "default_overwrite_true")]
    pub overwrite: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checksum_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
    #[serde(default)]
    pub metadata: Option<serde_json::Value>,
}

/// Discriminated upload instruction returned by `POST /v1/fs/uploads`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum UploadInstruction {
    Single {
        method: String,
        url: String,
        /// Headers the client MUST send on the PUT request (never includes `Content-Length`).
        headers: BTreeMap<String, String>,
        expires_at: DateTime<Utc>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct UploadInitResponse {
    pub upload_id: UploadId,
    pub target_path: String,
    pub content_type: String,
    pub overwrite: bool,
    pub status: UploadStatus,
    pub upload: UploadInstruction,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct UploadCompleteRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checksum_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct UploadCompleteResponse {
    pub node: FsNodeDto,
    pub overwritten: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct UploadSessionDto {
    pub id: UploadId,
    pub user_id: UserId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_id: Option<NodeId>,
    pub target_path: String,
    pub overwrite: bool,
    pub declared_size_bytes: u64,
    pub declared_content_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declared_checksum_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
    pub status: UploadStatus,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<DateTime<Utc>>,
}

// ---------------------------------------------------------------------------
// Downloads
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DownloadUrlRequest {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disposition: Option<ContentDisposition>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DownloadUrlResponse {
    pub url: String,
    pub expires_at: DateTime<Utc>,
    pub method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivery: Option<DeliveryMode>,
}

// ---------------------------------------------------------------------------
// Directory ACLs & Permission Checks
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct DirectoryAclDto {
    pub id: AclId,
    pub path_prefix: String,
    pub subject_type: AclSubjectType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_role: Option<Role>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_user_id: Option<UserId>,
    pub permission: Permission,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CreateDirectoryAclRequest {
    pub path_prefix: String,
    pub subject_type: AclSubjectType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_role: Option<Role>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_user_id: Option<UserId>,
    pub permission: Permission,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PermissionCheckResponse {
    pub user_id: UserId,
    pub path: String,
    pub effective_permission: Permission,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_rule: Option<DirectoryAclDto>,
}

// ---------------------------------------------------------------------------
// Users & Auth
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct UserDto {
    pub id: UserId,
    pub email: String,
    pub handle: String,
    pub home_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub role: Role,
    pub is_active: bool,
    pub email_verified: bool,
    pub quota_bytes: u64,
    pub used_bytes: u64,
    pub reserved_bytes: u64,
    pub file_count: u64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PatchUserRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<Role>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_active: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quota_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct OidcConfigResponse {
    pub enabled: bool,
    pub provider_name: String,
    pub authorize_url: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct LogoutResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_session_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AuthMeResponse {
    pub user_id: UserId,
    pub email: String,
    pub handle: String,
    pub home_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub role: Role,
    pub quota_bytes: u64,
    pub used_bytes: u64,
    pub reserved_bytes: u64,
    pub file_count: u64,
    pub csrf_token: String,
    pub network_zone: NetworkZone,
    pub public_api_base_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub internal_api_base_url: Option<String>,
}

// ---------------------------------------------------------------------------
// API Keys
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ApiKeyDto {
    pub id: ApiKeyId,
    pub user_id: UserId,
    pub name: String,
    pub environment: ApiKeyEnvironment,
    pub prefix: String,
    pub permission: Permission,
    /// Empty array means no extra prefix restriction beyond the owning user's effective permission.
    pub allowed_prefixes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CreateApiKeyRequest {
    pub name: String,
    #[serde(default = "default_api_key_env")]
    pub environment: ApiKeyEnvironment,
    /// Must be `read` or `write`.
    pub permission: Permission,
    /// Optional directory prefix allowlist; empty means no extra restriction beyond owning user.
    #[serde(default)]
    pub allowed_prefixes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

const fn default_api_key_env() -> ApiKeyEnvironment {
    ApiKeyEnvironment::Live
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CreateApiKeyResponse {
    pub api_key: ApiKeyDto,
    /// Full plaintext secret (`fapi_{live|test}_{prefix}_{secret}`). Returned only once on creation.
    pub secret: String,
}

// ---------------------------------------------------------------------------
// Quota, Usage, Audit, Jobs & Health
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct QuotaScopeDto {
    pub scope_key: String,
    pub quota_bytes: u64,
    pub used_bytes: u64,
    pub reserved_bytes: u64,
    pub file_count: u64,
    pub reserved_file_count: u64,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CacheStatsDto {
    pub hits: u64,
    pub misses: u64,
    pub inflight_downloads: u64,
    pub max_inflight_downloads: u64,
    pub max_object_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AdminUsageResponse {
    pub system_quota: QuotaScopeDto,
    pub cache: CacheStatsDto,
    pub storage_bucket: String,
    pub user_count: u64,
    pub active_user_count: u64,
    pub active_api_key_count: u64,
    pub active_file_count: u64,
    pub active_dir_count: u64,
    pub deleting_node_count: u64,
    pub acl_rule_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AuditLogDto {
    pub id: Uuid,
    pub actor_type: ActorType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<Uuid>,
    pub action: String,
    pub resource_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_path: Option<String>,
    pub outcome: AuditOutcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct JobDto {
    pub id: Uuid,
    pub queue: String,
    pub payload: serde_json::Value,
    pub status: JobStatus,
    pub attempts: i32,
    pub max_attempts: i32,
    pub run_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locked_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locked_until: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct HealthResponse {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub db: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage: Option<String>,
}
