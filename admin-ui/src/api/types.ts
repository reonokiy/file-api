/**
 * TypeScript API types derived directly from `src/api/schema.d.ts`
 * (generated from `spec/dist/openapi.yaml` via `pnpm --dir admin-ui run gen:api`).
 */

import type { components } from './schema';

type Schemas = components['schemas'];

// ---------------------------------------------------------------------------
// Prefixed Identifiers
// ---------------------------------------------------------------------------

export type AclId = Schemas['AclId'];
export type ApiKeyId = Schemas['ApiKeyId'];
export type NodeId = Schemas['NodeId'];
export type UploadId = Schemas['UploadId'];
export type UserId = Schemas['UserId'];

// ---------------------------------------------------------------------------
// Enums
// ---------------------------------------------------------------------------

export type AclSubjectType = Schemas['AclSubjectType'];
export type ActorType = Schemas['ActorType'];
export type ApiKeyEnvironment = Schemas['ApiKeyEnvironment'];
export type AuditOutcome = Schemas['AuditOutcome'];
export type ChecksumSource = Schemas['ChecksumSource'];
export type ContentDisposition = Schemas['ContentDisposition'];
export type DeletionReason = Schemas['DeletionReason'];
export type DeliveryMode = Schemas['DeliveryMode'];
export type JobStatus = Schemas['JobStatus'];
export type NetworkZone = Schemas['NetworkZone'];
export type NodeKind = Schemas['NodeKind'];
export type NodeStatus = Schemas['NodeStatus'];
export type Permission = Schemas['Permission'];
export type Role = Schemas['Role'];
export type UploadStatus = Schemas['UploadStatus'];

// ---------------------------------------------------------------------------
// Pagination & Errors
// ---------------------------------------------------------------------------

export type PageMeta = Schemas['PageMeta'];

export interface PageResponse<T> {
  data: T[];
  page: PageMeta;
}

export type FieldError = Schemas['FieldError'];
export type ProblemDetails = Schemas['ProblemDetails'];

// ---------------------------------------------------------------------------
// Auth & Users
// ---------------------------------------------------------------------------

export type OidcConfigResponse = Schemas['OidcConfigResponse'];
export type AuthMeResponse = Schemas['AuthMeResponse'];
export type LogoutResponse = Schemas['LogoutResponse'];
export type UserDto = Schemas['UserDto'];
export type PatchUserRequest = Schemas['PatchUserRequest'];

// ---------------------------------------------------------------------------
// Virtual Filesystem & Uploads
// ---------------------------------------------------------------------------

export type FsNodeDto = Schemas['FsNodeDto'];
export type FsListResponse = Schemas['FsListResponse'];
export type MkdirRequest = Schemas['MkdirRequest'];
export type MoveNodeRequest = Schemas['MoveNodeRequest'];
export type DeleteNodeResponse = Schemas['DeleteNodeResponse'];
export type DownloadUrlRequest = Schemas['DownloadUrlRequest'];
export type DownloadUrlResponse = Schemas['DownloadUrlResponse'];

export type UploadInitRequest = Schemas['UploadInitRequest'];
export type UploadInstruction = Schemas['UploadInstruction'];
export type UploadInitResponse = Schemas['UploadInitResponse'];
export type UploadCompleteRequest = Schemas['UploadCompleteRequest'];
export type UploadCompleteResponse = Schemas['UploadCompleteResponse'];
export type UploadSessionDto = Schemas['UploadSessionDto'];

// ---------------------------------------------------------------------------
// API Keys
// ---------------------------------------------------------------------------

export type ApiKeyDto = Schemas['ApiKeyDto'];
export type CreateApiKeyRequest = Schemas['CreateApiKeyRequest'];
export type CreateApiKeyResponse = Schemas['CreateApiKeyResponse'];

// ---------------------------------------------------------------------------
// ACLs, Quota, Usage, Audit & Jobs
// ---------------------------------------------------------------------------

export type DirectoryAclDto = Schemas['DirectoryAclDto'];
export type CreateDirectoryAclRequest = Schemas['CreateDirectoryAclRequest'];
export type PermissionCheckResponse = Schemas['PermissionCheckResponse'];
export type QuotaScopeDto = Schemas['QuotaScopeDto'];
export type CacheStatsDto = Schemas['CacheStatsDto'];
export type AdminUsageResponse = Schemas['AdminUsageResponse'];
export type AuditLogDto = Schemas['AuditLogDto'];
export type JobDto = Schemas['JobDto'];

/** Response shape for non-`/v1` `/health/live` and `/health/ready` probes. */
export interface HealthResponse {
  status: string;
  db?: string;
  storage?: string;
}

// ---------------------------------------------------------------------------
// Query Parameter Helpers
// ---------------------------------------------------------------------------

export interface ListFsParams {
  path?: string;
  limit?: number;
  cursor?: string;
}

export interface ListApiKeysParams {
  limit?: number;
  cursor?: string;
}

export interface ListUsersParams {
  limit?: number;
  cursor?: string;
}

export interface ListAclsParams {
  path_prefix?: string;
}

export interface PermissionCheckParams {
  user_id: UserId;
  path: string;
}

export interface ListAuditLogsParams {
  limit?: number;
  cursor?: string;
  resource_type?: string;
  resource_id?: string;
  resource_path?: string;
}

export interface ListJobsParams {
  status?: JobStatus | '';
  queue?: string;
  limit?: number;
  cursor?: string;
}
