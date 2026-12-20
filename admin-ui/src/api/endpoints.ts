import { apiRequest, buildQueryString } from './client';
import type {
  AclId,
  AdminUsageResponse,
  ApiKeyDto,
  ApiKeyId,
  AuditLogDto,
  AuthMeResponse,
  CreateApiKeyRequest,
  CreateApiKeyResponse,
  CreateDirectoryAclRequest,
  DeleteNodeResponse,
  DirectoryAclDto,
  DownloadUrlRequest,
  DownloadUrlResponse,
  FsListResponse,
  FsNodeDto,
  HealthResponse,
  JobDto,
  ListAclsParams,
  ListApiKeysParams,
  ListAuditLogsParams,
  ListFsParams,
  ListJobsParams,
  ListUsersParams,
  LogoutResponse,
  MkdirRequest,
  MoveNodeRequest,
  OidcConfigResponse,
  PageResponse,
  PatchUserRequest,
  PermissionCheckParams,
  PermissionCheckResponse,
  UploadCompleteRequest,
  UploadCompleteResponse,
  UploadId,
  UploadInitRequest,
  UploadInitResponse,
  UploadSessionDto,
  UserDto,
  UserId,
} from './types';

// ---------------------------------------------------------------------------
// Health
// ---------------------------------------------------------------------------

export function getHealthReady(): Promise<HealthResponse> {
  return apiRequest<HealthResponse>('/health/ready', { skipUnauthorizedHook: true });
}

// ---------------------------------------------------------------------------
// Auth (OIDC-only for both admin and member)
// ---------------------------------------------------------------------------

export function getOidcConfig(): Promise<OidcConfigResponse> {
  return apiRequest<OidcConfigResponse>('/v1/auth/oidc/config', { skipUnauthorizedHook: true });
}

export function authMe(): Promise<AuthMeResponse> {
  return apiRequest<AuthMeResponse>('/v1/auth/me', { skipUnauthorizedHook: true });
}

export function authLogout(): Promise<LogoutResponse> {
  return apiRequest<LogoutResponse>('/v1/auth/logout', { method: 'POST' });
}

// ---------------------------------------------------------------------------
// Virtual Filesystem (`/v1/fs/*`)
// ---------------------------------------------------------------------------

export function listFs(params: ListFsParams = {}): Promise<FsListResponse> {
  return apiRequest<FsListResponse>('/v1/fs/list', {
    query: {
      path: params.path || '/',
      limit: params.limit,
      cursor: params.cursor,
    },
  });
}

export function statFs(path: string): Promise<FsNodeDto> {
  return apiRequest<FsNodeDto>('/v1/fs/stat', {
    query: { path },
    etagKey: `fs:${path}`,
  });
}

export function mkdirFs(body: MkdirRequest): Promise<FsNodeDto> {
  return apiRequest<FsNodeDto>('/v1/fs/mkdir', {
    method: 'POST',
    body,
  });
}

export function moveFs(body: MoveNodeRequest): Promise<FsNodeDto> {
  return apiRequest<FsNodeDto>('/v1/fs/move', {
    method: 'POST',
    body,
  });
}

export function deleteFs(path: string, recursive = false): Promise<DeleteNodeResponse> {
  return apiRequest<DeleteNodeResponse>('/v1/fs', {
    method: 'DELETE',
    query: { path, recursive: recursive ? true : undefined },
  });
}

export function createDownloadUrl(body: DownloadUrlRequest): Promise<DownloadUrlResponse> {
  return apiRequest<DownloadUrlResponse>('/v1/fs/download-url', {
    method: 'POST',
    body,
  });
}

/** Same-origin download URL for small files or browser-triggered downloads. */
export function buildFsContentUrl(
  path: string,
  options: { disposition?: 'attachment' | 'inline'; filename?: string } = {},
): string {
  return `/v1/fs/content${buildQueryString({
    path,
    disposition: options.disposition,
    filename: options.filename,
  })}`;
}

// ---------------------------------------------------------------------------
// Direct Presigned PUT Uploads (`/v1/fs/uploads/*`)
// ---------------------------------------------------------------------------

export function initUpload(body: UploadInitRequest): Promise<UploadInitResponse> {
  return apiRequest<UploadInitResponse>('/v1/fs/uploads', {
    method: 'POST',
    body,
  });
}

export function getUpload(uploadId: UploadId): Promise<UploadSessionDto> {
  return apiRequest<UploadSessionDto>(`/v1/fs/uploads/${encodeURIComponent(uploadId)}`);
}

export function completeUpload(
  uploadId: UploadId,
  body: UploadCompleteRequest = {},
): Promise<UploadCompleteResponse> {
  return apiRequest<UploadCompleteResponse>(
    `/v1/fs/uploads/${encodeURIComponent(uploadId)}/complete`,
    {
      method: 'POST',
      body,
    },
  );
}

export function abortUpload(uploadId: UploadId): Promise<UploadSessionDto> {
  return apiRequest<UploadSessionDto>(
    `/v1/fs/uploads/${encodeURIComponent(uploadId)}/abort`,
    {
      method: 'POST',
    },
  );
}

// ---------------------------------------------------------------------------
// User-Owned API Keys (`/v1/api-keys`)
// ---------------------------------------------------------------------------

export function listApiKeys(params: ListApiKeysParams = {}): Promise<PageResponse<ApiKeyDto>> {
  return apiRequest<PageResponse<ApiKeyDto>>('/v1/api-keys', {
    query: {
      limit: params.limit,
      cursor: params.cursor,
    },
  });
}

export function createApiKey(body: CreateApiKeyRequest): Promise<CreateApiKeyResponse> {
  return apiRequest<CreateApiKeyResponse>('/v1/api-keys', {
    method: 'POST',
    body,
  });
}

export function revokeApiKey(keyId: ApiKeyId): Promise<void> {
  return apiRequest<void>(`/v1/api-keys/${encodeURIComponent(keyId)}`, {
    method: 'DELETE',
  });
}

// ---------------------------------------------------------------------------
// Admin Control Plane (`/v1/admin/*`)
// ---------------------------------------------------------------------------

export function listAdminUsers(params: ListUsersParams = {}): Promise<PageResponse<UserDto>> {
  return apiRequest<PageResponse<UserDto>>('/v1/admin/users', {
    query: {
      limit: params.limit,
      cursor: params.cursor,
    },
  });
}

export function patchAdminUser(userId: UserId, body: PatchUserRequest): Promise<UserDto> {
  return apiRequest<UserDto>(`/v1/admin/users/${encodeURIComponent(userId)}`, {
    method: 'PATCH',
    body,
  });
}

export function listAdminAcls(params: ListAclsParams = {}): Promise<DirectoryAclDto[]> {
  return apiRequest<DirectoryAclDto[]>('/v1/admin/acls', {
    query: {
      path_prefix: params.path_prefix,
    },
  });
}

export function createAdminAcl(body: CreateDirectoryAclRequest): Promise<DirectoryAclDto> {
  return apiRequest<DirectoryAclDto>('/v1/admin/acls', {
    method: 'POST',
    body,
  });
}

export function deleteAdminAcl(aclId: AclId): Promise<void> {
  return apiRequest<void>(`/v1/admin/acls/${encodeURIComponent(aclId)}`, {
    method: 'DELETE',
  });
}

export function checkAdminPermission(
  params: PermissionCheckParams,
): Promise<PermissionCheckResponse> {
  return apiRequest<PermissionCheckResponse>('/v1/admin/permissions/check', {
    query: {
      user_id: params.user_id,
      path: params.path,
    },
  });
}

export function getAdminUsage(): Promise<AdminUsageResponse> {
  return apiRequest<AdminUsageResponse>('/v1/admin/usage');
}

export function listAuditLogs(
  params: ListAuditLogsParams = {},
): Promise<PageResponse<AuditLogDto>> {
  return apiRequest<PageResponse<AuditLogDto>>('/v1/admin/audit-logs', {
    query: {
      limit: params.limit,
      cursor: params.cursor,
      resource_type: params.resource_type,
      resource_id: params.resource_id,
      resource_path: params.resource_path,
    },
  });
}

export function listJobs(params: ListJobsParams = {}): Promise<PageResponse<JobDto>> {
  return apiRequest<PageResponse<JobDto>>('/v1/admin/jobs', {
    query: {
      status: params.status || undefined,
      queue: params.queue,
      limit: params.limit,
      cursor: params.cursor,
    },
  });
}
