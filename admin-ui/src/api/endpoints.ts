import { apiRequest, getCachedEtag } from './client';
import type {
  AdminLogoutResponse,
  AdminMeResponse,
  AdminUsageResponse,
  ApiKeyDto,
  ApiKeyId,
  AuditLogDto,
  BucketDto,
  BucketId,
  CreateApiKeyRequest,
  CreateApiKeyResponse,
  CreateBucketRequest,
  DownloadUrlRequest,
  DownloadUrlResponse,
  FileDto,
  FileId,
  HealthResponse,
  JobDto,
  ListApiKeysParams,
  ListAuditLogsParams,
  ListBucketsParams,
  ListFilesParams,
  ListJobsParams,
  OidcConfigResponse,
  PageResponse,
  PatchBucketRequest,
  PatchFileRequest,
  UploadCompleteRequest,
  UploadId,
  UploadInitRequest,
  UploadInitResponse,
} from './types';

// ---------------------------------------------------------------------------
// Health
// ---------------------------------------------------------------------------

export function getHealthReady(): Promise<HealthResponse> {
  return apiRequest<HealthResponse>('/health/ready', {
    skipUnauthorizedHook: true,
  });
}

// ---------------------------------------------------------------------------
// Admin Auth & Telemetry
// ---------------------------------------------------------------------------

export function getOidcConfig(): Promise<OidcConfigResponse> {
  return apiRequest<OidcConfigResponse>('/v1/admin/auth/oidc/config', {
    skipUnauthorizedHook: true,
  });
}

export function adminLogout(): Promise<AdminLogoutResponse> {
  return apiRequest<AdminLogoutResponse>('/v1/admin/auth/logout', {
    method: 'POST',
    skipUnauthorizedHook: true,
  });
}

export function adminMe(): Promise<AdminMeResponse> {
  return apiRequest<AdminMeResponse>('/v1/admin/me', {
    skipUnauthorizedHook: true,
  });
}

export function getAdminUsage(): Promise<AdminUsageResponse> {
  return apiRequest<AdminUsageResponse>('/v1/admin/usage');
}

export function listAuditLogs(params: ListAuditLogsParams = {}): Promise<PageResponse<AuditLogDto>> {
  return apiRequest<PageResponse<AuditLogDto>>('/v1/admin/audit-logs', {
    query: {
      limit: params.limit ?? 50,
      cursor: params.cursor,
    },
  });
}

export function listJobs(params: ListJobsParams = {}): Promise<PageResponse<JobDto>> {
  return apiRequest<PageResponse<JobDto>>('/v1/admin/jobs', {
    query: {
      status: params.status || undefined,
      queue: params.queue || undefined,
      limit: params.limit ?? 50,
      cursor: params.cursor,
    },
  });
}

// ---------------------------------------------------------------------------
// Buckets
// ---------------------------------------------------------------------------

export function listBuckets(params: ListBucketsParams = {}): Promise<PageResponse<BucketDto>> {
  return apiRequest<PageResponse<BucketDto>>('/v1/buckets', {
    query: {
      limit: params.limit ?? 100,
      cursor: params.cursor,
    },
  });
}

export function getBucket(id: BucketId): Promise<BucketDto> {
  const path = `/v1/buckets/${encodeURIComponent(id)}`;
  return apiRequest<BucketDto>(path, { etagKey: path });
}

export function createBucket(body: CreateBucketRequest): Promise<BucketDto> {
  return apiRequest<BucketDto>('/v1/buckets', {
    method: 'POST',
    body,
  });
}

export function patchBucket(
  id: BucketId,
  body: PatchBucketRequest,
  version?: number,
): Promise<BucketDto> {
  const path = `/v1/buckets/${encodeURIComponent(id)}`;
  const ifMatch = getCachedEtag(path, version);
  return apiRequest<BucketDto>(path, {
    method: 'PATCH',
    body,
    headers: ifMatch ? { 'If-Match': ifMatch } : undefined,
    etagKey: path,
  });
}

export function deleteBucket(id: BucketId, version?: number): Promise<void> {
  const path = `/v1/buckets/${encodeURIComponent(id)}`;
  const ifMatch = getCachedEtag(path, version);
  return apiRequest<void>(path, {
    method: 'DELETE',
    headers: ifMatch ? { 'If-Match': ifMatch } : undefined,
  });
}

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

export function listFiles(params: ListFilesParams = {}): Promise<PageResponse<FileDto>> {
  return apiRequest<PageResponse<FileDto>>('/v1/files', {
    query: {
      bucket_id: params.bucket_id || undefined,
      prefix: params.prefix || undefined,
      status: params.status || undefined,
      limit: params.limit ?? 50,
      cursor: params.cursor,
    },
  });
}

export function getFile(id: FileId): Promise<FileDto> {
  const path = `/v1/files/${encodeURIComponent(id)}`;
  return apiRequest<FileDto>(path, { etagKey: path });
}

export function patchFile(
  id: FileId,
  body: PatchFileRequest,
  version?: number,
): Promise<FileDto> {
  const path = `/v1/files/${encodeURIComponent(id)}`;
  const ifMatch = getCachedEtag(path, version);
  return apiRequest<FileDto>(path, {
    method: 'PATCH',
    body,
    headers: ifMatch ? { 'If-Match': ifMatch } : undefined,
    etagKey: path,
  });
}

/** Triggers asynchronous hard deletion (`202 Accepted`). */
export function deleteFile(id: FileId): Promise<FileDto | undefined> {
  const path = `/v1/files/${encodeURIComponent(id)}`;
  return apiRequest<FileDto | undefined>(path, {
    method: 'DELETE',
  });
}

export function createDownloadUrl(
  id: FileId,
  body: DownloadUrlRequest = {},
): Promise<DownloadUrlResponse> {
  const path = `/v1/files/${encodeURIComponent(id)}/download-url`;
  return apiRequest<DownloadUrlResponse>(path, {
    method: 'POST',
    body,
  });
}

// ---------------------------------------------------------------------------
// Uploads (Direct Presigned PUT)
// ---------------------------------------------------------------------------

export function initUpload(body: UploadInitRequest): Promise<UploadInitResponse> {
  return apiRequest<UploadInitResponse>('/v1/uploads', {
    method: 'POST',
    body,
  });
}

export function completeUpload(
  uploadId: UploadId,
  body: UploadCompleteRequest = {},
): Promise<FileDto> {
  const path = `/v1/uploads/${encodeURIComponent(uploadId)}/complete`;
  return apiRequest<FileDto>(path, {
    method: 'POST',
    body,
  });
}

export function abortUpload(uploadId: UploadId): Promise<void> {
  const path = `/v1/uploads/${encodeURIComponent(uploadId)}`;
  return apiRequest<void>(path, {
    method: 'DELETE',
  });
}

// ---------------------------------------------------------------------------
// API Keys
// ---------------------------------------------------------------------------

export function listApiKeys(params: ListApiKeysParams = {}): Promise<PageResponse<ApiKeyDto>> {
  return apiRequest<PageResponse<ApiKeyDto>>('/v1/api-keys', {
    query: {
      limit: params.limit ?? 100,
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

export function revokeApiKey(id: ApiKeyId): Promise<void> {
  const path = `/v1/api-keys/${encodeURIComponent(id)}`;
  return apiRequest<void>(path, {
    method: 'DELETE',
  });
}
