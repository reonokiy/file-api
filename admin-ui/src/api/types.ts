/**
 * Handwritten TypeScript definitions mirroring `crates/api-types/src/` 1:1.
 * Once Wave 3 exports `spec/dist/openapi.yaml`, run `pnpm --dir admin-ui run gen:api`
 * to generate strict types in `src/api/schema.d.ts`.
 */

// ---------------------------------------------------------------------------
// Prefixed UUIDv7 Identifiers (`crates/api-types/src/ids.rs`)
// ---------------------------------------------------------------------------

export type ProjectId = `proj_${string}`;
export type UserId = `usr_${string}`;
export type ApiKeyId = `key_${string}`;
export type BucketId = `bkt_${string}`;
export type FileId = `file_${string}`;
export type UploadId = `upl_${string}`;
export type RequestId = `req_${string}`;

// ---------------------------------------------------------------------------
// Enums (`crates/api-types/src/enums.rs`)
// ---------------------------------------------------------------------------

export type FileStatus = 'pending' | 'ready' | 'deleting' | 'deleted';

export type DeletionReason =
  | 'user_deleted'
  | 'expired'
  | 'upload_aborted'
  | 'upload_expired'
  | 'policy_violation'
  | 'quota_mismatch';

export type ChecksumSource = 'client_declared' | 'verified_async' | 'verified_proxy';

export type Visibility = 'private' | 'public';

export type UploadMode = 'single' | 'multipart' | 'proxy';

export type UploadStatus = 'pending' | 'completing' | 'completed' | 'aborted' | 'expired';

export type DeliveryMode = 'cache' | 'direct';

export type Role = 'owner' | 'admin' | 'developer' | 'viewer';

export type ActorType = 'user' | 'api_key' | 'client_token' | 'system';

export type ApiKeyEnvironment = 'live' | 'test';

export type JobStatus = 'pending' | 'running' | 'done' | 'dead';

export type ContentDisposition = 'inline' | 'attachment';

// ---------------------------------------------------------------------------
// Pagination (`crates/api-types/src/pagination.rs`)
// ---------------------------------------------------------------------------

export interface PageMeta {
  next_cursor?: string;
  has_more: boolean;
  limit: number;
}

export interface PageResponse<T> {
  data: T[];
  page: PageMeta;
}

// ---------------------------------------------------------------------------
// RFC 9457 Errors (`crates/api-types/src/error.rs`)
// ---------------------------------------------------------------------------

export interface FieldError {
  field: string;
  code: string;
  message: string;
}

export interface ProblemDetails {
  type: string;
  title: string;
  status: number;
  detail?: string;
  instance?: string;
  code: string;
  retryable: boolean;
  request_id?: string;
  errors?: FieldError[];
}

// ---------------------------------------------------------------------------
// Buckets (`crates/api-types/src/dto.rs`)
// ---------------------------------------------------------------------------

export interface BucketDto {
  id: BucketId;
  project_id: ProjectId;
  name: string;
  region: string;
  visibility: Visibility;
  max_file_bytes: number;
  allowed_mime_types?: string[];
  default_ttl_seconds?: number;
  cors_origins: string[];
  path_uniqueness: boolean;
  version: number;
  created_at: string;
  updated_at: string;
}

export interface CreateBucketRequest {
  name: string;
  region?: string;
  visibility: Visibility;
  max_file_bytes?: number;
  allowed_mime_types?: string[];
  default_ttl_seconds?: number;
  cors_origins: string[];
  path_uniqueness: boolean;
}

export interface PatchBucketRequest {
  max_file_bytes?: number;
  allowed_mime_types?: string[];
  default_ttl_seconds?: number;
  cors_origins?: string[];
  path_uniqueness?: boolean;
}

// ---------------------------------------------------------------------------
// Files (`crates/api-types/src/dto.rs`)
// ---------------------------------------------------------------------------

export interface FileDto {
  id: FileId;
  project_id: ProjectId;
  bucket_id: BucketId;
  path?: string;
  filename: string;
  content_type: string;
  size_bytes: number;
  etag?: string;
  checksum_sha256?: string;
  checksum_verified: boolean;
  checksum_source?: ChecksumSource;
  metadata: Record<string, unknown>;
  status: FileStatus;
  deletion_reason?: DeletionReason;
  version: number;
  expires_at?: string;
  created_by_type: ActorType;
  created_by_id?: string;
  created_at: string;
  updated_at: string;
  deleted_at?: string;
}

export interface PatchFileRequest {
  filename?: string;
  metadata?: Record<string, unknown>;
  expires_at?: string;
  /** Disallowed in MVP; server responds with 422 if supplied. */
  visibility?: Visibility;
}

// ---------------------------------------------------------------------------
// Uploads (`crates/api-types/src/dto.rs`)
// ---------------------------------------------------------------------------

export interface UploadInitRequest {
  bucket_id: BucketId;
  filename: string;
  path?: string;
  content_type: string;
  size_bytes: number;
  checksum_sha256?: string;
  ttl_seconds?: number;
  metadata?: Record<string, unknown>;
  mode?: UploadMode;
}

export type UploadInstruction =
  | {
      mode: 'single';
      method: string;
      url: string;
      /** Headers to send on the PUT request (never includes Content-Length). */
      headers: Record<string, string>;
      expires_at: string;
    }
  | {
      mode: 'multipart';
      part_size_bytes: number;
      total_parts: number;
      expires_at: string;
    };

export interface UploadInitResponse {
  upload_id: UploadId;
  file_id: FileId;
  status: UploadStatus;
  upload: UploadInstruction;
}

export interface UploadCompleteRequest {
  checksum_sha256?: string;
  etag?: string;
}

export interface UploadSessionDto {
  id: UploadId;
  project_id: ProjectId;
  bucket_id: BucketId;
  file_id: FileId;
  mode: UploadMode;
  declared_size_bytes: number;
  declared_content_type: string;
  status: UploadStatus;
  expires_at: string;
  created_at: string;
  updated_at: string;
  completed_at?: string;
}

// ---------------------------------------------------------------------------
// Downloads (`crates/api-types/src/dto.rs`)
// ---------------------------------------------------------------------------

export interface DownloadUrlRequest {
  ttl_seconds?: number;
  disposition?: ContentDisposition;
  filename?: string;
}

export interface DownloadUrlResponse {
  url: string;
  expires_at: string;
  method: string;
  delivery?: DeliveryMode;
}

// ---------------------------------------------------------------------------
// API Keys (`crates/api-types/src/dto.rs`)
// ---------------------------------------------------------------------------

export interface ApiKeyDto {
  id: ApiKeyId;
  project_id: ProjectId;
  name: string;
  environment: ApiKeyEnvironment;
  prefix: string;
  scopes: string[];
  /** `["*"]` represents access to all buckets in the project (SQL NULL). */
  allowed_bucket_ids: string[];
  allowed_prefixes?: string[];
  expires_at?: string;
  revoked_at?: string;
  last_used_at?: string;
  created_at: string;
  updated_at: string;
}

export interface CreateApiKeyRequest {
  name: string;
  environment: ApiKeyEnvironment;
  scopes: string[];
  /** Omit or pass `["*"]` to allow all buckets in the project. */
  allowed_bucket_ids?: string[];
  allowed_prefixes?: string[];
  expires_at?: string;
}

export interface CreateApiKeyResponse {
  api_key: ApiKeyDto;
  /** Full plaintext secret (`fapi_{live|test}_{prefix}_{secret}`). Returned only once. */
  secret: string;
}

export interface PatchApiKeyRequest {
  name?: string;
  scopes?: string[];
  allowed_bucket_ids?: string[];
  allowed_prefixes?: string[];
  expires_at?: string;
}

// ---------------------------------------------------------------------------
// Quota, Usage & Admin (`crates/api-types/src/dto.rs`)
// ---------------------------------------------------------------------------

export interface QuotaUsageDto {
  project_id: ProjectId;
  quota_bytes: number;
  quota_file_count?: number;
  quota_max_file_bytes: number;
  max_concurrent_pending_uploads: number;
  used_bytes: number;
  reserved_bytes: number;
  file_count: number;
  reserved_file_count: number;
  deleting_file_count: number;
  updated_at: string;
}

export interface CacheStatsDto {
  hits: number;
  misses: number;
  inflight_downloads: number;
  max_inflight_downloads: number;
  max_object_bytes: number;
}

export interface AdminUsageResponse {
  quota: QuotaUsageDto;
  cache: CacheStatsDto;
  bucket_count: number;
  active_api_key_count: number;
}

export interface OidcConfigResponse {
  enabled: boolean;
  provider_name: string;
  authorize_url: string;
}

export interface AdminLogoutResponse {
  end_session_url?: string;
}

export interface AdminMeResponse {
  user_id: UserId;
  email: string;
  display_name?: string;
  project_id: ProjectId;
  project_slug: string;
  project_name: string;
  role: Role;
  csrf_token: string;
}

export interface AuditLogDto {
  id: string;
  project_id?: ProjectId;
  actor_type: ActorType;
  actor_id?: string;
  action: string;
  resource_type: string;
  resource_id?: string;
  request_id?: string;
  ip?: string;
  user_agent?: string;
  diff?: Record<string, unknown>;
  created_at: string;
}

export interface JobDto {
  id: string;
  queue: string;
  payload: Record<string, unknown>;
  status: JobStatus;
  attempts: number;
  max_attempts: number;
  run_at: string;
  locked_by?: string;
  locked_until?: string;
  last_error?: string;
  created_at: string;
  updated_at: string;
}

export interface HealthResponse {
  status: string;
  db?: string;
  storage?: string;
}

// ---------------------------------------------------------------------------
// Query Parameter Helpers
// ---------------------------------------------------------------------------

export interface ListFilesParams {
  bucket_id?: string;
  prefix?: string;
  status?: FileStatus | '';
  limit?: number;
  cursor?: string;
}

export interface ListBucketsParams {
  limit?: number;
  cursor?: string;
}

export interface ListApiKeysParams {
  limit?: number;
  cursor?: string;
}

export interface ListAuditLogsParams {
  limit?: number;
  cursor?: string;
}

export interface ListJobsParams {
  status?: JobStatus | '';
  queue?: string;
  limit?: number;
  cursor?: string;
}
