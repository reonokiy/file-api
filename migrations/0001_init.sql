-- file-api MVP initial PostgreSQL schema.
-- All primary keys are application-generated UUIDv7 values.
-- Queue wakeups use PostgreSQL NOTIFY channel 'job_available' issued on enqueue.

CREATE TABLE projects (
    id uuid PRIMARY KEY,
    slug text UNIQUE NOT NULL,
    name text NOT NULL,
    quota_bytes bigint NOT NULL CHECK (quota_bytes >= 0),
    quota_max_file_bytes bigint NOT NULL CHECK (quota_max_file_bytes > 0),
    quota_file_count bigint NULL CHECK (quota_file_count IS NULL OR quota_file_count >= 0),
    max_concurrent_pending_uploads integer NOT NULL DEFAULT 50 CHECK (max_concurrent_pending_uploads > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE users (
    id uuid PRIMARY KEY,
    email text UNIQUE NOT NULL,
    password_hash text NOT NULL,
    display_name text NULL,
    is_active boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE project_members (
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role text NOT NULL CHECK (role IN ('owner', 'admin', 'developer', 'viewer')),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, user_id)
);

CREATE INDEX project_members_user_id_idx ON project_members (user_id);

CREATE TABLE user_sessions (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    token_hash bytea UNIQUE NOT NULL,
    csrf_token text NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz NULL,
    ip inet NULL,
    user_agent text NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX user_sessions_user_active_idx
    ON user_sessions (user_id, expires_at)
    WHERE revoked_at IS NULL;

CREATE TABLE api_keys (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name text NOT NULL,
    environment text NOT NULL CHECK (environment IN ('live', 'test')),
    prefix text NOT NULL,
    secret_hash bytea UNIQUE NOT NULL,
    scopes text[] NOT NULL DEFAULT '{}',
    -- NULL in SQL maps to ["*"] in the API (all buckets in project).
    allowed_bucket_ids uuid[] NULL,
    allowed_prefixes text[] NULL,
    expires_at timestamptz NULL,
    revoked_at timestamptz NULL,
    last_used_at timestamptz NULL,
    created_by_user_id uuid NULL REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX api_keys_project_idx ON api_keys (project_id, id DESC);

CREATE TABLE buckets (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    name text NOT NULL,
    storage_bucket_ref text NOT NULL,
    region text NOT NULL,
    visibility text NOT NULL CHECK (visibility IN ('private', 'public')),
    max_file_bytes bigint NOT NULL CHECK (max_file_bytes > 0),
    allowed_mime_types text[] NULL,
    default_ttl_seconds bigint NULL CHECK (default_ttl_seconds IS NULL OR default_ttl_seconds > 0),
    cors_origins text[] NOT NULL DEFAULT '{}',
    path_uniqueness boolean NOT NULL DEFAULT false,
    version integer NOT NULL DEFAULT 1 CHECK (version > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (project_id, name)
);

CREATE INDEX buckets_project_id_idx ON buckets (project_id, id DESC);

CREATE TABLE files (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    bucket_id uuid NOT NULL REFERENCES buckets(id) ON DELETE RESTRICT,
    storage_bucket_ref text NOT NULL,
    object_key text UNIQUE NOT NULL,
    storage_version_id text NULL,
    path text NULL,
    unique_path_key text NULL,
    filename text NOT NULL,
    content_type text NOT NULL,
    size_bytes bigint NOT NULL CHECK (size_bytes >= 0),
    etag text NULL,
    checksum_sha256 text NULL,
    checksum_verified boolean NOT NULL DEFAULT false,
    checksum_source text NULL CHECK (
        checksum_source IS NULL
        OR checksum_source IN ('client_declared', 'verified_async', 'verified_proxy')
    ),
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    status text NOT NULL CHECK (status IN ('pending', 'ready', 'deleting', 'deleted')),
    deletion_reason text NULL CHECK (
        deletion_reason IS NULL
        OR deletion_reason IN (
            'user_deleted',
            'expired',
            'upload_aborted',
            'upload_expired',
            'policy_violation',
            'quota_mismatch'
        )
    ),
    version integer NOT NULL DEFAULT 1 CHECK (version > 0),
    expires_at timestamptz NULL,
    created_by_type text NOT NULL CHECK (
        created_by_type IN ('user', 'api_key', 'client_token', 'system')
    ),
    created_by_id uuid NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    deleted_at timestamptz NULL
);

CREATE UNIQUE INDEX files_bucket_unique_path_idx
    ON files (bucket_id, unique_path_key)
    WHERE unique_path_key IS NOT NULL AND status IN ('pending', 'ready');

CREATE INDEX files_project_bucket_status_idx
    ON files (project_id, bucket_id, status, id DESC);

CREATE INDEX files_expires_at_idx
    ON files (expires_at)
    WHERE status = 'ready' AND expires_at IS NOT NULL;

CREATE INDEX files_deleting_idx
    ON files (updated_at)
    WHERE status = 'deleting';

CREATE TABLE upload_sessions (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    bucket_id uuid NOT NULL REFERENCES buckets(id) ON DELETE RESTRICT,
    file_id uuid NOT NULL UNIQUE REFERENCES files(id) ON DELETE CASCADE,
    storage_bucket_ref text NOT NULL,
    mode text NOT NULL CHECK (mode IN ('single', 'multipart', 'proxy')),
    staging_key text UNIQUE NOT NULL,
    object_key text NOT NULL,
    declared_size_bytes bigint NOT NULL CHECK (declared_size_bytes >= 0),
    declared_content_type text NOT NULL,
    declared_sha256 text NULL,
    status text NOT NULL CHECK (
        status IN ('pending', 'completing', 'completed', 'aborted', 'expired')
    ),
    expires_at timestamptz NOT NULL,
    completing_lease_until timestamptz NULL,
    s3_upload_id text NULL,
    created_by_type text NOT NULL CHECK (
        created_by_type IN ('user', 'api_key', 'client_token', 'system')
    ),
    created_by_id uuid NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    completed_at timestamptz NULL
);

CREATE INDEX upload_sessions_cleanup_idx
    ON upload_sessions (status, expires_at, completing_lease_until)
    WHERE status IN ('pending', 'completing');

CREATE TABLE quota_usage (
    project_id uuid PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
    used_bytes bigint NOT NULL DEFAULT 0 CHECK (used_bytes >= 0),
    reserved_bytes bigint NOT NULL DEFAULT 0 CHECK (reserved_bytes >= 0),
    file_count bigint NOT NULL DEFAULT 0 CHECK (file_count >= 0),
    reserved_file_count bigint NOT NULL DEFAULT 0 CHECK (reserved_file_count >= 0),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE quota_ledger (
    id uuid PRIMARY KEY,
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    file_id uuid NULL,
    upload_id uuid NULL,
    reason text NOT NULL,
    delta_used_bytes bigint NOT NULL DEFAULT 0,
    delta_reserved_bytes bigint NOT NULL DEFAULT 0,
    delta_file_count bigint NOT NULL DEFAULT 0,
    delta_reserved_file_count bigint NOT NULL DEFAULT 0,
    idempotency_key text UNIQUE NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX quota_ledger_project_created_idx
    ON quota_ledger (project_id, created_at DESC);

CREATE TABLE idempotency_keys (
    project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    key text NOT NULL,
    request_method text NOT NULL,
    request_path text NOT NULL,
    request_hash bytea NOT NULL,
    status_code integer NULL,
    response_body jsonb NULL,
    response_headers jsonb NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (project_id, key)
);

CREATE INDEX idempotency_keys_expires_at_idx ON idempotency_keys (expires_at);

CREATE TABLE audit_logs (
    id uuid PRIMARY KEY,
    project_id uuid NULL REFERENCES projects(id) ON DELETE SET NULL,
    actor_type text NOT NULL CHECK (
        actor_type IN ('user', 'api_key', 'client_token', 'system')
    ),
    actor_id uuid NULL,
    action text NOT NULL,
    resource_type text NOT NULL,
    resource_id uuid NULL,
    request_id text NULL,
    ip inet NULL,
    user_agent text NULL,
    diff jsonb NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX audit_logs_project_created_idx
    ON audit_logs (project_id, created_at DESC);

CREATE INDEX audit_logs_resource_created_idx
    ON audit_logs (resource_type, resource_id, created_at DESC);

CREATE TABLE jobs (
    id uuid PRIMARY KEY,
    queue text NOT NULL,
    payload jsonb NOT NULL,
    status text NOT NULL CHECK (status IN ('pending', 'running', 'done', 'dead')),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts integer NOT NULL DEFAULT 10 CHECK (max_attempts > 0),
    run_at timestamptz NOT NULL DEFAULT now(),
    locked_by text NULL,
    locked_until timestamptz NULL,
    idempotency_key text UNIQUE NULL,
    last_error text NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX jobs_pending_idx
    ON jobs (queue, status, run_at)
    WHERE status = 'pending';

CREATE INDEX jobs_running_locked_idx
    ON jobs (locked_until)
    WHERE status = 'running';
