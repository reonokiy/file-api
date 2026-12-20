-- file-api VFS PostgreSQL schema (single physical bucket, directory-based ACLs, OIDC-only auth).
-- All primary keys are application-generated UUIDv7 values.
-- Queue wakeups use PostgreSQL NOTIFY channel 'job_available' issued on enqueue.

CREATE TABLE users (
    id uuid PRIMARY KEY,
    email text UNIQUE NOT NULL,
    handle text UNIQUE NOT NULL,
    display_name text NULL,
    role text NOT NULL CHECK (role IN ('admin', 'member')),
    is_active boolean NOT NULL DEFAULT true,
    oidc_issuer text NULL,
    oidc_subject text NULL,
    email_verified boolean NOT NULL DEFAULT false,
    quota_bytes bigint NOT NULL CHECK (quota_bytes >= 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX users_oidc_identity_idx
    ON users (oidc_issuer, oidc_subject)
    WHERE oidc_issuer IS NOT NULL AND oidc_subject IS NOT NULL;

CREATE TABLE user_sessions (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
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

CREATE TABLE oidc_auth_states (
    state_hash bytea PRIMARY KEY,
    browser_binding_hash bytea NOT NULL,
    nonce text NOT NULL,
    pkce_verifier text NOT NULL,
    redirect_to text NOT NULL DEFAULT '/',
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX oidc_auth_states_expires_idx
    ON oidc_auth_states (expires_at);

CREATE TABLE api_keys (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name text NOT NULL,
    environment text NOT NULL DEFAULT 'live' CHECK (environment IN ('live', 'test')),
    prefix text NOT NULL,
    secret_hash bytea UNIQUE NOT NULL,
    permission text NOT NULL CHECK (permission IN ('read', 'write')),
    -- Empty array means no extra prefix restriction beyond the owning user's effective permissions.
    allowed_prefixes text[] NOT NULL DEFAULT '{}',
    expires_at timestamptz NULL,
    revoked_at timestamptz NULL,
    last_used_at timestamptz NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX api_keys_user_idx ON api_keys (user_id, id DESC);
CREATE INDEX api_keys_lookup_idx ON api_keys (prefix, environment);

CREATE TABLE directory_acls (
    id uuid PRIMARY KEY,
    path_prefix text NOT NULL,
    subject_type text NOT NULL CHECK (subject_type IN ('role', 'user')),
    subject_role text NULL CHECK (subject_role IS NULL OR subject_role IN ('admin', 'member')),
    subject_user_id uuid NULL REFERENCES users(id) ON DELETE CASCADE,
    permission text NOT NULL CHECK (permission IN ('none', 'read', 'write')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK (
        (subject_type = 'role' AND subject_role IS NOT NULL AND subject_user_id IS NULL)
        OR (subject_type = 'user' AND subject_user_id IS NOT NULL AND subject_role IS NULL)
    )
);

CREATE UNIQUE INDEX directory_acls_role_unique_idx
    ON directory_acls (path_prefix, subject_role)
    WHERE subject_type = 'role';

CREATE UNIQUE INDEX directory_acls_user_unique_idx
    ON directory_acls (path_prefix, subject_user_id)
    WHERE subject_type = 'user';

CREATE INDEX directory_acls_user_idx
    ON directory_acls (subject_user_id)
    WHERE subject_user_id IS NOT NULL;

CREATE TABLE fs_nodes (
    id uuid PRIMARY KEY,
    kind text NOT NULL CHECK (kind IN ('dir', 'file')),
    path text NOT NULL,
    parent_path text NULL,
    name text NOT NULL,
    owner_user_id uuid NULL REFERENCES users(id) ON DELETE SET NULL,
    is_system boolean NOT NULL DEFAULT false,
    storage_bucket text NULL,
    object_key text UNIQUE NULL,
    storage_version_id text NULL,
    content_type text NULL,
    size_bytes bigint NOT NULL DEFAULT 0 CHECK (size_bytes >= 0),
    etag text NULL,
    checksum_sha256 text NULL,
    checksum_verified boolean NOT NULL DEFAULT false,
    checksum_source text NULL CHECK (
        checksum_source IS NULL
        OR checksum_source IN ('client_declared', 'verified_async', 'verified_proxy')
    ),
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'deleting', 'deleted')),
    deletion_reason text NULL CHECK (
        deletion_reason IS NULL
        OR deletion_reason IN (
            'user_deleted',
            'overwritten',
            'expired',
            'policy_violation',
            'quota_mismatch'
        )
    ),
    version integer NOT NULL DEFAULT 1 CHECK (version > 0),
    expires_at timestamptz NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    deleted_at timestamptz NULL,
    CHECK (
        (kind = 'file' AND storage_bucket IS NOT NULL AND object_key IS NOT NULL AND content_type IS NOT NULL)
        OR (kind = 'dir' AND storage_bucket IS NULL AND object_key IS NULL)
    ),
    CHECK (
        (path = '/' AND parent_path IS NULL AND kind = 'dir')
        OR (path <> '/' AND parent_path IS NOT NULL)
    )
);

CREATE UNIQUE INDEX fs_nodes_active_path_idx
    ON fs_nodes (path)
    WHERE status = 'active';

CREATE INDEX fs_nodes_list_idx
    ON fs_nodes (parent_path, kind, name)
    WHERE status = 'active';

CREATE INDEX fs_nodes_prefix_idx
    ON fs_nodes (path text_pattern_ops)
    WHERE status = 'active';

CREATE INDEX fs_nodes_expires_idx
    ON fs_nodes (expires_at)
    WHERE status = 'active' AND expires_at IS NOT NULL;

CREATE INDEX fs_nodes_owner_idx
    ON fs_nodes (owner_user_id);

CREATE INDEX fs_nodes_deleting_idx
    ON fs_nodes (updated_at)
    WHERE status = 'deleting';

CREATE TABLE upload_sessions (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    node_id uuid NULL REFERENCES fs_nodes(id) ON DELETE SET NULL,
    target_path text NOT NULL,
    overwrite boolean NOT NULL DEFAULT true,
    storage_bucket text NOT NULL,
    staging_key text UNIQUE NOT NULL,
    object_key text NOT NULL,
    declared_content_type text NOT NULL,
    declared_size_bytes bigint NOT NULL CHECK (declared_size_bytes >= 0),
    declared_checksum_sha256 text NULL,
    ttl_seconds bigint NULL CHECK (ttl_seconds IS NULL OR ttl_seconds > 0),
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    status text NOT NULL CHECK (
        status IN ('pending', 'completing', 'completed', 'aborted', 'expired')
    ),
    expires_at timestamptz NOT NULL,
    completing_lease_until timestamptz NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    completed_at timestamptz NULL
);

CREATE INDEX upload_sessions_cleanup_idx
    ON upload_sessions (status, expires_at, completing_lease_until)
    WHERE status IN ('pending', 'completing');

CREATE INDEX upload_sessions_user_status_idx
    ON upload_sessions (user_id, status);

CREATE TABLE quota_usage (
    scope_key text PRIMARY KEY,
    used_bytes bigint NOT NULL DEFAULT 0 CHECK (used_bytes >= 0),
    reserved_bytes bigint NOT NULL DEFAULT 0 CHECK (reserved_bytes >= 0),
    file_count bigint NOT NULL DEFAULT 0 CHECK (file_count >= 0),
    reserved_file_count bigint NOT NULL DEFAULT 0 CHECK (reserved_file_count >= 0),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE quota_ledger (
    id uuid PRIMARY KEY,
    scope_key text NOT NULL REFERENCES quota_usage(scope_key) ON DELETE CASCADE,
    ref_id uuid NULL,
    reason text NOT NULL,
    delta_used_bytes bigint NOT NULL DEFAULT 0,
    delta_reserved_bytes bigint NOT NULL DEFAULT 0,
    delta_file_count bigint NOT NULL DEFAULT 0,
    delta_reserved_file_count bigint NOT NULL DEFAULT 0,
    idempotency_key text UNIQUE NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX quota_ledger_scope_created_idx
    ON quota_ledger (scope_key, created_at DESC);

CREATE TABLE idempotency_keys (
    actor_scope text NOT NULL,
    key text NOT NULL,
    request_method text NOT NULL,
    request_path text NOT NULL,
    request_hash bytea NOT NULL,
    status_code integer NULL,
    response_body jsonb NULL,
    response_headers jsonb NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (actor_scope, key)
);

CREATE INDEX idempotency_keys_expires_at_idx ON idempotency_keys (expires_at);

CREATE TABLE audit_logs (
    id uuid PRIMARY KEY,
    actor_type text NOT NULL CHECK (actor_type IN ('user', 'api_key', 'system')),
    actor_id uuid NULL,
    action text NOT NULL,
    resource_type text NOT NULL,
    resource_id uuid NULL,
    resource_path text NULL,
    outcome text NOT NULL DEFAULT 'success' CHECK (outcome IN ('success', 'denied', 'error')),
    metadata jsonb NULL,
    request_id text NULL,
    ip inet NULL,
    user_agent text NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX audit_logs_created_idx ON audit_logs (id DESC);

CREATE INDEX audit_logs_resource_path_idx
    ON audit_logs (resource_path, created_at DESC)
    WHERE resource_path IS NOT NULL;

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
