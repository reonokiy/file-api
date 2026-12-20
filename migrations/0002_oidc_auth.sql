-- Replace password-based admin auth with OIDC-only identity and authorization-flow state.

ALTER TABLE users DROP COLUMN IF EXISTS password_hash;

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS oidc_issuer text NULL,
    ADD COLUMN IF NOT EXISTS oidc_subject text NULL,
    ADD COLUMN IF NOT EXISTS email_verified boolean NOT NULL DEFAULT false;

CREATE UNIQUE INDEX IF NOT EXISTS users_oidc_identity_idx
    ON users (oidc_issuer, oidc_subject)
    WHERE oidc_issuer IS NOT NULL AND oidc_subject IS NOT NULL;

CREATE TABLE IF NOT EXISTS oidc_auth_states (
    state_hash bytea PRIMARY KEY,
    browser_binding_hash bytea NOT NULL,
    nonce text NOT NULL,
    pkce_verifier text NOT NULL,
    redirect_to text NOT NULL DEFAULT '/',
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS oidc_auth_states_expires_idx
    ON oidc_auth_states (expires_at);
