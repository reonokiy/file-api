-- Track the zone-specific OIDC redirect_uri used at login start to block cross-zone replay.
ALTER TABLE oidc_auth_states ADD COLUMN IF NOT EXISTS redirect_uri TEXT;
