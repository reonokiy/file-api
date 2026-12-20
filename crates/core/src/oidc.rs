//! OpenID Connect (OIDC) Authorization Code + PKCE (`S256`) login service.
//!
//! Security properties enforced here:
//! - Random `state`, `nonce`, PKCE `code_verifier`, and Login-CSRF browser binding cookie.
//! - `state` and browser binding tokens are stored only as `HMAC-SHA256(session_pepper, value)`.
//! - Atomic single-use state consumption (`UPDATE ... WHERE consumed_at IS NULL AND expires_at > now()`).
//! - Discovery `issuer` exact match, asymmetric-only JWS algorithms, JWKS signature verification
//!   (auto-refreshing on unknown `kid` with a 30s cooldown), `iss`/`aud`/`azp`/`exp`/`nonce` validation.
//! - Safe email linking & allowlist/domain authorization gate before creating a DB session.

use crate::auth::AuthService;
use crate::config::OidcConfig;
use crate::crypto::{
    constant_time_eq, generate_opaque_token, hmac_sha256, pkce_s256_challenge,
    sanitize_login_redirect,
};
use crate::db_err::map_db_err;
use api_types::{AdminMeResponse, AppError, OidcConfigResponse, Role};
use chrono::{DateTime, Utc};
use jsonwebtoken::jwk::{Jwk, JwkSet};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use uuid::Uuid;

const DISCOVERY_CACHE_TTL: Duration = Duration::from_secs(3600);
const JWKS_CACHE_TTL: Duration = Duration::from_secs(3600);
const JWKS_REFRESH_COOLDOWN: Duration = Duration::from_secs(30);
const AUTH_STATE_TTL_SECS: i64 = 600;
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// Result returned by [`OidcService::start_login`].
#[derive(Debug, Clone)]
pub struct OidcStartResult {
    pub authorization_url: String,
    pub browser_binding: String,
    pub max_age_secs: i64,
}

/// Result returned by [`OidcService::complete_callback`].
#[derive(Debug, Clone)]
pub struct OidcCallbackResult {
    pub me: AdminMeResponse,
    pub session_token: String,
    pub expires_at: DateTime<Utc>,
    pub redirect_to: String,
    pub issuer: String,
    pub subject: String,
}

#[derive(Debug, Clone, Deserialize)]
struct DiscoveryDocument {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    #[serde(default)]
    userinfo_endpoint: Option<String>,
    #[serde(default)]
    end_session_endpoint: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct TokenResponse {
    #[serde(default)]
    access_token: Option<String>,
    id_token: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
enum Audience {
    Single(String),
    Multiple(Vec<String>),
}

impl Audience {
    fn contains(&self, expected: &str) -> bool {
        match self {
            Self::Single(s) => s == expected,
            Self::Multiple(list) => list.iter().any(|s| s == expected),
        }
    }

    fn is_multiple(&self) -> bool {
        matches!(self, Self::Multiple(list) if list.len() > 1)
    }
}

#[derive(Debug, Clone, Deserialize)]
struct IdTokenClaims {
    iss: String,
    sub: String,
    aud: Audience,
    #[serde(default)]
    azp: Option<String>,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    email_verified: Option<bool>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    preferred_username: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct UserInfoClaims {
    sub: String,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    email_verified: Option<bool>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    preferred_username: Option<String>,
}

#[derive(Debug, Clone)]
struct VerifiedIdentity {
    issuer: String,
    subject: String,
    email: Option<String>,
    email_verified: bool,
    display_name: Option<String>,
}

struct CachedDiscovery {
    doc: DiscoveryDocument,
    fetched_at: Instant,
}

struct CachedJwks {
    jwks: JwkSet,
    fetched_at: Instant,
}

/// Service handling OIDC discovery, Authorization Code + PKCE flows, JWKS ID-token validation,
/// user linking/provisioning, and optional RP-initiated end-session redirects.
#[derive(Clone)]
pub struct OidcService {
    pool: PgPool,
    auth: AuthService,
    config: Option<OidcConfig>,
    provider_name: String,
    session_pepper: Vec<u8>,
    seed_project_slug: String,
    seed_project_name: String,
    http: reqwest::Client,
    discovery_cache: Arc<RwLock<Option<CachedDiscovery>>>,
    jwks_cache: Arc<RwLock<Option<CachedJwks>>>,
}

impl std::fmt::Debug for OidcService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcService")
            .field("enabled", &self.config.is_some())
            .field("provider_name", &self.provider_name)
            .field("session_pepper", &"[REDACTED]")
            .finish()
    }
}

impl OidcService {
    #[must_use]
    pub fn new(
        pool: PgPool,
        auth: AuthService,
        config: Option<OidcConfig>,
        provider_name: String,
        session_pepper: impl Into<Vec<u8>>,
        seed_project_slug: String,
        seed_project_name: String,
    ) -> Self {
        let http = reqwest::Client::builder()
            .timeout(HTTP_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("build OIDC HTTP client");
        Self {
            pool,
            auth,
            config,
            provider_name,
            session_pepper: session_pepper.into(),
            seed_project_slug,
            seed_project_name,
            http,
            discovery_cache: Arc::new(RwLock::new(None)),
            jwks_cache: Arc::new(RwLock::new(None)),
        }
    }

    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.config.is_some()
    }

    #[must_use]
    pub fn config_response(&self) -> OidcConfigResponse {
        OidcConfigResponse {
            enabled: self.config.is_some(),
            provider_name: self.provider_name.clone(),
            authorize_url: "/v1/admin/auth/oidc/start".to_owned(),
        }
    }

    /// Starts an OIDC Authorization Code + PKCE (`S256`) login attempt.
    pub async fn start_login(&self, redirect: Option<&str>) -> Result<OidcStartResult, AppError> {
        let cfg = self.require_config()?;
        let discovery = self.get_discovery(cfg).await?;

        let state = generate_opaque_token(32);
        let browser_binding = generate_opaque_token(32);
        let nonce = generate_opaque_token(32);
        let pkce_verifier = generate_opaque_token(48);
        let pkce_challenge = pkce_s256_challenge(&pkce_verifier);
        let redirect_to = sanitize_login_redirect(redirect);

        let state_hash = hmac_sha256(&self.session_pepper, state.as_bytes()).to_vec();
        let binding_hash = hmac_sha256(&self.session_pepper, browser_binding.as_bytes()).to_vec();
        let expires_at = Utc::now() + chrono::Duration::seconds(AUTH_STATE_TTL_SECS);

        sqlx::query(
            r#"
            INSERT INTO oidc_auth_states (
                state_hash, browser_binding_hash, nonce, pkce_verifier, redirect_to, expires_at
            )
            VALUES ($1, $2, $3, $4, $5, $6)
            "#,
        )
        .bind(&state_hash)
        .bind(&binding_hash)
        .bind(&nonce)
        .bind(&pkce_verifier)
        .bind(&redirect_to)
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "store oidc auth state"))?;

        let sep = if discovery.authorization_endpoint.contains('?') {
            '&'
        } else {
            '?'
        };
        let authorization_url = format!(
            "{}{sep}response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
            discovery.authorization_endpoint,
            urlencoding::encode(&cfg.client_id),
            urlencoding::encode(&cfg.redirect_uri),
            urlencoding::encode(&cfg.scopes),
            urlencoding::encode(&state),
            urlencoding::encode(&nonce),
            urlencoding::encode(&pkce_challenge),
        );

        Ok(OidcStartResult {
            authorization_url,
            browser_binding,
            max_age_secs: AUTH_STATE_TTL_SECS,
        })
    }

    /// Completes the OIDC callback, validates state/binding/PKCE/JWT, provisions or links the user,
    /// and creates an `HttpOnly` DB-backed admin session.
    pub async fn complete_callback(
        &self,
        code: &str,
        state: &str,
        browser_binding: Option<&str>,
        ip: Option<&str>,
        user_agent: Option<&str>,
    ) -> Result<OidcCallbackResult, AppError> {
        let cfg = self.require_config()?;
        if code.trim().is_empty() || state.trim().is_empty() {
            return Err(AppError::unauthorized(
                "invalid_oidc_state: missing authorization code or state",
            ));
        }

        let state_hash = hmac_sha256(&self.session_pepper, state.as_bytes()).to_vec();

        #[derive(sqlx::FromRow)]
        struct StateRow {
            browser_binding_hash: Vec<u8>,
            nonce: String,
            pkce_verifier: String,
            redirect_to: String,
        }

        // Single-use atomic consumption prevents replay attacks.
        let row: StateRow = sqlx::query_as(
            r#"
            UPDATE oidc_auth_states
            SET consumed_at = now()
            WHERE state_hash = $1
              AND consumed_at IS NULL
              AND expires_at > now()
            RETURNING browser_binding_hash, nonce, pkce_verifier, redirect_to
            "#,
        )
        .bind(&state_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_db_err(e, "consume oidc auth state"))?
        .ok_or_else(|| {
            AppError::unauthorized(
                "invalid_oidc_state: OIDC state is invalid, expired, or already used",
            )
        })?;

        let provided_binding = browser_binding.ok_or_else(|| {
            AppError::unauthorized("invalid_oidc_binding: missing OIDC browser binding cookie")
        })?;
        let binding_hash = hmac_sha256(&self.session_pepper, provided_binding.as_bytes());
        if !constant_time_eq(&binding_hash, &row.browser_binding_hash) {
            return Err(AppError::unauthorized(
                "invalid_oidc_binding: OIDC browser binding cookie mismatch",
            ));
        }

        let discovery = self.get_discovery(cfg).await?;
        let token_resp = self
            .exchange_code(cfg, &discovery.token_endpoint, code, &row.pkce_verifier)
            .await?;

        let claims = self
            .verify_id_token(&token_resp.id_token, &discovery, cfg, &row.nonce)
            .await?;

        let mut email = claims.email.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
        let mut email_verified = claims.email_verified.unwrap_or(false);
        let mut display_name = claims
            .name
            .or(claims.preferred_username)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        if email.is_none() {
            if let (Some(userinfo_url), Some(access_token)) = (
                discovery.userinfo_endpoint.as_deref(),
                token_resp.access_token.as_deref(),
            ) {
                let ui = self.fetch_userinfo(userinfo_url, access_token).await?;
                if ui.sub != claims.sub {
                    return Err(AppError::unauthorized(
                        "invalid_oidc_token: userinfo subject does not match ID token subject",
                    ));
                }
                email = ui.email.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
                email_verified = ui.email_verified.unwrap_or(email_verified);
                if display_name.is_none() {
                    display_name = ui
                        .name
                        .or(ui.preferred_username)
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty());
                }
            }
        }

        let identity = VerifiedIdentity {
            issuer: discovery.issuer.clone(),
            subject: claims.sub,
            email,
            email_verified,
            display_name,
        };

        let user_id = self.resolve_or_provision_user(cfg, &identity).await?;
        let (me, session_token, expires_at) = self
            .auth
            .create_session_for_user(user_id, ip, user_agent)
            .await?;

        Ok(OidcCallbackResult {
            me,
            session_token,
            expires_at,
            redirect_to: sanitize_login_redirect(Some(&row.redirect_to)),
            issuer: identity.issuer,
            subject: identity.subject,
        })
    }

    /// Returns an optional RP-initiated end-session URL if enabled and advertised by the IdP.
    pub async fn end_session_url(&self, post_logout_redirect_uri: &str) -> Option<String> {
        let cfg = self.config.as_ref()?;
        if !cfg.end_session_enabled {
            return None;
        }
        let discovery = self.get_discovery(cfg).await.ok()?;
        let endpoint = discovery.end_session_endpoint?;
        let sep = if endpoint.contains('?') { '&' } else { '?' };
        Some(format!(
            "{endpoint}{sep}client_id={}&post_logout_redirect_uri={}",
            urlencoding::encode(&cfg.client_id),
            urlencoding::encode(post_logout_redirect_uri),
        ))
    }

    /// Verifies an ID token against an explicit [`JwkSet`] and expected issuer/client/nonce.
    /// Exposed primarily for unit testing and reuse.
    pub fn verify_id_token_with_jwks(
        token: &str,
        jwks: &JwkSet,
        expected_issuer: &str,
        client_id: &str,
        expected_nonce: &str,
    ) -> Result<(String, Option<String>, bool, Option<String>), AppError> {
        let claims = verify_jwt_claims(token, jwks, expected_issuer, client_id, expected_nonce)?;
        Ok((
            claims.sub,
            claims
                .email
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty()),
            claims.email_verified.unwrap_or(false),
            claims
                .name
                .or(claims.preferred_username)
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
        ))
    }

    fn require_config(&self) -> Result<&OidcConfig, AppError> {
        self.config.as_ref().ok_or_else(|| AppError::ServiceUnavailable {
            message: "OIDC authentication is not configured (set OIDC_ISSUER_URL and OIDC_CLIENT_ID)".to_owned(),
            retry_after_seconds: None,
        })
    }

    async fn get_discovery(&self, cfg: &OidcConfig) -> Result<DiscoveryDocument, AppError> {
        {
            let guard = self.discovery_cache.read().await;
            if let Some(cached) = guard.as_ref() {
                if cached.fetched_at.elapsed() < DISCOVERY_CACHE_TTL {
                    return Ok(cached.doc.clone());
                }
            }
        }

        let url = format!(
            "{}/.well-known/openid-configuration",
            cfg.issuer_url.trim_end_matches('/')
        );
        let resp = self.http.get(&url).send().await.map_err(|e| {
            AppError::UpstreamError {
                message: format!("OIDC discovery request failed: {e}"),
                retryable: true,
            }
        })?;
        if !resp.status().is_success() {
            return Err(AppError::UpstreamError {
                message: format!("OIDC discovery returned HTTP {}", resp.status()),
                retryable: resp.status().is_server_error(),
            });
        }
        let doc: DiscoveryDocument = resp.json().await.map_err(|e| AppError::UpstreamError {
            message: format!("invalid OIDC discovery document: {e}"),
            retryable: false,
        })?;

        if doc.issuer.trim_end_matches('/') != cfg.issuer_url.trim_end_matches('/') {
            return Err(AppError::UpstreamError {
                message: format!(
                    "OIDC discovery issuer mismatch: expected '{}', got '{}'",
                    cfg.issuer_url, doc.issuer
                ),
                retryable: false,
            });
        }

        {
            let mut guard = self.discovery_cache.write().await;
            *guard = Some(CachedDiscovery {
                doc: doc.clone(),
                fetched_at: Instant::now(),
            });
        }
        Ok(doc)
    }

    async fn get_jwks(&self, jwks_uri: &str, force_refresh: bool) -> Result<JwkSet, AppError> {
        {
            let guard = self.jwks_cache.read().await;
            if let Some(cached) = guard.as_ref() {
                let elapsed = cached.fetched_at.elapsed();
                if (!force_refresh && elapsed < JWKS_CACHE_TTL)
                    || (force_refresh && elapsed < JWKS_REFRESH_COOLDOWN)
                {
                    return Ok(cached.jwks.clone());
                }
            }
        }

        let resp = self.http.get(jwks_uri).send().await.map_err(|e| {
            AppError::UpstreamError {
                message: format!("OIDC JWKS request failed: {e}"),
                retryable: true,
            }
        })?;
        if !resp.status().is_success() {
            return Err(AppError::UpstreamError {
                message: format!("OIDC JWKS endpoint returned HTTP {}", resp.status()),
                retryable: resp.status().is_server_error(),
            });
        }
        let jwks: JwkSet = resp.json().await.map_err(|e| AppError::UpstreamError {
            message: format!("invalid OIDC JWKS document: {e}"),
            retryable: false,
        })?;

        {
            let mut guard = self.jwks_cache.write().await;
            *guard = Some(CachedJwks {
                jwks: jwks.clone(),
                fetched_at: Instant::now(),
            });
        }
        Ok(jwks)
    }

    async fn exchange_code(
        &self,
        cfg: &OidcConfig,
        token_endpoint: &str,
        code: &str,
        pkce_verifier: &str,
    ) -> Result<TokenResponse, AppError> {
        let mut form: Vec<(&str, &str)> = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &cfg.redirect_uri),
            ("client_id", &cfg.client_id),
            ("code_verifier", pkce_verifier),
        ];
        if let Some(secret) = cfg.client_secret.as_deref() {
            form.push(("client_secret", secret));
        }

        let resp = self
            .http
            .post(token_endpoint)
            .form(&form)
            .send()
            .await
            .map_err(|e| AppError::UpstreamError {
                message: format!("OIDC token exchange failed: {e}"),
                retryable: true,
            })?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            tracing::warn!(status = %status, body_len = body.len(), "OIDC token exchange rejected");
            return Err(AppError::unauthorized(
                "invalid_oidc_code: OIDC token exchange rejected",
            ));
        }

        resp.json::<TokenResponse>()
            .await
            .map_err(|e| AppError::UpstreamError {
                message: format!("invalid OIDC token response: {e}"),
                retryable: false,
            })
    }

    async fn fetch_userinfo(
        &self,
        userinfo_endpoint: &str,
        access_token: &str,
    ) -> Result<UserInfoClaims, AppError> {
        let resp = self
            .http
            .get(userinfo_endpoint)
            .bearer_auth(access_token)
            .send()
            .await
            .map_err(|e| AppError::UpstreamError {
                message: format!("OIDC userinfo request failed: {e}"),
                retryable: true,
            })?;
        if !resp.status().is_success() {
            return Err(AppError::UpstreamError {
                message: format!("OIDC userinfo returned HTTP {}", resp.status()),
                retryable: resp.status().is_server_error(),
            });
        }
        resp.json::<UserInfoClaims>()
            .await
            .map_err(|e| AppError::UpstreamError {
                message: format!("invalid OIDC userinfo response: {e}"),
                retryable: false,
            })
    }

    async fn verify_id_token(
        &self,
        id_token: &str,
        discovery: &DiscoveryDocument,
        cfg: &OidcConfig,
        expected_nonce: &str,
    ) -> Result<IdTokenClaims, AppError> {
        let header = decode_header(id_token).map_err(|_| {
            AppError::unauthorized("invalid_oidc_token: malformed ID token header")
        })?;
        if !is_allowed_jws_alg(header.alg) {
            return Err(AppError::unauthorized(format!(
                "invalid_oidc_token: disallowed ID token signing algorithm {:?}",
                header.alg
            )));
        }

        let jwks = self.get_jwks(&discovery.jwks_uri, false).await?;
        let jwks = if let Some(kid) = header.kid.as_deref() {
            if jwks.find(kid).is_some() {
                jwks
            } else {
                // Unknown kid: refresh JWKS once (cooldown-guarded) for seamless key rotation.
                self.get_jwks(&discovery.jwks_uri, true).await?
            }
        } else {
            jwks
        };

        verify_jwt_claims(
            id_token,
            &jwks,
            &discovery.issuer,
            &cfg.client_id,
            expected_nonce,
        )
    }

    async fn resolve_or_provision_user(
        &self,
        cfg: &OidcConfig,
        identity: &VerifiedIdentity,
    ) -> Result<Uuid, AppError> {
        #[derive(sqlx::FromRow)]
        struct UserRow {
            id: Uuid,
            email: String,
            display_name: Option<String>,
            is_active: bool,
            email_verified: bool,
        }

        let email_trusted = identity.email_verified || cfg.allow_unverified_email;
        let is_admin_email = identity
            .email
            .as_deref()
            .is_some_and(|e| email_trusted && cfg.admin_emails.iter().any(|a| a == e));
        let is_allowed_domain = identity.email.as_deref().is_some_and(|e| {
            identity.email_verified
                && e.split_once('@').is_some_and(|(_, domain)| {
                    cfg.allowed_domains.iter().any(|d| d == domain)
                })
        });

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| map_db_err(e, "begin oidc user transaction"))?;

        // 1. Lookup by canonical (oidc_issuer, oidc_subject)
        let by_identity: Option<UserRow> = sqlx::query_as(
            r#"
            SELECT id, email, display_name, is_active, email_verified
            FROM users
            WHERE oidc_issuer = $1 AND oidc_subject = $2
            "#,
        )
        .bind(&identity.issuer)
        .bind(&identity.subject)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_db_err(e, "lookup user by oidc identity"))?;

        let user_id = if let Some(user) = by_identity {
            if !user.is_active {
                return Err(AppError::Forbidden {
                    code: "access_denied",
                    message: "user account is disabled".to_owned(),
                });
            }
            let next_email = identity
                .email
                .as_deref()
                .filter(|_| email_trusted)
                .unwrap_or(&user.email);
            let next_display = identity.display_name.as_deref().or(user.display_name.as_deref());
            let next_verified = user.email_verified || identity.email_verified;

            if next_email != user.email
                || next_display != user.display_name.as_deref()
                || next_verified != user.email_verified
            {
                let _ = sqlx::query(
                    r#"
                    UPDATE users
                    SET email = $2, display_name = $3, email_verified = $4, updated_at = now()
                    WHERE id = $1
                    "#,
                )
                .bind(user.id)
                .bind(next_email)
                .bind(next_display)
                .bind(next_verified)
                .execute(&mut *tx)
                .await;
            }
            user.id
        } else {
            // 2. Link pre-seeded / existing user with matching verified email & no oidc_subject.
            // If the email is already bound to a different (issuer, subject), deny cleanly
            // rather than attempting an INSERT that hits users_email_key.
            #[derive(sqlx::FromRow)]
            struct UserIdentityRow {
                id: Uuid,
                email: String,
                display_name: Option<String>,
                is_active: bool,
                email_verified: bool,
                oidc_issuer: Option<String>,
                oidc_subject: Option<String>,
            }

            let existing_by_email: Option<UserRow> = if let Some(email) =
                identity.email.as_deref().filter(|_| email_trusted)
            {
                let row: Option<UserIdentityRow> = sqlx::query_as(
                    r#"
                    SELECT id, email, display_name, is_active, email_verified, oidc_issuer, oidc_subject
                    FROM users
                    WHERE email = $1
                    "#,
                )
                .bind(email)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_db_err(e, "lookup pre-seeded user by email"))?;
                if let Some(u) = row {
                    if u.oidc_issuer.is_some() || u.oidc_subject.is_some() {
                        return Err(AppError::Forbidden {
                            code: "access_denied",
                            message: "email is already linked to a different OIDC identity"
                                .to_owned(),
                        });
                    }
                    Some(UserRow {
                        id: u.id,
                        email: u.email,
                        display_name: u.display_name,
                        is_active: u.is_active,
                        email_verified: u.email_verified,
                    })
                } else {
                    None
                }
            } else {
                None
            };

            if let Some(user) = existing_by_email {
                if !user.is_active {
                    return Err(AppError::Forbidden {
                        code: "access_denied",
                        message: "user account is disabled".to_owned(),
                    });
                }
                let next_display = identity
                    .display_name
                    .as_deref()
                    .or(user.display_name.as_deref());
                sqlx::query(
                    r#"
                    UPDATE users
                    SET oidc_issuer = $2, oidc_subject = $3, email_verified = $4,
                        display_name = $5, updated_at = now()
                    WHERE id = $1
                    "#,
                )
                .bind(user.id)
                .bind(&identity.issuer)
                .bind(&identity.subject)
                .bind(identity.email_verified)
                .bind(next_display)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_db_err(e, "link oidc identity to existing user"))?;
                user.id
            } else if is_admin_email || is_allowed_domain {
                // 3. JIT provisioning allowed by OIDC_ADMIN_EMAILS or OIDC_ALLOWED_DOMAINS
                let email = identity.email.as_deref().ok_or_else(|| AppError::Forbidden {
                    code: "access_denied",
                    message: "OIDC identity must include an email address".to_owned(),
                })?;
                let user_id = Uuid::now_v7();
                sqlx::query(
                    r#"
                    INSERT INTO users (
                        id, email, display_name, is_active, oidc_issuer, oidc_subject, email_verified
                    )
                    VALUES ($1, $2, $3, true, $4, $5, $6)
                    "#,
                )
                .bind(user_id)
                .bind(email)
                .bind(identity.display_name.as_deref())
                .bind(&identity.issuer)
                .bind(&identity.subject)
                .bind(identity.email_verified)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_db_err(e, "provision oidc user"))?;
                user_id
            } else {
                return Err(AppError::Forbidden {
                    code: "access_denied",
                    message: "account is not authorized to access this admin console".to_owned(),
                });
            }
        };

        // 4. Ensure project membership for allowlisted admins/domains; reject orphaned users.
        if is_admin_email || is_allowed_domain {
            let project_id = self.resolve_default_project_id(&mut tx).await?;
            let role = if is_admin_email {
                Role::Owner
            } else {
                cfg.default_role
            };
            sqlx::query(
                r#"
                INSERT INTO project_members (project_id, user_id, role)
                VALUES ($1, $2, $3)
                ON CONFLICT (project_id, user_id) DO NOTHING
                "#,
            )
            .bind(project_id)
            .bind(user_id)
            .bind(role.as_str())
            .execute(&mut *tx)
            .await
            .map_err(|e| map_db_err(e, "ensure oidc project membership"))?;
        }

        let has_membership: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM project_members WHERE user_id = $1)",
        )
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_db_err(e, "check project membership"))?;

        if !has_membership {
            return Err(AppError::Forbidden {
                code: "access_denied",
                message: "user has no project membership".to_owned(),
            });
        }

        tx.commit()
            .await
            .map_err(|e| map_db_err(e, "commit oidc user transaction"))?;

        Ok(user_id)
    }

    async fn resolve_default_project_id(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ) -> Result<Uuid, AppError> {
        let existing: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM projects WHERE slug = $1")
                .bind(&self.seed_project_slug)
                .fetch_optional(&mut **tx)
                .await
                .map_err(|e| map_db_err(e, "lookup default project"))?;
        if let Some(id) = existing {
            return Ok(id);
        }
        let fallback: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM projects ORDER BY created_at ASC LIMIT 1")
                .fetch_optional(&mut **tx)
                .await
                .map_err(|e| map_db_err(e, "lookup fallback project"))?;
        if let Some(id) = fallback {
            return Ok(id);
        }
        Err(AppError::internal(format!(
            "default project '{}' ({}) does not exist; run seed first",
            self.seed_project_slug, self.seed_project_name
        )))
    }
}

fn is_allowed_jws_alg(alg: Algorithm) -> bool {
    matches!(
        alg,
        Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::PS256
            | Algorithm::PS384
            | Algorithm::PS512
            | Algorithm::ES256
            | Algorithm::ES384
            | Algorithm::EdDSA
    )
}

fn select_jwk<'a>(jwks: &'a JwkSet, kid: Option<&str>) -> Result<&'a Jwk, AppError> {
    if let Some(kid) = kid {
        return jwks.find(kid).ok_or_else(|| {
            AppError::unauthorized("invalid_oidc_token: no matching signing key found in JWKS")
        });
    }
    if jwks.keys.len() == 1 {
        return Ok(&jwks.keys[0]);
    }
    Err(AppError::unauthorized(
        "invalid_oidc_token: ID token is missing kid and JWKS has multiple keys",
    ))
}

fn verify_jwt_claims(
    id_token: &str,
    jwks: &JwkSet,
    expected_issuer: &str,
    client_id: &str,
    expected_nonce: &str,
) -> Result<IdTokenClaims, AppError> {
    let header = decode_header(id_token).map_err(|_| {
        AppError::unauthorized("invalid_oidc_token: malformed ID token header")
    })?;
    if !is_allowed_jws_alg(header.alg) {
        return Err(AppError::unauthorized(format!(
            "invalid_oidc_token: disallowed ID token signing algorithm {:?}",
            header.alg
        )));
    }

    let jwk = select_jwk(jwks, header.kid.as_deref())?;
    let key = DecodingKey::from_jwk(jwk).map_err(|_| {
        AppError::unauthorized("invalid_oidc_token: failed to construct decoding key from JWK")
    })?;

    let mut validation = Validation::new(header.alg);
    validation.leeway = 60;
    validation.validate_exp = true;
    validation.validate_nbf = true;
    validation.set_issuer(&[expected_issuer]);
    validation.set_audience(&[client_id]);

    let token_data = decode::<IdTokenClaims>(id_token, &key, &validation).map_err(|e| {
        tracing::warn!(error = %e, "OIDC ID token verification failed");
        AppError::unauthorized("invalid_oidc_token: ID token verification failed")
    })?;

    let claims = token_data.claims;
    if claims.iss.trim_end_matches('/') != expected_issuer.trim_end_matches('/') {
        return Err(AppError::unauthorized(
            "invalid_oidc_token: ID token issuer mismatch",
        ));
    }
    if !claims.aud.contains(client_id) {
        return Err(AppError::unauthorized(
            "invalid_oidc_token: ID token audience mismatch",
        ));
    }
    if claims.aud.is_multiple() && claims.azp.as_deref() != Some(client_id) {
        return Err(AppError::unauthorized(
            "invalid_oidc_token: ID token azp claim does not match client_id",
        ));
    }

    let nonce = claims.nonce.as_deref().ok_or_else(|| {
        AppError::unauthorized("invalid_oidc_nonce: ID token missing nonce claim")
    })?;
    if !constant_time_eq(nonce.as_bytes(), expected_nonce.as_bytes()) {
        return Err(AppError::unauthorized(
            "invalid_oidc_nonce: ID token nonce mismatch",
        ));
    }

    if claims.sub.trim().is_empty() {
        return Err(AppError::unauthorized(
            "invalid_oidc_token: ID token missing sub claim",
        ));
    }

    Ok(claims)
}
