//! Domain services for `file-api` (config, crypto, auth, seeding, quota ledger,
//! buckets, uploads, files, idempotency, audit, admin dashboard, and job enqueue helpers).

pub mod admin;
pub mod audit;
pub mod auth;
pub mod buckets;
pub mod config;
pub mod crypto;
pub mod db_err;
pub mod files;
pub mod idempotency;
pub mod jobs_enqueue;
pub mod oidc;
pub mod quota;
pub mod seed;
pub mod uploads;

pub use admin::{AdminDashboardService, JobQueueCounts};
pub use api_types;
pub use audit::{redact_secrets, AuditEntry, AuditService};
pub use auth::{
    scopes, AdminSessionPrincipal, ApiKeyPrincipal, ApiKeyService, AuthContext, AuthService,
};
pub use buckets::{validate_bucket_name, BucketRecord, BucketService};
pub use cache;
pub use config::{AppConfig, ConfigError, OidcConfig};
pub use crypto::{
    build_content_disposition, constant_time_eq, derive_session_pepper_hex, effective_disposition,
    format_bucket_etag, format_file_etag, generate_api_key, generate_opaque_token,
    hash_api_key_secret, hash_session_token, hmac_sha256, is_safe_inline_mime, mime_compatible,
    mime_matches_allowlist, normalize_mime_essence, normalize_object_path, normalize_prefix,
    normalize_sha256_hex, parse_api_key, path_matches_prefix, pkce_s256_challenge, random_base62,
    sanitize_filename, sanitize_login_redirect, sha256_bytes, sha256_hex, strong_etag_matches,
    verify_api_key_secret, verify_csrf_token, weak_etag_matches, CryptoError, DownloadUrlSigner,
    FileCursor, GeneratedApiKey, ParsedApiKey, SignedDownloadParams,
};
pub use files::{FileListParams, FileService, ResolvedFile};
pub use idempotency::{IdempotencyOutcome, IdempotencyService, StoredIdempotencyResponse};
pub use jobs_enqueue::{
    enqueue_job, enqueue_job_at, notify_job_available, EmptyJobPayload, FileHardDeletePayload,
    StagingCleanupPayload, DEFAULT_MAX_ATTEMPTS, JOB_FILE_EXPIRE_TTL, JOB_FILE_HARD_DELETE,
    JOB_MAINTENANCE_PRUNE, JOB_STAGING_CLEANUP, JOB_UPLOAD_CLEANUP_EXPIRED, NOTIFY_CHANNEL,
};
pub use oidc::{OidcCallbackResult, OidcService, OidcStartResult};
pub use quota::{QuotaService, ReserveQuotaParams, PENDING_UPLOADS_RETRY_AFTER_SECS};
pub use seed::{seed_defaults, SeedResult};
pub use storage;
pub use uploads::{ProxyUploadRequest, UploadService};

#[cfg(test)]
mod tests {
    use super::*;
    use api_types::{ApiKeyEnvironment, ContentDisposition, Role};
    use chrono::Utc;
    use uuid::Uuid;

    #[test]
    fn pkce_s256_matches_rfc7636_appendix_b() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(
            pkce_s256_challenge(verifier),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn sanitize_login_redirect_blocks_open_redirects() {
        assert_eq!(sanitize_login_redirect(Some("/files?bucket=a")), "/files?bucket=a");
        assert_eq!(sanitize_login_redirect(Some("/")), "/");
        assert_eq!(sanitize_login_redirect(None), "/");
        assert_eq!(sanitize_login_redirect(Some("")), "/");
        assert_eq!(sanitize_login_redirect(Some("//evil.com")), "/");
        assert_eq!(sanitize_login_redirect(Some("https://evil.com")), "/");
        assert_eq!(sanitize_login_redirect(Some("/\\evil.com")), "/");
        assert_eq!(sanitize_login_redirect(Some("/ok\r\nSet-Cookie: bad")), "/");
    }

    #[test]
    fn oidc_jwt_verification_checks_signature_nonce_aud_iss_and_alg_none() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        use jsonwebtoken::jwk::{Jwk, JwkSet};
        use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};

        // Generate a throwaway Ed25519 key via openssl if available, else skip?
        // Actually `openssl` is standard on Linux; let's assert keygen succeeds.
        let priv_der = std::process::Command::new("openssl")
            .args(["genpkey", "-algorithm", "ED25519", "-outform", "DER"])
            .output()
            .expect("openssl genpkey");
        assert!(priv_der.status.success(), "openssl genpkey failed");

        let mut pub_cmd = std::process::Command::new("openssl")
            .args(["pkey", "-inform", "DER", "-pubout", "-outform", "DER"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("openssl pkey");
        {
            use std::io::Write;
            pub_cmd.stdin.as_mut().unwrap().write_all(&priv_der.stdout).unwrap();
        }
        let pub_der = pub_cmd.wait_with_output().expect("openssl pkey output");
        assert!(pub_der.status.success(), "openssl pubout failed");
        // SubjectPublicKeyInfo for Ed25519 ends with the 32-byte raw public key.
        let raw_pub = &pub_der.stdout[pub_der.stdout.len() - 32..];
        let x_b64 = URL_SAFE_NO_PAD.encode(raw_pub);

        let jwk: Jwk = serde_json::from_value(serde_json::json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "kid": "test-key-1",
            "use": "sig",
            "alg": "EdDSA",
            "x": x_b64
        }))
        .unwrap();
        let jwks = JwkSet { keys: vec![jwk] };
        let enc_key = EncodingKey::from_ed_der(&priv_der.stdout);

        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("test-key-1".to_owned());
        let exp = (Utc::now().timestamp() + 300) as usize;

        let valid_claims = serde_json::json!({
            "iss": "https://idp.example.com",
            "sub": "user-sub-1",
            "aud": "file-api-client",
            "nonce": "nonce-123",
            "email": "Admin@Example.com",
            "email_verified": true,
            "name": "Ada Lovelace",
            "exp": exp,
        });
        let token = encode(&header, &valid_claims, &enc_key).unwrap();
        let (sub, email, verified, name) = OidcService::verify_id_token_with_jwks(
            &token,
            &jwks,
            "https://idp.example.com",
            "file-api-client",
            "nonce-123",
        )
        .unwrap();
        assert_eq!(sub, "user-sub-1");
        assert_eq!(email.as_deref(), Some("admin@example.com"));
        assert!(verified);
        assert_eq!(name.as_deref(), Some("Ada Lovelace"));

        // Wrong nonce
        assert!(OidcService::verify_id_token_with_jwks(
            &token,
            &jwks,
            "https://idp.example.com",
            "file-api-client",
            "wrong-nonce",
        )
        .is_err());

        // Wrong audience
        assert!(OidcService::verify_id_token_with_jwks(
            &token,
            &jwks,
            "https://idp.example.com",
            "other-client",
            "nonce-123",
        )
        .is_err());

        // Wrong issuer
        assert!(OidcService::verify_id_token_with_jwks(
            &token,
            &jwks,
            "https://evil-idp.example.com",
            "file-api-client",
            "nonce-123",
        )
        .is_err());

        // Tampered payload/signature
        let mut bad_token = token.clone();
        bad_token.pop();
        bad_token.push(if token.ends_with('A') { 'B' } else { 'A' });
        assert!(OidcService::verify_id_token_with_jwks(
            &bad_token,
            &jwks,
            "https://idp.example.com",
            "file-api-client",
            "nonce-123",
        )
        .is_err());

        // alg: none rejected
        let alg_none = format!(
            "{}.{}.",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#),
            URL_SAFE_NO_PAD.encode(valid_claims.to_string().as_bytes())
        );
        assert!(OidcService::verify_id_token_with_jwks(
            &alg_none,
            &jwks,
            "https://idp.example.com",
            "file-api-client",
            "nonce-123",
        )
        .is_err());
    }

    #[test]
    fn api_key_gen_parse_and_hmac_tamper_rejection() {
        let pepper = b"super-secret-pepper-value";
        let generated = generate_api_key(ApiKeyEnvironment::Live, pepper);
        assert!(generated.full_key.starts_with("fapi_live_"));

        let parsed = parse_api_key(&generated.full_key).unwrap();
        assert_eq!(parsed.environment, ApiKeyEnvironment::Live);
        assert_eq!(parsed.prefix, generated.prefix);
        assert_eq!(parsed.prefix.len(), 8);
        assert_eq!(parsed.secret.len(), 32);

        assert!(verify_api_key_secret(
            pepper,
            &parsed.secret,
            &generated.secret_hash
        ));
        assert!(!verify_api_key_secret(
            b"wrong-pepper",
            &parsed.secret,
            &generated.secret_hash
        ));

        let mut tampered_secret = parsed.secret.clone();
        let last = tampered_secret.pop().unwrap();
        tampered_secret.push(if last == 'A' { 'B' } else { 'A' });
        assert!(!verify_api_key_secret(
            pepper,
            &tampered_secret,
            &generated.secret_hash
        ));

        let test_key = generate_api_key(ApiKeyEnvironment::Test, pepper);
        assert_eq!(
            parse_api_key(&test_key.full_key).unwrap().environment,
            ApiKeyEnvironment::Test
        );

        for bad in [
            "",
            "sk_live_12345678_01234567890123456789012345678901",
            "fapi_prod_12345678_01234567890123456789012345678901",
            "fapi_live_short_01234567890123456789012345678901",
            "fapi_live_12345678_short",
            "fapi_live_12345678_0123456789012345678901234567890_",
        ] {
            assert_eq!(parse_api_key(bad), Err(CryptoError::InvalidApiKeyFormat));
        }
    }

    #[test]
    fn path_normalization_rejects_traversal_and_collapses_slashes() {
        assert_eq!(
            normalize_object_path("avatars//user-1///pic.png/").unwrap(),
            "avatars/user-1/pic.png"
        );
        assert_eq!(
            normalize_object_path("docs/report 2026.pdf").unwrap(),
            "docs/report 2026.pdf"
        );

        for bad in [
            "",
            "/",
            "/leading/slash.png",
            "../secret",
            "a/../b",
            "a/./b",
            "%2e%2e/secret",
            "a/%2E%2E/b",
            "a/%252e%252e/b",
            "a/b\0c",
            "a\\b",
            "a/%5cb",
        ] {
            assert!(
                normalize_object_path(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }

        assert!(path_matches_prefix("uploads/a.png", "uploads"));
        assert!(path_matches_prefix("uploads", "uploads"));
        assert!(!path_matches_prefix("uploads-evil/a.png", "uploads"));
    }

    #[test]
    fn filename_sanitization_and_rfc5987_disposition() {
        assert_eq!(sanitize_filename("../../evil/report.pdf"), "report.pdf");
        assert_eq!(sanitize_filename("a\\b\\test\";crlf\r\n.txt"), "testcrlf.txt");
        assert_eq!(sanitize_filename("..."), "download");
        assert_eq!(sanitize_filename(""), "download");

        let disp = build_content_disposition(ContentDisposition::Attachment, "报告 2026.pdf");
        assert!(disp.starts_with("attachment; filename=\""));
        assert!(disp.contains("filename*=UTF-8''"));
        assert!(disp.contains("%E6%8A%A5%E5%91%8A"));
    }

    #[test]
    fn mime_active_content_forced_attachment() {
        for safe in [
            "image/png",
            "image/jpeg",
            "image/webp",
            "image/gif",
            "image/avif",
            "application/pdf",
            "audio/mpeg",
            "video/mp4",
            "text/plain; charset=utf-8",
        ] {
            assert!(is_safe_inline_mime(safe), "expected safe inline: {safe}");
            assert_eq!(
                effective_disposition(ContentDisposition::Inline, safe, false),
                ContentDisposition::Inline
            );
            // Same-origin API downloads MUST always force attachment.
            assert_eq!(
                effective_disposition(ContentDisposition::Inline, safe, true),
                ContentDisposition::Attachment
            );
        }

        for dangerous in [
            "text/html",
            "text/html; charset=utf-8",
            "image/svg+xml",
            "application/javascript",
            "text/javascript",
            "application/xml",
            "text/xml",
            "application/xhtml+xml",
            "application/octet-stream",
        ] {
            assert!(
                !is_safe_inline_mime(dangerous),
                "expected active/unsafe MIME blocked: {dangerous}"
            );
            assert_eq!(
                effective_disposition(ContentDisposition::Inline, dangerous, false),
                ContentDisposition::Attachment
            );
        }

        assert!(mime_compatible("image/png", Some("image/png; charset=binary")));
        assert!(!mime_compatible("image/png", Some("text/html")));
        assert!(!mime_compatible("image/png", None));

        let allow = vec!["image/*".to_owned(), "application/pdf".to_owned()];
        assert!(mime_matches_allowlist("image/webp", &allow));
        assert!(mime_matches_allowlist("application/pdf", &allow));
        assert!(!mime_matches_allowlist("text/html", &allow));
    }

    #[test]
    fn download_url_signer_verifies_and_rejects_tampering() {
        let signer = DownloadUrlSigner::new(b"dedicated-download-secret");
        let now = Utc::now().timestamp();
        let params = SignedDownloadParams {
            file_id: Uuid::now_v7(),
            version_id: Some("ver-123".to_owned()),
            exp: now + 300,
            disp: ContentDisposition::Inline,
            filename: "photo.png".to_owned(),
        };
        let sig = signer.sign(&params);
        assert!(signer.verify(&params, &sig, now).is_ok());

        // Expired check
        assert_eq!(
            signer.verify(&params, &sig, params.exp + 1),
            Err(CryptoError::SignatureExpired)
        );

        // Tamper every single signed field
        let mut t1 = params.clone();
        t1.file_id = Uuid::now_v7();
        assert_eq!(signer.verify(&t1, &sig, now), Err(CryptoError::InvalidSignature));

        let mut t2 = params.clone();
        t2.version_id = Some("ver-999".to_owned());
        assert_eq!(signer.verify(&t2, &sig, now), Err(CryptoError::InvalidSignature));

        let mut t3 = params.clone();
        t3.exp += 60;
        assert_eq!(signer.verify(&t3, &sig, now), Err(CryptoError::InvalidSignature));

        let mut t4 = params.clone();
        t4.disp = ContentDisposition::Attachment;
        assert_eq!(signer.verify(&t4, &sig, now), Err(CryptoError::InvalidSignature));

        let mut t5 = params.clone();
        t5.filename = "evil.html".to_owned();
        assert_eq!(signer.verify(&t5, &sig, now), Err(CryptoError::InvalidSignature));

        let url = signer.build_download_url("http://localhost:8081/", &params);
        assert!(url.starts_with(&format!("http://localhost:8081/c/{}?", params.file_id)));
        assert!(url.contains("v=ver-123"));
        assert!(url.contains(&format!("sig={sig}")));
    }

    #[test]
    fn etag_cursor_and_auth_separation_checks() {
        let id = Uuid::now_v7();
        let etag = format_file_etag(id, 3);
        assert!(strong_etag_matches(&etag, &etag));
        assert!(strong_etag_matches("*", &etag));
        assert!(!strong_etag_matches(&format!("W/{etag}"), &etag));
        assert!(weak_etag_matches(&format!("W/{etag}"), &etag));
        assert!(weak_etag_matches(&format!("\"other\", {etag}"), &etag));

        let cur = FileCursor::new(Utc::now(), id);
        let enc = cur.encode().unwrap();
        assert_eq!(FileCursor::decode(&enc).unwrap(), cur);

        let api_ctx = AuthContext::ApiKey(ApiKeyPrincipal {
            key_id: Uuid::now_v7(),
            project_id: Uuid::now_v7(),
            environment: ApiKeyEnvironment::Live,
            scopes: vec![scopes::ALL.to_owned()],
            allowed_bucket_ids: Some(vec![id]),
            allowed_prefixes: Some(vec!["uploads".to_owned()]),
        });
        assert!(api_ctx.require_admin_session().is_err());
        assert!(api_ctx.require_scope(scopes::FILES_WRITE).is_ok());
        assert!(api_ctx.check_bucket_access(id).is_ok());
        assert!(api_ctx.check_bucket_access(Uuid::now_v7()).is_err());
        assert!(api_ctx.check_prefix_access(Some("uploads/a.png")).is_ok());
        assert!(api_ctx.check_prefix_access(Some("uploads-evil/a.png")).is_err());
        assert!(api_ctx.check_prefix_access(None).is_err());

        let admin_ctx = AuthContext::AdminSession(AdminSessionPrincipal {
            session_id: Uuid::now_v7(),
            user_id: Uuid::now_v7(),
            email: "admin@example.com".to_owned(),
            display_name: None,
            project_id: Uuid::now_v7(),
            project_slug: "default".to_owned(),
            project_name: "Default".to_owned(),
            role: Role::Viewer,
            csrf_token: "csrf".to_owned(),
        });
        assert!(admin_ctx.require_admin_session().is_ok());
        assert!(admin_ctx.require_admin_role(Role::Viewer).is_ok());
        assert!(admin_ctx.require_admin_role(Role::Admin).is_err());
        assert!(admin_ctx.require_scope(scopes::FILES_READ).is_ok());
        assert!(admin_ctx.require_scope(scopes::FILES_WRITE).is_err());
    }

    #[test]
    fn audit_redaction_strips_nested_secrets() {
        let input = serde_json::json!({
            "name": "ci-key",
            "secret": "fapi_live_123",
            "nested": {
                "api_key": "abc",
                "secret_access_key": "xyz",
                "safe": 42
            },
            "list": [{ "password": "pw", "ok": true }]
        });
        let redacted = redact_secrets(input);
        assert_eq!(redacted["name"], "ci-key");
        assert_eq!(redacted["secret"], "[REDACTED]");
        assert_eq!(redacted["nested"]["api_key"], "[REDACTED]");
        assert_eq!(redacted["nested"]["secret_access_key"], "[REDACTED]");
        assert_eq!(redacted["nested"]["safe"], 42);
        assert_eq!(redacted["list"][0]["password"], "[REDACTED]");
        assert_eq!(redacted["list"][0]["ok"], true);
    }

    #[test]
    fn bucket_name_validation() {
        assert!(validate_bucket_name("user-avatars-2026").is_ok());
        assert!(validate_bucket_name("").is_err());
        assert!(validate_bucket_name("-leading").is_err());
        assert!(validate_bucket_name("trailing-").is_err());
        assert!(validate_bucket_name("UpperCase").is_err());
        assert!(validate_bucket_name("bad_underscore").is_err());
    }
}
