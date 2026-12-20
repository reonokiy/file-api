//! Domain services for `file-api` (single-bucket VFS, directory-based ACLs, OIDC-only auth,
//! user/system quota ledger, uploads, idempotency, audit, admin dashboard, and job enqueue helpers).

pub mod admin;
pub mod audit;
pub mod auth;
pub mod config;
pub mod crypto;
pub mod db_err;
pub mod fs;
pub mod idempotency;
pub mod jobs_enqueue;
pub mod oidc;
pub mod permissions;
pub mod quota;
pub mod seed;
pub mod uploads;
pub mod users;

pub use admin::{AdminDashboardService, JobQueueCounts};
pub use api_types;
pub use audit::{redact_secrets, AuditEntry, AuditService};
pub use auth::{
    ApiKeyPrincipal, ApiKeyService, AuthContext, AuthService, AuthenticatedPrincipal,
    SessionPrincipal,
};
pub use cache;
pub use config::{AppConfig, ConfigError, OidcConfig};
pub use crypto::{
    ancestor_paths, build_content_disposition, constant_time_eq, derive_handle,
    derive_session_pepper_hex, effective_disposition, format_node_etag, generate_api_key,
    generate_opaque_token, hash_api_key_secret, hash_session_token, hmac_sha256,
    is_safe_inline_mime, is_strict_ancestor, mime_compatible, normalize_fs_path,
    normalize_mime_essence, normalize_sha256_hex, parse_api_key, path_matches_dir_prefix,
    pkce_s256_challenge, random_base62, resolve_content_type, resolve_me_path, sanitize_filename,
    sanitize_login_redirect, sha256_bytes, sha256_hex, split_parent_and_name, strong_etag_matches,
    verify_api_key_secret, verify_csrf_token, weak_etag_matches, CryptoError, DownloadUrlSigner,
    FsListCursor, GeneratedApiKey, ParsedApiKey, SignedDownloadParams,
};
pub use fs::{FsService, PutContentRequest, ResolvedNode};
pub use idempotency::{IdempotencyOutcome, IdempotencyService, StoredIdempotencyResponse};
pub use jobs_enqueue::{
    enqueue_job, enqueue_job_at, notify_job_available, BlobHardDeletePayload, EmptyJobPayload,
    StagingCleanupPayload, DEFAULT_MAX_ATTEMPTS, JOB_BLOB_HARD_DELETE, JOB_MAINTENANCE_PRUNE,
    JOB_NODE_EXPIRE_TTL, JOB_STAGING_CLEANUP, JOB_UPLOAD_CLEANUP_EXPIRED, NOTIFY_CHANNEL,
};
pub use oidc::{OidcCallbackResult, OidcService, OidcStartResult};
pub use permissions::{
    anonymous_can_list_dir, anonymous_can_read_file, anonymous_can_traverse_dir,
    can_traverse_dir, can_traverse_dir_for_ctx, effective_permission_for_ctx,
    effective_permission_for_principal, evaluate_permission, evaluate_permission_detailed,
    intersect_api_key_permission, AclRule, AclService, PermissionEvaluation,
};
pub use quota::{
    user_scope_key, QuotaService, ReserveQuotaParams, PENDING_UPLOADS_RETRY_AFTER_SECS,
    SYSTEM_SCOPE,
};
pub use seed::{seed_defaults, SeedResult};
pub use storage;
pub use uploads::UploadService;
pub use users::{
    allocate_unique_handle, ensure_system_roots, ensure_user_home_and_quota, user_home_path,
    UserService,
};

#[cfg(test)]
mod tests {
    use super::*;
    use api_types::{AclSubjectType, ApiKeyEnvironment, ContentDisposition, Permission, Role};
    use chrono::Utc;
    use uuid::Uuid;

    fn make_role_rule(prefix: &str, role: Role, perm: Permission) -> AclRule {
        AclRule {
            id: Uuid::now_v7(),
            path_prefix: prefix.to_owned(),
            subject_type: AclSubjectType::Role,
            subject_role: Some(role),
            subject_user_id: None,
            permission: perm,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    fn make_user_rule(prefix: &str, user_id: Uuid, perm: Permission) -> AclRule {
        AclRule {
            id: Uuid::now_v7(),
            path_prefix: prefix.to_owned(),
            subject_type: AclSubjectType::User,
            subject_role: None,
            subject_user_id: Some(user_id),
            permission: perm,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    #[test]
    fn vfs_path_normalization_me_alias_and_handle_derivation() {
        assert_eq!(normalize_fs_path("/").unwrap(), "/");
        assert_eq!(normalize_fs_path("///").unwrap(), "/");
        assert_eq!(
            normalize_fs_path("/shared//team///doc.pdf/").unwrap(),
            "/shared/team/doc.pdf"
        );
        assert_eq!(normalize_fs_path("/me").unwrap(), "/me");
        assert_eq!(normalize_fs_path("/me/docs/a.txt").unwrap(), "/me/docs/a.txt");

        for bad in [
            "",
            "relative/path.txt",
            "me/docs",
            "/../etc/passwd",
            "/a/../b",
            "/a/./b",
            "/a/%2e%2e/b",
            "/a/%252E%252E/b",
            "/a/b\0c",
            "/a\\b",
            "/a/%5cb",
            "/a/\n/b",
        ] {
            assert!(
                normalize_fs_path(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }

        assert_eq!(split_parent_and_name("/"), (None, "/".to_owned()));
        assert_eq!(
            split_parent_and_name("/shared"),
            (Some("/".to_owned()), "shared".to_owned())
        );
        assert_eq!(
            split_parent_and_name("/users/alice/docs/a.pdf"),
            (Some("/users/alice/docs".to_owned()), "a.pdf".to_owned())
        );

        assert_eq!(resolve_me_path("/me", "alice"), "/users/alice");
        assert_eq!(
            resolve_me_path("/me/docs/a.pdf", "alice"),
            "/users/alice/docs/a.pdf"
        );
        // Must not expand partial segment matches.
        assert_eq!(resolve_me_path("/media/a.png", "alice"), "/media/a.png");

        assert!(path_matches_dir_prefix("/users/alice", "/"));
        assert!(path_matches_dir_prefix("/users/alice", "/users/alice"));
        assert!(path_matches_dir_prefix("/users/alice/a.png", "/users/alice"));
        assert!(!path_matches_dir_prefix("/users/alice2", "/users/alice"));
        assert!(is_strict_ancestor("/users", "/users/alice"));
        assert!(!is_strict_ancestor("/users/alice", "/users/alice"));

        assert_eq!(
            ancestor_paths("/users/alice/docs"),
            vec!["/", "/users", "/users/alice", "/users/alice/docs"]
        );

        assert_eq!(derive_handle("Alice.Smith+work@Example.com", "fb"), "alice-smith-work");
        assert_eq!(derive_handle("___@example.com", "Sub_123"), "sub-123");
        assert_eq!(derive_handle("!!!@example.com", "!!!"), "user");
        assert_eq!(
            derive_handle(&format!("{}@example.com", "a".repeat(50)), "fb").len(),
            32
        );
    }

    #[test]
    fn permission_engine_lpm_user_over_role_db_over_defaults() {
        let alice_id = Uuid::now_v7();
        let bob_id = Uuid::now_v7();

        // Built-in defaults with no DB rules
        assert_eq!(
            evaluate_permission(Role::Admin, alice_id, "alice", "/", &[]),
            Permission::Write
        );
        assert_eq!(
            evaluate_permission(Role::Admin, alice_id, "alice", "/users/bob/secret", &[]),
            Permission::Write
        );
        assert_eq!(
            evaluate_permission(Role::Member, alice_id, "alice", "/users/alice", &[]),
            Permission::Write
        );
        assert_eq!(
            evaluate_permission(Role::Member, alice_id, "alice", "/users/alice/a/b.txt", &[]),
            Permission::Write
        );
        assert_eq!(
            evaluate_permission(Role::Member, alice_id, "alice", "/users/alice2", &[]),
            Permission::None
        );
        assert_eq!(
            evaluate_permission(Role::Member, alice_id, "alice", "/shared", &[]),
            Permission::Read
        );
        assert_eq!(
            evaluate_permission(Role::Member, alice_id, "alice", "/shared/doc.pdf", &[]),
            Permission::Read
        );
        assert_eq!(
            evaluate_permission(Role::Member, alice_id, "alice", "/shared2/doc.pdf", &[]),
            Permission::None
        );
        assert_eq!(
            evaluate_permission(Role::Member, alice_id, "alice", "/users/bob", &[]),
            Permission::None
        );
        assert_eq!(
            evaluate_permission(Role::Member, alice_id, "alice", "/", &[]),
            Permission::None
        );

        // DB rules beat defaults; longest prefix wins; user beats role at equal prefix length.
        let rules = vec![
            make_role_rule("/shared", Role::Member, Permission::None),
            make_role_rule("/shared/team", Role::Member, Permission::Read),
            make_user_rule("/shared/team", alice_id, Permission::Write),
            make_role_rule("/shared/team/locked", Role::Member, Permission::Read),
            make_user_rule("/users/alice/readonly", alice_id, Permission::Read),
            make_user_rule("/users/bob/collab", alice_id, Permission::Write),
            make_user_rule("/users/bob/collab", bob_id, Permission::Read),
        ];

        // DB rule overrides built-in /shared -> read to none for members.
        assert_eq!(
            evaluate_permission(Role::Member, bob_id, "bob", "/shared", &rules),
            Permission::None
        );
        // Longer prefix /shared/team grants read to bob, user rule grants write to alice.
        assert_eq!(
            evaluate_permission(Role::Member, bob_id, "bob", "/shared/team/a.txt", &rules),
            Permission::Read
        );
        assert_eq!(
            evaluate_permission(Role::Member, alice_id, "alice", "/shared/team/a.txt", &rules),
            Permission::Write
        );
        // Even longer role prefix beats shorter user prefix (longest prefix wins!).
        assert_eq!(
            evaluate_permission(Role::Member, alice_id, "alice", "/shared/team/locked/x", &rules),
            Permission::Read
        );
        // Explicit DB rule narrows alice's own home subdir.
        assert_eq!(
            evaluate_permission(Role::Member, alice_id, "alice", "/users/alice/readonly/x", &rules),
            Permission::Read
        );
        // Explicit DB rule grants alice write on bob's collab folder.
        assert_eq!(
            evaluate_permission(Role::Member, alice_id, "alice", "/users/bob/collab/f.txt", &rules),
            Permission::Write
        );
        // Admin always gets write regardless of deny rules.
        assert_eq!(
            evaluate_permission(Role::Admin, alice_id, "alice", "/shared", &rules),
            Permission::Write
        );
    }

    #[test]
    fn api_key_intersection_and_traversal_filtering() {
        let alice_id = Uuid::now_v7();
        let rules = vec![make_user_rule("/users/bob/shared-doc", alice_id, Permission::Read)];

        // Alice session traversal:
        // / -> visible (ancestor of /shared, /users/alice, /users/bob/shared-doc)
        // /shared -> visible (read)
        // /users -> visible (ancestor of /users/alice)
        // /users/alice -> visible (write)
        // /users/bob -> visible (ancestor of /users/bob/shared-doc)
        // /users/bob/private -> hidden!
        // /users/carol -> hidden!
        // /secret -> hidden!
        for visible_dir in [
            "/",
            "/shared",
            "/users",
            "/users/alice",
            "/users/bob",
            "/users/bob/shared-doc",
        ] {
            assert!(
                can_traverse_dir(Role::Member, alice_id, "alice", visible_dir, &rules, None),
                "expected '{visible_dir}' visible to alice"
            );
        }
        for hidden_dir in ["/users/bob/private", "/users/carol", "/secret"] {
            assert!(
                !can_traverse_dir(Role::Member, alice_id, "alice", hidden_dir, &rules, None),
                "expected '{hidden_dir}' hidden from alice"
            );
        }

        // Read-only API key with empty allowed_prefixes narrows write -> read, never escalates none -> read.
        let ro_all = Some((Permission::Read, [].as_slice()));
        assert_eq!(
            effective_permission_for_principal(
                Role::Member,
                alice_id,
                "alice",
                "/users/alice/doc.txt",
                &rules,
                ro_all,
            ),
            Permission::Read
        );
        assert_eq!(
            effective_permission_for_principal(
                Role::Member,
                alice_id,
                "alice",
                "/users/carol/doc.txt",
                &rules,
                ro_all,
            ),
            Permission::None
        );

        // API key restricted to ["/shared/team"] hides /users and /shared/other.
        let scoped = ["/shared/team".to_owned()];
        let ro_scoped = Some((Permission::Read, scoped.as_slice()));
        assert!(can_traverse_dir(
            Role::Member,
            alice_id,
            "alice",
            "/",
            &rules,
            ro_scoped
        ));
        assert!(can_traverse_dir(
            Role::Member,
            alice_id,
            "alice",
            "/shared",
            &rules,
            ro_scoped
        ));
        assert!(can_traverse_dir(
            Role::Member,
            alice_id,
            "alice",
            "/shared/team",
            &rules,
            ro_scoped
        ));
        assert!(!can_traverse_dir(
            Role::Member,
            alice_id,
            "alice",
            "/users",
            &rules,
            ro_scoped
        ));
        assert!(!can_traverse_dir(
            Role::Member,
            alice_id,
            "alice",
            "/shared/other",
            &rules,
            ro_scoped
        ));

        // API key pointing to a path the owner cannot read cannot escalate permission.
        let unauth_scope = ["/users/carol".to_owned()];
        assert!(!can_traverse_dir(
            Role::Member,
            alice_id,
            "alice",
            "/",
            &rules,
            Some((Permission::Write, unauth_scope.as_slice()))
        ));

        // Admin's read-only API key is narrowed to Read.
        assert_eq!(
            effective_permission_for_principal(
                Role::Admin,
                alice_id,
                "alice",
                "/users/carol/x",
                &[],
                ro_all,
            ),
            Permission::Read
        );
    }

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
        assert_eq!(sanitize_login_redirect(Some("/files?path=/me")), "/files?path=/me");
        assert_eq!(sanitize_login_redirect(Some("/")), "/");
        assert_eq!(sanitize_login_redirect(None), "/");
        assert_eq!(sanitize_login_redirect(Some("")), "/");
        assert_eq!(sanitize_login_redirect(Some("//evil.com")), "/");
        assert_eq!(sanitize_login_redirect(Some("https://evil.com")), "/");
        assert_eq!(sanitize_login_redirect(Some("/\\evil.com")), "/");
        assert_eq!(sanitize_login_redirect(Some("/ok\r\nSet-Cookie: bad")), "/");
    }

    #[test]
    fn oidc_anti_email_hijack_and_ed25519_jwks_verification() {
        // Anti-email-hijack: email already linked to any issuer/subject is rejected with 403.
        assert!(OidcService::ensure_email_linkable(None, None).is_ok());
        let err = OidcService::ensure_email_linkable(
            Some("https://idp.example.com"),
            Some("other-sub"),
        )
        .unwrap_err();
        assert_eq!(err.error_code(), "access_denied");
        assert_eq!(
            err.http_status(),
            api_types::AppError::forbidden("x").http_status()
        );

        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        use jsonwebtoken::jwk::{Jwk, JwkSet};
        use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};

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
            pub_cmd
                .stdin
                .as_mut()
                .unwrap()
                .write_all(&priv_der.stdout)
                .unwrap();
        }
        let pub_der = pub_cmd.wait_with_output().expect("openssl pkey output");
        assert!(pub_der.status.success(), "openssl pubout failed");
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

        assert!(OidcService::verify_id_token_with_jwks(
            &token,
            &jwks,
            "https://idp.example.com",
            "file-api-client",
            "wrong-nonce",
        )
        .is_err());
        assert!(OidcService::verify_id_token_with_jwks(
            &token,
            &jwks,
            "https://idp.example.com",
            "other-client",
            "nonce-123",
        )
        .is_err());
        assert!(OidcService::verify_id_token_with_jwks(
            &token,
            &jwks,
            "https://evil-idp.example.com",
            "file-api-client",
            "nonce-123",
        )
        .is_err());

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
        assert_eq!(parsed.prefix.len(), 8);
        assert_eq!(parsed.secret.len(), 32);

        assert!(verify_api_key_secret(pepper, &parsed.secret, &generated.secret_hash));
        assert!(!verify_api_key_secret(
            b"wrong-pepper",
            &parsed.secret,
            &generated.secret_hash
        ));
    }

    #[test]
    fn mime_inference_and_active_content_forced_attachment() {
        assert_eq!(
            resolve_content_type("/me/photo.png", None).as_deref(),
            Some("image/png")
        );
        assert_eq!(
            resolve_content_type("/me/unknown.bin_no_ext", None).as_deref(),
            Some("application/octet-stream")
        );
        assert_eq!(
            resolve_content_type("/me/file.txt", Some("application/json; charset=utf-8")).as_deref(),
            Some("application/json")
        );
        assert!(resolve_content_type("/me/x", Some("not-a-mime")).is_none());

        assert_eq!(
            effective_disposition(ContentDisposition::Inline, "image/svg+xml", false),
            ContentDisposition::Attachment
        );
        assert_eq!(
            effective_disposition(ContentDisposition::Inline, "text/html", false),
            ContentDisposition::Attachment
        );
        assert_eq!(
            effective_disposition(ContentDisposition::Inline, "image/png", true),
            ContentDisposition::Attachment
        );
        assert_eq!(
            effective_disposition(ContentDisposition::Inline, "image/png", false),
            ContentDisposition::Inline
        );
    }

    #[test]
    fn download_url_signer_verifies_and_rejects_tampering() {
        let signer = DownloadUrlSigner::new(b"dedicated-download-secret");
        let now = Utc::now().timestamp();
        let params = SignedDownloadParams {
            node_id: Uuid::now_v7(),
            version_id: Some("ver-123".to_owned()),
            exp: now + 300,
            disp: ContentDisposition::Inline,
            filename: "photo.png".to_owned(),
        };
        let sig = signer.sign(&params);
        assert!(signer.verify(&params, &sig, now).is_ok());
        assert_eq!(
            signer.verify(&params, &sig, params.exp + 1),
            Err(CryptoError::SignatureExpired)
        );

        let mut tampered = params.clone();
        tampered.filename = "evil.html".to_owned();
        assert_eq!(
            signer.verify(&tampered, &sig, now),
            Err(CryptoError::InvalidSignature)
        );
    }

    #[test]
    fn member_defaults_and_traversal_include_public_and_internal() {
        let alice_id = Uuid::now_v7();
        for p in ["/public", "/public/img.png", "/internal", "/internal/docs/a.pdf"] {
            assert_eq!(
                evaluate_permission(Role::Member, alice_id, "alice", p, &[]),
                Permission::Read,
                "expected member read default on '{p}'"
            );
        }
        assert_eq!(
            evaluate_permission(Role::Member, alice_id, "alice", "/public2/x", &[]),
            Permission::None
        );
        assert_eq!(
            evaluate_permission(Role::Member, alice_id, "alice", "/internal2/x", &[]),
            Permission::None
        );
        for d in ["/", "/public", "/internal", "/shared", "/users", "/users/alice"] {
            assert!(
                can_traverse_dir(Role::Member, alice_id, "alice", d, &[], None),
                "expected member traversal on '{d}'"
            );
        }
        // DB deny rule overrides built-in /public and /internal defaults for member.
        let rules = vec![
            make_role_rule("/public", Role::Member, Permission::None),
            make_role_rule("/internal", Role::Member, Permission::None),
        ];
        assert_eq!(
            evaluate_permission(Role::Member, alice_id, "alice", "/public/a.txt", &rules),
            Permission::None
        );
        assert_eq!(
            evaluate_permission(Role::Member, alice_id, "alice", "/internal/a.txt", &rules),
            Permission::None
        );
    }

    #[test]
    fn anonymous_zone_permission_helpers_are_strict() {
        use api_types::NetworkZone;

        // External zone: file-only read under /public/...; zero listing/traversal.
        assert!(anonymous_can_read_file(NetworkZone::External, "/public/logo.png"));
        assert!(anonymous_can_read_file(NetworkZone::External, "/public/assets/logo.png"));
        assert!(!anonymous_can_read_file(NetworkZone::External, "/public"));
        assert!(!anonymous_can_read_file(NetworkZone::External, "/public2/x"));
        assert!(!anonymous_can_read_file(NetworkZone::External, "/internal/doc.pdf"));
        assert!(!anonymous_can_read_file(NetworkZone::External, "/shared/doc.pdf"));
        assert!(!anonymous_can_read_file(NetworkZone::External, "/users/alice/doc.pdf"));

        assert!(!anonymous_can_list_dir(NetworkZone::External, "/"));
        assert!(!anonymous_can_list_dir(NetworkZone::External, "/public"));
        assert!(!anonymous_can_list_dir(NetworkZone::External, "/internal"));

        assert!(!anonymous_can_traverse_dir(NetworkZone::External, "/"));
        assert!(!anonymous_can_traverse_dir(NetworkZone::External, "/public"));
        assert!(!anonymous_can_traverse_dir(NetworkZone::External, "/internal"));

        // Internal zone: read /public/... and /internal/... files; list /internal subtree; traverse / and /internal subtree.
        assert!(anonymous_can_read_file(NetworkZone::Internal, "/public/logo.png"));
        assert!(!anonymous_can_read_file(NetworkZone::Internal, "/public"));
        assert!(anonymous_can_read_file(NetworkZone::Internal, "/internal/doc.pdf"));
        assert!(anonymous_can_read_file(NetworkZone::Internal, "/internal/sub/doc.pdf"));
        assert!(!anonymous_can_read_file(NetworkZone::Internal, "/internal"));
        assert!(!anonymous_can_read_file(NetworkZone::Internal, "/internal2/doc.pdf"));
        assert!(!anonymous_can_read_file(NetworkZone::Internal, "/shared/doc.pdf"));
        assert!(!anonymous_can_read_file(NetworkZone::Internal, "/users/alice/doc.pdf"));

        assert!(!anonymous_can_list_dir(NetworkZone::Internal, "/"));
        assert!(!anonymous_can_list_dir(NetworkZone::Internal, "/public"));
        assert!(!anonymous_can_list_dir(NetworkZone::Internal, "/shared"));
        assert!(anonymous_can_list_dir(NetworkZone::Internal, "/internal"));
        assert!(anonymous_can_list_dir(NetworkZone::Internal, "/internal/team"));

        assert!(anonymous_can_traverse_dir(NetworkZone::Internal, "/"));
        assert!(anonymous_can_traverse_dir(NetworkZone::Internal, "/internal"));
        assert!(anonymous_can_traverse_dir(NetworkZone::Internal, "/internal/team"));
        assert!(!anonymous_can_traverse_dir(NetworkZone::Internal, "/public"));
        assert!(!anonymous_can_traverse_dir(NetworkZone::Internal, "/shared"));
        assert!(!anonymous_can_traverse_dir(NetworkZone::Internal, "/users"));

        // Anonymous AuthContext safety & 401 behavior.
        let anon = AuthContext::Anonymous {
            zone: NetworkZone::External,
        };
        assert!(anon.is_anonymous());
        assert_eq!(anon.zone(), Some(NetworkZone::External));
        assert!(anon.user_id().is_none());
        assert!(anon.user_handle().is_none());
        assert!(anon.user_role().is_none());
        assert!(anon.actor_type().is_none());
        assert!(anon.actor_id().is_none());
        assert!(anon.actor_scope_key().is_none());
        let unauth_status = api_types::AppError::unauthorized("x").http_status();
        assert_eq!(
            anon.require_authenticated().unwrap_err().http_status(),
            unauth_status
        );
        assert_eq!(
            anon.require_session().unwrap_err().http_status(),
            unauth_status
        );
        assert_eq!(
            anon.require_admin_session().unwrap_err().http_status(),
            unauth_status
        );
        assert_eq!(
            effective_permission_for_ctx(&anon, "/public/a.png", &[]),
            Permission::None
        );
        assert!(!can_traverse_dir_for_ctx(&anon, "/", &[]));
        assert_eq!(
            FsService::resolve_path(&anon, "/me").unwrap_err().http_status(),
            unauth_status
        );
        assert_eq!(
            FsService::resolve_path(&anon, "/me/docs/a.txt")
                .unwrap_err()
                .http_status(),
            unauth_status
        );
        assert_eq!(
            FsService::resolve_path(&anon, "/public/logo.png").unwrap(),
            "/public/logo.png"
        );
    }

    #[test]
    fn config_zone_helpers_and_default_secret_detection() {
        use api_types::NetworkZone;

        let mut cfg = AppConfig {
            database_url: "postgres://u:p@127.0.0.1:5432/db".to_owned(),
            api_addr: "0.0.0.0:8080".to_owned(),
            internal_api_addr: Some("0.0.0.0:8082".to_owned()),
            download_addr: "0.0.0.0:8081".to_owned(),
            public_api_base_url: "https://files.example.com".to_owned(),
            internal_api_base_url: Some("http://files.internal:8082".to_owned()),
            public_admin_base_url: "https://admin.example.com".to_owned(),
            internal_admin_base_url: "http://files.internal:8082".to_owned(),
            public_download_base_url: "https://dl.example.com".to_owned(),
            internal_download_base_url: "http://dl.internal:8081".to_owned(),
            api_key_pepper: "dev-only-api-key-pepper-change-me-32bytes".to_owned(),
            session_pepper: "custom-session-pepper-0123456789abcdef".to_owned(),
            download_signing_secret: "custom-download-secret-0123456789abcd".to_owned(),
            cookie_secure: true,
            internal_cookie_secure: false,
            cors_allowed_origins: vec![],
            session_ttl_secs: 3600,
            public_cache_max_age_secs: 300,
            oidc_provider_name: "SSO".to_owned(),
            oidc: Some(OidcConfig {
                issuer_url: "https://idp.example.com".to_owned(),
                client_id: "client".to_owned(),
                client_secret: None,
                redirect_uri: "https://admin.example.com/v1/auth/oidc/callback".to_owned(),
                internal_redirect_uri: "http://files.internal:8082/v1/auth/oidc/callback"
                    .to_owned(),
                provider_name: "SSO".to_owned(),
                scopes: "openid email profile".to_owned(),
                admin_emails: vec![],
                allowed_domains: vec![],
                allow_any_user: false,
                default_role: Role::Member,
                allow_unverified_email: false,
                end_session_enabled: false,
            }),
            seed_admin_emails: vec![],
            system_quota_bytes: 1024,
            default_user_quota_bytes: 512,
            max_concurrent_pending_uploads: 5,
            s3_internal_endpoint: "http://127.0.0.1:9000".to_owned(),
            s3_public_endpoint: "http://localhost:9000".to_owned(),
            s3_region: "us-west-004".to_owned(),
            s3_access_key_id: "k".to_owned(),
            s3_secret_access_key: "s".to_owned(),
            s3_force_path_style: true,
            s3_bucket: "bucket".to_owned(),
            s3_timeout_secs: 5,
            s3_io_timeout_secs: 10,
            s3_max_retries: 1,
            cache_dir: std::path::PathBuf::from("/tmp/cache"),
            cache_memory_bytes: 1024,
            cache_disk_bytes: 0,
            cache_max_object_bytes: 512,
            cache_file_size_bytes: 1024,
            cache_direct_io: false,
            cache_max_inflight_downloads: 4,
            upload_max_single_bytes: 1024,
            upload_presign_ttl_secs: 60,
            download_url_ttl_secs: 60,
            proxy_upload_enabled: true,
            proxy_upload_max_bytes: 1024,
            worker_enabled: false,
            worker_concurrency: 1,
            worker_poll_interval_ms: 1000,
        };

        assert!(cfg.has_default_dev_secrets());
        cfg.api_key_pepper = "custom-api-key-pepper-0123456789abcdef".to_owned();
        assert!(!cfg.has_default_dev_secrets());

        assert_eq!(
            cfg.admin_base_url(NetworkZone::External),
            "https://admin.example.com"
        );
        assert_eq!(
            cfg.admin_base_url(NetworkZone::Internal),
            "http://files.internal:8082"
        );
        assert_eq!(
            cfg.download_base_url(NetworkZone::External),
            "https://dl.example.com"
        );
        assert_eq!(
            cfg.download_base_url(NetworkZone::Internal),
            "http://dl.internal:8081"
        );
        assert!(cfg.cookie_secure_for_zone(NetworkZone::External));
        assert!(!cfg.cookie_secure_for_zone(NetworkZone::Internal));

        let oidc = cfg.oidc.as_ref().unwrap();
        assert_eq!(
            oidc.redirect_uri_for_zone(NetworkZone::External),
            "https://admin.example.com/v1/auth/oidc/callback"
        );
        assert_eq!(
            oidc.redirect_uri_for_zone(NetworkZone::Internal),
            "http://files.internal:8082/v1/auth/oidc/callback"
        );
    }

    #[test]
    fn audit_redaction_strips_nested_secrets() {
        let input = serde_json::json!({
            "name": "ci-key",
            "secret": "fapi_live_123",
            "nested": { "api_key": "abc", "safe": 42 }
        });
        let redacted = redact_secrets(input);
        assert_eq!(redacted["secret"], "[REDACTED]");
        assert_eq!(redacted["nested"]["api_key"], "[REDACTED]");
        assert_eq!(redacted["nested"]["safe"], 42);
    }
}
