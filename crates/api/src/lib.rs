//! Axum 0.8 + `utoipa-axum` HTTP control plane (`:8080`) and isolated download listener (`:8081`).

pub mod delivery;
pub mod error;
pub mod extractors;
pub mod idempotency;
pub mod middleware;
pub mod openapi;
pub mod routes;
pub mod state;

pub use api_types;
pub use cache;
pub use error::{problem_response, ApiError, PROBLEM_JSON_CONTENT_TYPE};
pub use file_api_core;
pub use openapi::{build_openapi_from_parts, DOCS_HTML};
pub use routes::{api_router, api_router_for_zone, build_openapi, download_router, internal_api_router};
pub use state::{
    AppState, CSRF_HEADER_NAME, IDEMPOTENCY_KEY_HEADER, JSON_BODY_LIMIT_BYTES,
    OIDC_BIND_COOKIE_NAME, REQUEST_ID_HEADER, SESSION_COOKIE_NAME,
};
pub use storage;
pub use worker;

#[cfg(test)]
mod tests {
    use super::*;
    use api_types::ContentDisposition;
    use axum::body::Body;
    use cache::NoopSmallFileCache;
    use chrono::Utc;
    use file_api_core::{AppConfig, DownloadUrlSigner, SignedDownloadParams};
    use http::{header, Request, StatusCode};
    use http_body_util::BodyExt;
    use std::path::PathBuf;
    use std::sync::Arc;
    use storage::MemoryStorage;
    use tower::ServiceExt;
    use uuid::Uuid;

    fn test_state() -> AppState {
        let cfg = AppConfig {
            database_url: "postgres://unused:unused@127.0.0.1:5432/unused".to_owned(),
            api_addr: "127.0.0.1:0".to_owned(),
            internal_api_addr: Some("127.0.0.1:0".to_owned()),
            download_addr: "127.0.0.1:0".to_owned(),
            public_api_base_url: "http://localhost:8080".to_owned(),
            internal_api_base_url: Some("http://localhost:8082".to_owned()),
            public_admin_base_url: "http://localhost:5173".to_owned(),
            internal_admin_base_url: "http://localhost:8082".to_owned(),
            public_download_base_url: "http://localhost:8081".to_owned(),
            internal_download_base_url: "http://localhost:8081".to_owned(),
            api_key_pepper: "test-api-key-pepper-0123456789abcdef".to_owned(),
            session_pepper: "test-session-pepper-0123456789abcdef".to_owned(),
            download_signing_secret: "test-download-signing-secret-0123456789".to_owned(),
            cookie_secure: false,
            internal_cookie_secure: false,
            cors_allowed_origins: vec!["http://localhost:5173".to_owned()],
            session_ttl_secs: 3600,
            public_cache_max_age_secs: 300,
            oidc_provider_name: "SSO".to_owned(),
            oidc: None,
            seed_admin_emails: vec!["admin@example.com".to_owned()],
            system_quota_bytes: 100 * 1024 * 1024 * 1024,
            default_user_quota_bytes: 10 * 1024 * 1024 * 1024,
            max_concurrent_pending_uploads: 50,
            s3_internal_endpoint: "http://127.0.0.1:9000".to_owned(),
            s3_public_endpoint: "http://localhost:9000".to_owned(),
            s3_region: "us-west-004".to_owned(),
            s3_access_key_id: "key".to_owned(),
            s3_secret_access_key: "secret".to_owned(),
            s3_force_path_style: true,
            s3_bucket: "file-api-dev".to_owned(),
            s3_timeout_secs: 5,
            s3_io_timeout_secs: 10,
            s3_max_retries: 1,
            cache_dir: PathBuf::from("/tmp/file-api-test-cache"),
            cache_memory_bytes: 1024 * 1024,
            cache_disk_bytes: 4 * 1024 * 1024,
            cache_max_object_bytes: 512 * 1024,
            cache_file_size_bytes: 1024 * 1024,
            cache_direct_io: false,
            cache_max_inflight_downloads: 16,
            upload_max_single_bytes: 67_108_864,
            upload_presign_ttl_secs: 900,
            download_url_ttl_secs: 900,
            proxy_upload_enabled: true,
            proxy_upload_max_bytes: 10_485_760,
            worker_enabled: false,
            worker_concurrency: 1,
            worker_poll_interval_ms: 2000,
        };
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy(&cfg.database_url)
            .expect("lazy pg pool");
        let store: Arc<dyn storage::ObjectStorage> = Arc::new(MemoryStorage::new());
        let cache: Arc<dyn cache::SmallFileCache> = Arc::new(NoopSmallFileCache::new(512 * 1024, 16));
        AppState::new(cfg, pool, store, cache, None)
    }

    #[tokio::test]
    async fn health_live_and_request_id_header() {
        let app = api_router(test_state());
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/health/live")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let req_id = resp
            .headers()
            .get(REQUEST_ID_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap();
        assert!(req_id.starts_with("req_"), "unexpected request id: {req_id}");

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["status"], "ok");
    }

    #[tokio::test]
    async fn openapi_json_and_yaml_expose_vfs_routes_only() {
        let app = api_router(test_state());

        let json_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/openapi.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(json_resp.status(), StatusCode::OK);
        let raw = json_resp.into_body().collect().await.unwrap().to_bytes();
        let doc: serde_json::Value = serde_json::from_slice(&raw).unwrap();

        assert_eq!(doc["openapi"], "3.1.0");

        // Zero legacy bucket/project/admin-auth routes
        assert!(doc["paths"]["/v1/buckets"].is_null());
        assert!(doc["paths"]["/v1/projects"].is_null());
        assert!(doc["paths"]["/v1/admin/auth/login"].is_null());
        assert!(doc["paths"]["/v1/admin/auth/oidc/config"].is_null());
        assert!(doc["paths"]["/health/live"].is_null());

        // Auth routes
        assert!(doc["paths"]["/v1/auth/oidc/config"]["get"].is_object());
        assert!(doc["paths"]["/v1/auth/oidc/start"]["get"].is_object());
        assert!(doc["paths"]["/v1/auth/oidc/callback"]["get"].is_object());
        assert!(doc["paths"]["/v1/auth/logout"]["post"].is_object());
        assert!(doc["paths"]["/v1/auth/me"]["get"].is_object());

        // VFS routes
        assert!(doc["paths"]["/v1/fs/list"]["get"].is_object());
        assert!(doc["paths"]["/v1/fs/stat"]["get"].is_object());
        assert!(doc["paths"]["/v1/fs/mkdir"]["post"].is_object());
        assert!(doc["paths"]["/v1/fs/move"]["post"].is_object());
        assert!(doc["paths"]["/v1/fs"]["delete"].is_object());
        assert!(doc["paths"]["/v1/fs/content"]["put"].is_object());
        assert!(doc["paths"]["/v1/fs/content"]["get"].is_object());
        assert!(doc["paths"]["/v1/fs/content"]["head"].is_object());
        assert!(doc["paths"]["/v1/fs/download-url"]["post"].is_object());
        assert!(doc["paths"]["/v1/fs/uploads"]["post"].is_object());
        assert!(doc["paths"]["/v1/fs/uploads/{upload_id}"]["get"].is_object());
        assert!(doc["paths"]["/v1/fs/uploads/{upload_id}"]["delete"].is_object());
        assert!(doc["paths"]["/v1/fs/uploads/{upload_id}/complete"]["post"].is_object());
        assert!(doc["paths"]["/v1/fs/uploads/{upload_id}/abort"]["post"].is_object());

        // API keys
        assert!(doc["paths"]["/v1/api-keys"]["get"].is_object());
        assert!(doc["paths"]["/v1/api-keys"]["post"].is_object());
        assert!(doc["paths"]["/v1/api-keys/{key_id}"]["delete"].is_object());

        // Admin routes
        assert!(doc["paths"]["/v1/admin/users"]["get"].is_object());
        assert!(doc["paths"]["/v1/admin/users/{user_id}"]["patch"].is_object());
        assert!(doc["paths"]["/v1/admin/acls"]["get"].is_object());
        assert!(doc["paths"]["/v1/admin/acls"]["post"].is_object());
        assert!(doc["paths"]["/v1/admin/acls/{acl_id}"]["delete"].is_object());
        assert!(doc["paths"]["/v1/admin/permissions/check"]["get"].is_object());
        assert!(doc["paths"]["/v1/admin/usage"]["get"].is_object());
        assert!(doc["paths"]["/v1/admin/audit-logs"]["get"].is_object());
        assert!(doc["paths"]["/v1/admin/jobs"]["get"].is_object());

        assert_eq!(
            doc["paths"]["/v1/admin/usage"]["get"]["x-audience"],
            "internal"
        );
        assert_eq!(doc["paths"]["/v1/fs/list"]["get"]["x-audience"], "public");
        assert!(doc["components"]["schemas"]["ProblemDetails"].is_object());
        assert!(doc["components"]["schemas"]["NetworkZone"].is_object());
        assert!(doc["components"]["securitySchemes"]["apiKeyAuth"].is_object());
        assert!(doc["components"]["securitySchemes"]["adminSession"].is_object());

        let auth_me_props = &doc["components"]["schemas"]["AuthMeResponse"]["properties"];
        assert!(auth_me_props["network_zone"].is_object());
        assert!(auth_me_props["public_api_base_url"].is_object());
        assert!(auth_me_props["internal_api_base_url"].is_object());

        // No separate /p/*, /i/*, or /i-list routes.
        for path_key in doc["paths"].as_object().unwrap().keys() {
            assert!(!path_key.starts_with("/p/"), "unexpected route {path_key}");
            assert!(!path_key.starts_with("/i/"), "unexpected route {path_key}");
            assert_ne!(path_key, "/i-list", "unexpected route {path_key}");
        }

        // Read/download-url operations expose optional auth ({}) alongside apiKeyAuth & adminSession.
        for (path, method) in [
            ("/v1/fs/list", "get"),
            ("/v1/fs/stat", "get"),
            ("/v1/fs/content", "get"),
            ("/v1/fs/content", "head"),
            ("/v1/fs/download-url", "post"),
        ] {
            let sec = doc["paths"][path][method]["security"]
                .as_array()
                .expect("security array");
            assert!(
                sec.iter().any(|item| item == &serde_json::json!({})),
                "expected empty security entry on {method} {path}: {sec:?}"
            );
            assert!(sec.iter().any(|item| item.get("apiKeyAuth").is_some()));
            assert!(sec.iter().any(|item| item.get("adminSession").is_some()));
        }

        // Ensure query parameter structs emit `in: query`
        let list_params = doc["paths"]["/v1/fs/list"]["get"]["parameters"]
            .as_array()
            .expect("fs/list query params");
        assert!(list_params
            .iter()
            .any(|p| p["name"] == "path" && p["in"] == "query"));

        let yaml_resp = app
            .oneshot(
                Request::builder()
                    .uri("/openapi.yaml")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(yaml_resp.status(), StatusCode::OK);
        let yaml_bytes = yaml_resp.into_body().collect().await.unwrap().to_bytes();
        let yaml_text = std::str::from_utf8(&yaml_bytes).unwrap();
        assert!(yaml_text.contains("openapi: 3.1.0"));
        assert!(yaml_text.contains("/v1/fs/list:"));
        assert!(!yaml_text.contains("/v1/buckets"));
    }

    #[tokio::test]
    async fn docs_endpoint_serves_scalar_html() {
        let app = api_router(test_state());
        let resp = app
            .oneshot(Request::builder().uri("/docs").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let ct = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap();
        assert!(ct.contains("text/html"));
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let text = std::str::from_utf8(&body).unwrap();
        assert!(text.contains("@scalar/api-reference"));
        assert!(text.contains("/openapi.json"));
    }

    #[tokio::test]
    async fn admin_endpoints_reject_api_keys_strictly() {
        let app = api_router(test_state());
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/v1/admin/usage")
                    .header(
                        header::AUTHORIZATION,
                        "Bearer fapi_live_12345678_01234567890123456789012345678901",
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let ct = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap();
        assert_eq!(ct, PROBLEM_JSON_CONTENT_TYPE);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let problem: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(problem["code"], "admin_session_required");
    }

    #[tokio::test]
    async fn auth_oidc_endpoints_report_disabled_and_use_new_paths() {
        let app = api_router(test_state());

        let cfg_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/auth/oidc/config")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cfg_resp.status(), StatusCode::OK);
        let cfg_body = cfg_resp.into_body().collect().await.unwrap().to_bytes();
        let cfg_json: serde_json::Value = serde_json::from_slice(&cfg_body).unwrap();
        assert_eq!(cfg_json["enabled"], false);
        assert_eq!(cfg_json["provider_name"], "SSO");
        assert_eq!(cfg_json["authorize_url"], "/v1/auth/oidc/start");

        let start_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/auth/oidc/start")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(start_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        let old_login = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/admin/auth/login")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"email":"a@b.com","password":"pw"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(old_login.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn isolated_download_listener_rejects_unsigned_tampered_and_expired_without_cookies() {
        let state = test_state();
        let signer = DownloadUrlSigner::new(state.config.download_signing_secret.as_bytes());
        let app = download_router(state);
        let id = Uuid::now_v7();

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/c/{id}"))
                    .header(header::COOKIE, "file_api_session=fake-admin-cookie")
                    .header(header::AUTHORIZATION, "Bearer fapi_live_12345678_secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some(PROBLEM_JSON_CONTENT_TYPE)
        );

        let params = SignedDownloadParams {
            node_id: id,
            version_id: Some("v1".to_owned()),
            exp: Utc::now().timestamp() + 300,
            disp: ContentDisposition::Inline,
            filename: "photo.png".to_owned(),
        };
        let sig = signer.sign(&params);
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/c/{id}?v=v1&exp={}&disp=inline&filename=evil.html&sig={sig}",
                        params.exp
                    ))
                    .header(header::COOKIE, "file_api_session=fake-admin-cookie")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let expired = SignedDownloadParams {
            node_id: id,
            version_id: Some("v1".to_owned()),
            exp: Utc::now().timestamp() - 60,
            disp: ContentDisposition::Inline,
            filename: "photo.png".to_owned(),
        };
        let exp_sig = signer.sign(&expired);
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/c/{id}?v=v1&exp={}&disp=inline&filename=photo.png&sig={exp_sig}",
                        expired.exp
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/fs/list")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        for forbidden_path in ["/p/logo.png", "/i/doc.pdf", "/i-list"] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(forbidden_path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::NOT_FOUND,
                "expected download_router to omit {forbidden_path}"
            );
        }
    }

    #[tokio::test]
    async fn optional_flex_auth_is_fail_closed_and_preserves_zone() {
        use api_types::NetworkZone;
        use axum::extract::FromRequestParts;
        use extractors::OptionalFlexAuth;
        use file_api_core::AuthContext;

        let state = test_state();

        // Direct extractor tests: bad Authorization or empty cookie MUST return 401 (never Anonymous).
        for (label, auth_hdr, cookie_hdr) in [
            ("non-bearer", Some("Basic dXNlcjpwYXNz"), None),
            ("malformed-bearer", Some("Bearer not-a-valid-key"), None),
            ("empty-session-cookie", None, Some("file_api_session=")),
        ] {
            let mut builder = Request::builder().uri("/v1/fs/list?path=/");
            if let Some(a) = auth_hdr {
                builder = builder.header(header::AUTHORIZATION, a);
            }
            if let Some(c) = cookie_hdr {
                builder = builder.header(header::COOKIE, c);
            }
            let (mut parts, _) = builder.body(()).unwrap().into_parts();
            parts.extensions.insert(NetworkZone::Internal);
            let err = OptionalFlexAuth::from_request_parts(&mut parts, &state)
                .await
                .unwrap_err();
            assert_eq!(
                err.inner.http_status(),
                StatusCode::UNAUTHORIZED,
                "expected 401 for {label}"
            );
        }

        // Direct extractor test: no credentials produces Anonymous carrying listener zone.
        for zone in [NetworkZone::External, NetworkZone::Internal] {
            let (mut parts, _) = Request::builder()
                .uri("/v1/fs/list?path=/")
                .body(())
                .unwrap()
                .into_parts();
            parts.extensions.insert(zone);
            let OptionalFlexAuth(ctx) = OptionalFlexAuth::from_request_parts(&mut parts, &state)
                .await
                .unwrap();
            assert!(matches!(ctx, AuthContext::Anonymous { zone: z } if z == zone));
        }

        // Router-level symmetry and zone-specific anonymous authorization (no DB required).
        let ext = api_router(state.clone());
        let internal = internal_api_router(state);

        // Both listeners serve identical health/config endpoints.
        for (name, app) in [("external", &ext), ("internal", &internal)] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/health/live")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{name} /health/live");

            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/v1/auth/oidc/config")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{name} /v1/auth/oidc/config");
        }

        // Fail-closed over router: bad Bearer on Internal root list returns 401.
        let resp = internal
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v1/fs/list?path=/")
                    .header(header::AUTHORIZATION, "Basic invalid")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // Anonymous zone-gating rejections return 401 before touching Postgres.
        let cases = [
            (&ext, "GET", "/v1/fs/list?path=/", None),
            (&ext, "GET", "/v1/fs/list?path=/public", None),
            (&ext, "GET", "/v1/fs/list?path=/internal", None),
            (&ext, "GET", "/v1/fs/stat?path=/public", None),
            (&ext, "GET", "/v1/fs/stat?path=/internal/doc.pdf", None),
            (&ext, "GET", "/v1/fs/content?path=/internal/doc.pdf", None),
            (&ext, "GET", "/v1/fs/content?path=/shared/doc.pdf", None),
            (&ext, "POST", "/v1/fs/download-url", Some(r#"{"path":"/internal/doc.pdf"}"#)),
            (&ext, "POST", "/v1/fs/mkdir", Some(r#"{"path":"/public/sub"}"#)),
            (&internal, "GET", "/v1/fs/list?path=/public", None),
            (&internal, "GET", "/v1/fs/list?path=/shared", None),
            (&internal, "GET", "/v1/fs/list?path=/me", None),
            (&internal, "GET", "/v1/fs/stat?path=/", None),
            (&internal, "GET", "/v1/fs/stat?path=/public", None),
            (&internal, "GET", "/v1/fs/stat?path=/shared/doc.pdf", None),
            (&internal, "GET", "/v1/fs/content?path=/shared/doc.pdf", None),
            (&internal, "POST", "/v1/fs/download-url", Some(r#"{"path":"/shared/doc.pdf"}"#)),
            (&internal, "POST", "/v1/fs/mkdir", Some(r#"{"path":"/internal/sub"}"#)),
        ];
        for (app, method, uri, body) in cases {
            let mut req = Request::builder().method(method).uri(uri);
            let b = if let Some(json) = body {
                req = req.header(header::CONTENT_TYPE, "application/json");
                Body::from(json)
            } else {
                Body::empty()
            };
            let resp = app.clone().oneshot(req.body(b).unwrap()).await.unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::UNAUTHORIZED,
                "expected 401 for {method} {uri}"
            );
        }
    }
}
