//! OpenAPI 3.1 specification enrichment, YAML/JSON export handlers, and Scalar `/docs` page.

use axum::response::{Html, IntoResponse, Response};
use http::{header, HeaderValue, StatusCode};
use serde_json::json;
use std::sync::LazyLock;
use utoipa::openapi::extensions::ExtensionsBuilder;
use utoipa::openapi::security::{ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::openapi::tag::TagBuilder;
use utoipa::openapi::{Components, InfoBuilder, OpenApi, OpenApiVersion, ServerBuilder};

/// Cached JSON serialization of the OpenAPI 3.1 document.
static OPENAPI_JSON: LazyLock<String> = LazyLock::new(|| {
    let spec = crate::routes::build_openapi();
    serde_json::to_string_pretty(&spec).expect("OpenAPI spec serializes to JSON")
});

/// Cached YAML serialization of the OpenAPI 3.1 document.
static OPENAPI_YAML: LazyLock<String> = LazyLock::new(|| {
    let spec = crate::routes::build_openapi();
    spec.to_yaml().expect("OpenAPI spec serializes to YAML")
});

/// Minimal Scalar API Reference HTML pointing at `/openapi.json`.
pub const DOCS_HTML: &str = r#"<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>file-api Reference</title>
  </head>
  <body>
    <script id="api-reference" data-url="/openapi.json"></script>
    <script src="https://cdn.jsdelivr.net/npm/@scalar/api-reference"></script>
  </body>
</html>
"#;

/// Enriches the raw `utoipa-axum` OpenAPI output with OpenAPI 3.1 metadata, security schemes,
/// `ProblemDetails` component guarantee, tags, servers, and `x-audience` markers.
#[must_use]
pub fn build_openapi_from_parts(mut api: OpenApi) -> OpenApi {
    api.openapi = OpenApiVersion::Version31;
    api.info = InfoBuilder::new()
        .title("file-api")
        .version(env!("CARGO_PKG_VERSION"))
        .description(Some(
            "Self-hosted object storage gateway with direct Presigned PUT uploads, \
             hybrid small-file caching, scoped API keys, and RFC 9457 error responses.",
        ))
        .build();

    api.servers = Some(vec![ServerBuilder::new()
        .url("http://localhost:8080")
        .description(Some("Local control plane"))
        .build()]);

    api.tags = Some(vec![
        TagBuilder::new()
            .name("buckets")
            .description(Some("Logical bucket CRUD and upload policy configuration"))
            .build(),
        TagBuilder::new()
            .name("uploads")
            .description(Some("Direct Presigned PUT upload sessions via staging/"))
            .build(),
        TagBuilder::new()
            .name("files")
            .description(Some("File metadata, proxy uploads, async deletion, and downloads"))
            .build(),
        TagBuilder::new()
            .name("api-keys")
            .description(Some("Scoped machine API key management"))
            .build(),
        TagBuilder::new()
            .name("admin")
            .description(Some("Internal admin console endpoints (session cookie + CSRF only)"))
            .build(),
    ]);

    let components = api.components.get_or_insert_with(Components::new);
    components.add_security_scheme(
        "apiKeyAuth",
        SecurityScheme::Http(
            HttpBuilder::new()
                .scheme(HttpAuthScheme::Bearer)
                .bearer_format("fapi_{live|test}_{prefix}_{secret}")
                .description(Some("Scoped project API key passed via Authorization: Bearer"))
                .build(),
        ),
    );
    components.add_security_scheme(
        "adminSession",
        SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::with_description(
            crate::state::SESSION_COOKIE_NAME,
            "HttpOnly admin console session cookie (mutating requests require X-CSRF-Token)",
        ))),
    );

    // Ensure RFC 9457 ProblemDetails and FieldError schemas are always present.
    components.schemas.entry("ProblemDetails".to_owned()).or_insert_with(|| {
        <api_types::ProblemDetails as utoipa::PartialSchema>::schema()
    });
    components.schemas.entry("FieldError".to_owned()).or_insert_with(|| {
        <api_types::FieldError as utoipa::PartialSchema>::schema()
    });

    // Stamp `x-audience` on every operation (`internal` for /v1/admin/*, `public` otherwise).
    for (path, item) in &mut api.paths.paths {
        let audience = if path.starts_with("/v1/admin/") {
            "internal"
        } else {
            "public"
        };
        let ext = |existing: &mut Option<utoipa::openapi::extensions::Extensions>| {
            let added = ExtensionsBuilder::new()
                .add("x-audience", json!(audience))
                .build();
            if let Some(prev) = existing.as_mut() {
                prev.merge(added);
            } else {
                *existing = Some(added);
            }
        };
        if let Some(op) = item.get.as_mut() {
            ext(&mut op.extensions);
        }
        if let Some(op) = item.post.as_mut() {
            ext(&mut op.extensions);
        }
        if let Some(op) = item.put.as_mut() {
            ext(&mut op.extensions);
        }
        if let Some(op) = item.patch.as_mut() {
            ext(&mut op.extensions);
        }
        if let Some(op) = item.delete.as_mut() {
            ext(&mut op.extensions);
        }
        if let Some(op) = item.head.as_mut() {
            ext(&mut op.extensions);
        }
    }

    api
}

/// Serves `GET /openapi.json`.
pub async fn openapi_json() -> Response {
    let mut resp = Response::new(axum::body::Body::from(OPENAPI_JSON.as_str()));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    resp
}

/// Serves `GET /openapi.yaml`.
pub async fn openapi_yaml() -> Response {
    let mut resp = Response::new(axum::body::Body::from(OPENAPI_YAML.as_str()));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/yaml; charset=utf-8"),
    );
    resp
}

/// Serves `GET /docs` (Scalar API Reference HTML).
pub async fn docs_html() -> impl IntoResponse {
    Html(DOCS_HTML)
}
