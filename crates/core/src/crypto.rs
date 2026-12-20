//! Cryptographic primitives, key/token formats, VFS path normalization, handle derivation,
//! MIME safety, RFC 5987 Content-Disposition building, download URL signing, ETag, and cursor helpers.

use api_types::{decode_cursor, encode_cursor, ApiKeyEnvironment, ContentDisposition, CursorError};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::str::FromStr;
use subtle::ConstantTimeEq;
use thiserror::Error;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

const BASE62_ALPHABET: &[u8; 62] =
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const API_KEY_PREFIX_LEN: usize = 8;
const API_KEY_SECRET_LEN: usize = 32;
const MAX_FILENAME_BYTES: usize = 255;
const MAX_HANDLE_LEN: usize = 32;

/// Errors returned by crypto, parsing, signing, and path sanitization helpers.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("invalid API key format")]
    InvalidApiKeyFormat,

    #[error("invalid path: {0}")]
    InvalidPath(&'static str),

    #[error("invalid download URL signature")]
    InvalidSignature,

    #[error("download URL has expired")]
    SignatureExpired,
}

// ---------------------------------------------------------------------------
// HMAC-SHA256, SHA-256 & constant-time comparison
// ---------------------------------------------------------------------------

/// Computes HMAC-SHA256 over `data` using `key`.
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(data);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

/// Constant-time byte slice equality check.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// Computes SHA-256 raw digest.
#[must_use]
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Computes lowercase hex-encoded SHA-256 digest.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256_bytes(data))
}

/// Validates a 64-character hexadecimal SHA-256 string and normalizes it to lowercase.
#[must_use]
pub fn normalize_sha256_hex(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

/// Derives a domain-separated session pepper from `API_KEY_PEPPER` when `SESSION_PEPPER` is unset.
#[must_use]
pub fn derive_session_pepper_hex(api_key_pepper: &str) -> String {
    hex::encode(hmac_sha256(
        api_key_pepper.as_bytes(),
        b"file-api:session-pepper:v1",
    ))
}

// ---------------------------------------------------------------------------
// Random tokens & API keys
// ---------------------------------------------------------------------------

/// Generates a random base62 string of `len` characters using rejection sampling.
#[must_use]
pub fn random_base62(len: usize) -> String {
    let mut rng = rand::rng();
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 1];
    while out.len() < len {
        rng.fill(&mut buf);
        if buf[0] < 248 {
            out.push(BASE62_ALPHABET[(buf[0] % 62) as usize] as char);
        }
    }
    out
}

/// Generates an opaque URL-safe base64 token from `num_bytes` random bytes.
#[must_use]
pub fn generate_opaque_token(num_bytes: usize) -> String {
    let mut bytes = vec![0u8; num_bytes];
    rand::rng().fill(&mut bytes[..]);
    URL_SAFE_NO_PAD.encode(&bytes)
}

/// Computes an RFC 7636 `S256` PKCE `code_challenge` for `verifier`.
#[must_use]
pub fn pkce_s256_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(sha256_bytes(verifier.as_bytes()))
}

/// Sanitizes a post-login redirect target so open redirects are impossible.
#[must_use]
pub fn sanitize_login_redirect(raw: Option<&str>) -> String {
    let Some(candidate) = raw.map(str::trim) else {
        return "/".to_owned();
    };
    if candidate.is_empty()
        || !candidate.starts_with('/')
        || candidate.starts_with("//")
        || candidate.contains('\\')
        || candidate.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return "/".to_owned();
    }
    candidate.to_owned()
}

/// Hashes an opaque session token with `HMAC-SHA256(session_pepper, token)`.
#[must_use]
pub fn hash_session_token(session_pepper: &[u8], raw_token: &str) -> Vec<u8> {
    hmac_sha256(session_pepper, raw_token.as_bytes()).to_vec()
}

/// Verifies a CSRF token in constant time.
#[must_use]
pub fn verify_csrf_token(expected: &str, provided: &str) -> bool {
    !expected.is_empty() && constant_time_eq(expected.as_bytes(), provided.as_bytes())
}

/// Parsed components of `fapi_{live|test}_{8_base62}_{32_base62}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedApiKey {
    pub environment: ApiKeyEnvironment,
    pub prefix: String,
    pub secret: String,
}

/// Newly generated API key with both one-time plaintext value and stored HMAC hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedApiKey {
    pub environment: ApiKeyEnvironment,
    pub prefix: String,
    pub full_key: String,
    pub secret_hash: Vec<u8>,
}

/// Generates a new API key in format `fapi_{live|test}_{8_base62}_{32_base62}`.
#[must_use]
pub fn generate_api_key(environment: ApiKeyEnvironment, pepper: &[u8]) -> GeneratedApiKey {
    let prefix = random_base62(API_KEY_PREFIX_LEN);
    let secret = random_base62(API_KEY_SECRET_LEN);
    let env_seg = environment.as_str();
    let full_key = format!("fapi_{env_seg}_{prefix}_{secret}");
    let secret_hash = hash_api_key_secret(pepper, &secret);
    GeneratedApiKey {
        environment,
        prefix,
        full_key,
        secret_hash,
    }
}

/// Parses and validates an API key string in format `fapi_{live|test}_{8_base62}_{32_base62}`.
pub fn parse_api_key(raw: &str) -> Result<ParsedApiKey, CryptoError> {
    let rest = raw
        .strip_prefix("fapi_")
        .ok_or(CryptoError::InvalidApiKeyFormat)?;
    let mut parts = rest.splitn(3, '_');
    let env_str = parts.next().ok_or(CryptoError::InvalidApiKeyFormat)?;
    let prefix = parts.next().ok_or(CryptoError::InvalidApiKeyFormat)?;
    let secret = parts.next().ok_or(CryptoError::InvalidApiKeyFormat)?;

    if parts.next().is_some() || secret.contains('_') {
        return Err(CryptoError::InvalidApiKeyFormat);
    }

    let environment =
        ApiKeyEnvironment::from_str(env_str).map_err(|_| CryptoError::InvalidApiKeyFormat)?;

    if prefix.len() != API_KEY_PREFIX_LEN || !prefix.bytes().all(is_base62) {
        return Err(CryptoError::InvalidApiKeyFormat);
    }
    if secret.len() != API_KEY_SECRET_LEN || !secret.bytes().all(is_base62) {
        return Err(CryptoError::InvalidApiKeyFormat);
    }

    Ok(ParsedApiKey {
        environment,
        prefix: prefix.to_owned(),
        secret: secret.to_owned(),
    })
}

/// Computes `HMAC-SHA256(pepper, secret)` for storing API key verifiers.
#[must_use]
pub fn hash_api_key_secret(pepper: &[u8], secret: &str) -> Vec<u8> {
    hmac_sha256(pepper, secret.as_bytes()).to_vec()
}

/// Verifies an API key secret against its stored HMAC hash in constant time.
#[must_use]
pub fn verify_api_key_secret(pepper: &[u8], secret: &str, expected_hash: &[u8]) -> bool {
    let computed = hmac_sha256(pepper, secret.as_bytes());
    constant_time_eq(&computed, expected_hash)
}

const fn is_base62(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

// ---------------------------------------------------------------------------
// VFS Path Normalization, `/me` Alias Resolution & User Handle Derivation
// ---------------------------------------------------------------------------

/// Normalizes an absolute virtual filesystem path (e.g., `/shared//docs/` -> `/shared/docs`, `/` -> `/`).
///
/// Rejects:
/// - empty paths or paths not starting with `/`
/// - null bytes or ASCII control characters
/// - backslashes (`\` or `%5c`)
/// - `.` or `..` segments (raw, URL-encoded `%2e%2e`, or double-encoded `%252e%252e`)
pub fn normalize_fs_path(raw: &str) -> Result<String, CryptoError> {
    if raw.is_empty() {
        return Err(CryptoError::InvalidPath("path must not be empty"));
    }
    if !raw.starts_with('/') {
        return Err(CryptoError::InvalidPath("path must start with '/'"));
    }
    validate_no_dangerous_chars(raw)?;

    // Check up to two URL-decoding passes to catch `%2e%2e`, `%252e%252e`, `%5c`, `%00`.
    let mut probe = raw.to_owned();
    for _ in 0..2 {
        let decoded = urlencoding::decode(&probe)
            .map_err(|_| CryptoError::InvalidPath("path contains invalid percent-encoding"))?
            .into_owned();
        if decoded == probe {
            break;
        }
        validate_no_dangerous_chars(&decoded)?;
        if contains_traversal_segment(&decoded) {
            return Err(CryptoError::InvalidPath(
                "path must not contain traversal segments",
            ));
        }
        probe = decoded;
    }

    if contains_traversal_segment(raw) {
        return Err(CryptoError::InvalidPath(
            "path must not contain traversal segments",
        ));
    }

    let segments: Vec<&str> = raw.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return Ok("/".to_owned());
    }
    Ok(format!("/{}", segments.join("/")))
}

/// Splits a normalized VFS path into `(parent_path, name)`.
///
/// - `"/"` -> `(None, "/")`
/// - `"/shared"` -> `(Some("/"), "shared")`
/// - `"/users/alice/docs"` -> `(Some("/users/alice"), "docs")`
#[must_use]
pub fn split_parent_and_name(normalized_path: &str) -> (Option<String>, String) {
    if normalized_path == "/" {
        return (None, "/".to_owned());
    }
    match normalized_path.rsplit_once('/') {
        Some(("", name)) => (Some("/".to_owned()), name.to_owned()),
        Some((parent, name)) => (Some(parent.to_owned()), name.to_owned()),
        None => (Some("/".to_owned()), normalized_path.to_owned()),
    }
}

/// Expands the `/me` convenience alias strictly on a segment boundary:
/// - `"/me"` -> `"/users/{handle}"`
/// - `"/me/docs/a.pdf"` -> `"/users/{handle}/docs/a.pdf"`
/// - `"/media/a.png"` -> unchanged (`"/media/a.png"`)
#[must_use]
pub fn resolve_me_path(normalized_path: &str, handle: &str) -> String {
    if normalized_path == "/me" {
        return format!("/users/{handle}");
    }
    if let Some(rest) = normalized_path.strip_prefix("/me/") {
        return format!("/users/{handle}/{rest}");
    }
    normalized_path.to_owned()
}

/// Segment-boundary-aware check for whether a normalized VFS path falls under a normalized directory prefix.
///
/// - `path_matches_dir_prefix("/users/alice", "/")` -> `true`
/// - `path_matches_dir_prefix("/users/alice/a.png", "/users/alice")` -> `true`
/// - `path_matches_dir_prefix("/users/alice", "/users/alice")` -> `true`
/// - `path_matches_dir_prefix("/users/alice2", "/users/alice")` -> `false`
#[must_use]
pub fn path_matches_dir_prefix(normalized_path: &str, normalized_prefix: &str) -> bool {
    if normalized_prefix == "/" {
        return normalized_path.starts_with('/');
    }
    if normalized_path == normalized_prefix {
        return true;
    }
    normalized_path
        .strip_prefix(normalized_prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Returns true if `ancestor_dir` is a strict ancestor directory of `descendant_path`.
#[must_use]
pub fn is_strict_ancestor(ancestor_dir: &str, descendant_path: &str) -> bool {
    ancestor_dir != descendant_path && path_matches_dir_prefix(descendant_path, ancestor_dir)
}

/// Lists all ancestor directory paths of `normalized_path` from `/` down to `normalized_path` inclusive.
///
/// Example: `"/users/alice/a"` -> `["/", "/users", "/users/alice", "/users/alice/a"]`.
#[must_use]
pub fn ancestor_paths(normalized_path: &str) -> Vec<String> {
    if normalized_path == "/" {
        return vec!["/".to_owned()];
    }
    let mut out = vec!["/".to_owned()];
    let mut acc = String::new();
    for seg in normalized_path.split('/').filter(|s| !s.is_empty()) {
        acc.push('/');
        acc.push_str(seg);
        out.push(acc.clone());
    }
    out
}

/// Derives a clean lowercase ASCII directory handle from an email address (or fallback text).
/// Collisions are resolved by the caller via DB uniqueness checks (e.g., appending `-2`, `-3`).
#[must_use]
pub fn derive_handle(email: &str, fallback: &str) -> String {
    let local = email.split_once('@').map_or(email, |(l, _)| l);
    let slug = slugify_ascii(local);
    if !slug.is_empty() {
        return slug;
    }
    let fb = slugify_ascii(fallback);
    if !fb.is_empty() {
        fb
    } else {
        "user".to_owned()
    }
}

fn slugify_ascii(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(MAX_HANDLE_LEN));
    let mut last_dash = false;
    for ch in input.chars() {
        if out.len() >= MAX_HANDLE_LEN {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !out.is_empty() && !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

fn validate_no_dangerous_chars(s: &str) -> Result<(), CryptoError> {
    for ch in s.chars() {
        if ch == '\0' || ch.is_control() {
            return Err(CryptoError::InvalidPath(
                "path must not contain control or null characters",
            ));
        }
        if ch == '\\' {
            return Err(CryptoError::InvalidPath("path must not contain backslashes"));
        }
    }
    Ok(())
}

fn contains_traversal_segment(s: &str) -> bool {
    s.split('/').any(|seg| seg == "." || seg == "..")
}

/// Sanitizes a user-supplied filename for safe HTTP `Content-Disposition` headers.
#[must_use]
pub fn sanitize_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let cleaned: String = base
        .chars()
        .filter(|&ch| !ch.is_control() && ch != '"' && ch != ';' && ch != '\0')
        .collect();
    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() {
        return "download".to_owned();
    }
    if trimmed.len() <= MAX_FILENAME_BYTES {
        return trimmed.to_owned();
    }
    let mut end = MAX_FILENAME_BYTES;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let truncated = trimmed[..end].trim();
    if truncated.is_empty() {
        "download".to_owned()
    } else {
        truncated.to_owned()
    }
}

// ---------------------------------------------------------------------------
// MIME Inference, Compatibility & XSS-safe Content-Disposition
// ---------------------------------------------------------------------------

/// Extracts the normalized MIME type essence (lowercase, parameters stripped).
#[must_use]
pub fn normalize_mime_essence(content_type: &str) -> String {
    content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

/// Resolves an optional `content_type`, inferring from `path` via `mime_guess` when absent
/// and falling back to `"application/octet-stream"`.
#[must_use]
pub fn resolve_content_type(path: &str, provided: Option<&str>) -> Option<String> {
    match provided.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let essence = normalize_mime_essence(raw);
            if essence.is_empty() || !essence.contains('/') {
                None
            } else {
                Some(essence)
            }
        }
        None => Some(
            mime_guess::from_path(path)
                .first_or_octet_stream()
                .essence_str()
                .to_ascii_lowercase(),
        ),
    }
}

/// Checks whether the object's stored `Content-Type` matches the declared `Content-Type`.
#[must_use]
pub fn mime_compatible(declared: &str, actual: Option<&str>) -> bool {
    let Some(actual) = actual else {
        return false;
    };
    let expected_essence = normalize_mime_essence(declared);
    let actual_essence = normalize_mime_essence(actual);
    !expected_essence.is_empty() && expected_essence == actual_essence
}

/// Returns true only for MIME types safe to serve `inline` on the isolated download origin.
#[must_use]
pub fn is_safe_inline_mime(content_type: &str) -> bool {
    let essence = normalize_mime_essence(content_type);
    match essence.as_str() {
        "image/png"
        | "image/jpeg"
        | "image/webp"
        | "image/gif"
        | "image/avif"
        | "application/pdf"
        | "text/plain" => true,
        _ if essence.starts_with("audio/") || essence.starts_with("video/") => {
            let subtype = essence.split_once('/').map_or("", |(_, s)| s);
            !subtype.is_empty()
                && !subtype.contains("xml")
                && !subtype.contains("html")
                && !subtype.contains("script")
                && !subtype.contains("svg")
        }
        _ => false,
    }
}

/// Computes the effective content disposition enforcing Stored-XSS defenses.
#[must_use]
pub fn effective_disposition(
    requested: ContentDisposition,
    content_type: &str,
    same_origin: bool,
) -> ContentDisposition {
    if same_origin {
        return ContentDisposition::Attachment;
    }
    match requested {
        ContentDisposition::Inline if is_safe_inline_mime(content_type) => {
            ContentDisposition::Inline
        }
        _ => ContentDisposition::Attachment,
    }
}

/// Builds an RFC 5987-compliant `Content-Disposition` header value.
#[must_use]
pub fn build_content_disposition(disposition: ContentDisposition, filename: &str) -> String {
    let safe = sanitize_filename(filename);
    let ascii_fallback: String = safe
        .chars()
        .map(|ch| {
            if ch.is_ascii() && (ch.is_ascii_alphanumeric() || " .-_()[]".contains(ch)) {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let fallback = if ascii_fallback.trim().is_empty() {
        "download".to_owned()
    } else {
        ascii_fallback
    };
    let encoded = urlencoding::encode(&safe);
    format!(
        "{}; filename=\"{}\"; filename*=UTF-8''{}",
        disposition.as_str(),
        fallback,
        encoded
    )
}

// ---------------------------------------------------------------------------
// Isolated download URL HMAC signer (:8081/c/{node_id})
// ---------------------------------------------------------------------------

/// Signed query fields authenticating isolated download requests (`/c/{node_id}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedDownloadParams {
    pub node_id: Uuid,
    pub version_id: Option<String>,
    pub exp: i64,
    pub disp: ContentDisposition,
    pub filename: String,
}

/// HMAC-SHA256 signer for isolated download URLs using dedicated `DOWNLOAD_SIGNING_SECRET`.
#[derive(Clone)]
pub struct DownloadUrlSigner {
    secret: Vec<u8>,
}

impl std::fmt::Debug for DownloadUrlSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DownloadUrlSigner")
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl DownloadUrlSigner {
    #[must_use]
    pub fn new(secret: impl Into<Vec<u8>>) -> Self {
        Self {
            secret: secret.into(),
        }
    }

    #[must_use]
    pub fn sign(&self, params: &SignedDownloadParams) -> String {
        let payload = canonical_download_payload(params);
        let mac = hmac_sha256(&self.secret, &payload);
        URL_SAFE_NO_PAD.encode(mac)
    }

    pub fn verify(
        &self,
        params: &SignedDownloadParams,
        provided_sig: &str,
        now_unix: i64,
    ) -> Result<(), CryptoError> {
        let payload = canonical_download_payload(params);
        let expected_mac = hmac_sha256(&self.secret, &payload);
        let provided_mac = URL_SAFE_NO_PAD
            .decode(provided_sig)
            .map_err(|_| CryptoError::InvalidSignature)?;
        if !constant_time_eq(&expected_mac, &provided_mac) {
            return Err(CryptoError::InvalidSignature);
        }
        if params.exp < now_unix {
            return Err(CryptoError::SignatureExpired);
        }
        Ok(())
    }

    #[must_use]
    pub fn build_download_url(&self, base_url: &str, params: &SignedDownloadParams) -> String {
        let base = base_url.trim_end_matches('/');
        let safe_name = sanitize_filename(&params.filename);
        let canonical = SignedDownloadParams {
            node_id: params.node_id,
            version_id: params.version_id.clone(),
            exp: params.exp,
            disp: params.disp,
            filename: safe_name,
        };
        let sig = self.sign(&canonical);
        let mut query = String::new();
        if let Some(v) = &canonical.version_id {
            query.push_str("v=");
            query.push_str(&urlencoding::encode(v));
            query.push('&');
        }
        query.push_str("exp=");
        query.push_str(&canonical.exp.to_string());
        query.push_str("&disp=");
        query.push_str(canonical.disp.as_str());
        query.push_str("&filename=");
        query.push_str(&urlencoding::encode(&canonical.filename));
        query.push_str("&sig=");
        query.push_str(&sig);

        format!("{base}/c/{}?{query}", canonical.node_id)
    }
}

fn canonical_download_payload(params: &SignedDownloadParams) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(b"file-api:dl:v1\0");
    write_len_prefixed(&mut buf, params.node_id.as_bytes());
    match &params.version_id {
        Some(v) => {
            buf.push(1);
            write_len_prefixed(&mut buf, v.as_bytes());
        }
        None => {
            buf.push(0);
        }
    }
    buf.extend_from_slice(&params.exp.to_be_bytes());
    write_len_prefixed(&mut buf, params.disp.as_str().as_bytes());
    write_len_prefixed(&mut buf, params.filename.as_bytes());
    buf
}

fn write_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("signed field fits in u32");
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

// ---------------------------------------------------------------------------
// Strong ETag & directory listing cursor helpers
// ---------------------------------------------------------------------------

/// Formats a strong opaque ETag for a VFS node resource.
#[must_use]
pub fn format_node_etag(node_id: Uuid, version: i32) -> String {
    format!("\"node-{node_id}-v{version}\"")
}

/// Strong ETag comparison for `If-Match` preconditions.
#[must_use]
pub fn strong_etag_matches(header_value: &str, current_etag: &str) -> bool {
    let current = current_etag.trim();
    if current.is_empty() || current.starts_with("W/") {
        return false;
    }
    header_value.split(',').any(|candidate| {
        let cand = candidate.trim();
        cand == "*" || (!cand.starts_with("W/") && cand == current)
    })
}

/// Weak-tolerant ETag comparison for `If-None-Match` conditional GETs (`304`).
#[must_use]
pub fn weak_etag_matches(header_value: &str, current_etag: &str) -> bool {
    let norm_current = strip_weak_prefix(current_etag.trim());
    if norm_current.is_empty() {
        return false;
    }
    header_value.split(',').any(|candidate| {
        let cand = candidate.trim();
        cand == "*" || strip_weak_prefix(cand) == norm_current
    })
}

fn strip_weak_prefix(s: &str) -> &str {
    s.strip_prefix("W/").unwrap_or(s)
}

/// Keyset cursor payload for directory listings ordered by `(kind ASC, name ASC)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsListCursor {
    pub kind: String,
    pub name: String,
}

impl FsListCursor {
    #[must_use]
    pub fn new(kind: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            name: name.into(),
        }
    }

    pub fn encode(&self) -> Result<String, CursorError> {
        encode_cursor(self)
    }

    pub fn decode(token: &str) -> Result<Self, CursorError> {
        decode_cursor(token)
    }
}
