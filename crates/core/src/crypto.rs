//! Cryptographic primitives, key/token formats, path normalization, MIME safety,
//! RFC 5987 Content-Disposition building, download URL signing, ETag, and cursor helpers.

use api_types::{decode_cursor, encode_cursor, ApiKeyEnvironment, ContentDisposition, CursorError};
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::Argon2;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Utc};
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

/// Errors returned by crypto, parsing, signing, and path sanitization helpers.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("password hashing failed: {0}")]
    PasswordHash(String),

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
// Password hashing (Argon2id)
// ---------------------------------------------------------------------------

/// Hashes a plaintext password using Argon2id with a random per-password salt.
pub fn hash_password(password: &str) -> Result<String, CryptoError> {
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|h| h.to_string())
        .map_err(|e| CryptoError::PasswordHash(e.to_string()))
}

/// Verifies a plaintext password against an Argon2 PHC string hash.
#[must_use]
pub fn verify_password(password: &str, phc_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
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

/// Generates a random base62 string of `len` characters using the CSPRNG-seeded thread RNG.
/// Uses rejection sampling to avoid modulo bias.
#[must_use]
pub fn random_base62(len: usize) -> String {
    let mut rng = rand::rng();
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 1];
    // 62 * 4 = 248; reject bytes >= 248 for uniform distribution.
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
// Path normalization & filename sanitization
// ---------------------------------------------------------------------------

/// Normalizes a logical object path and rejects traversal attacks.
///
/// Rejects:
/// - empty paths after normalization
/// - null bytes or ASCII control characters
/// - backslashes (`\` or `%5c`)
/// - leading `/`
/// - `.` or `..` segments (raw, URL-encoded `%2e%2e`, or double-encoded `%252e%252e`)
///
/// Duplicate internal slashes (`a//b`) are collapsed to `a/b`, and trailing slashes are stripped.
pub fn normalize_object_path(raw: &str) -> Result<String, CryptoError> {
    if raw.is_empty() {
        return Err(CryptoError::InvalidPath("path must not be empty"));
    }
    if raw.starts_with('/') {
        return Err(CryptoError::InvalidPath("path must not start with '/'"));
    }
    validate_no_dangerous_chars(raw)?;

    // Check up to two URL-decoding passes to catch `%2e%2e` and double-encoded `%252e%252e`.
    let mut probe = raw.to_owned();
    for _ in 0..2 {
        let decoded = urlencoding::decode(&probe)
            .map_err(|_| CryptoError::InvalidPath("path contains invalid percent-encoding"))?
            .into_owned();
        if decoded == probe {
            break;
        }
        validate_no_dangerous_chars(&decoded)?;
        if decoded.starts_with('/') {
            return Err(CryptoError::InvalidPath(
                "decoded path must not start with '/'",
            ));
        }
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
        return Err(CryptoError::InvalidPath("path must not be empty"));
    }
    Ok(segments.join("/"))
}

/// Normalizes an API key `allowed_prefixes` entry.
/// Empty string or `"*"` normalizes to `""` (meaning any path in allowed buckets).
pub fn normalize_prefix(raw: &str) -> Result<String, CryptoError> {
    if raw.is_empty() || raw == "*" {
        return Ok(String::new());
    }
    normalize_object_path(raw)
}

/// Checks whether a normalized object path is permitted by a normalized prefix rule.
/// Matching is segment-boundary-aware so `uploads` allows `uploads/a.png` but NOT `uploads-evil/a.png`.
#[must_use]
pub fn path_matches_prefix(path: &str, normalized_prefix: &str) -> bool {
    if normalized_prefix.is_empty() {
        return true;
    }
    if path == normalized_prefix {
        return true;
    }
    if let Some(rest) = path.strip_prefix(normalized_prefix) {
        return rest.starts_with('/');
    }
    false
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
///
/// Strips directory components (`/` and `\`), control characters, quotes, and semicolons,
/// truncates to 255 UTF-8 bytes, and falls back to `"download"` if empty.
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
// MIME allowlist & XSS-safe Content-Disposition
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

/// Returns true if `content_type` matches an allowlist pattern (`image/png`, `image/*`, `*/*`).
#[must_use]
pub fn mime_matches_allowlist(content_type: &str, allowlist: &[String]) -> bool {
    let essence = normalize_mime_essence(content_type);
    if essence.is_empty() || !essence.contains('/') {
        return false;
    }
    let Some((req_type, _)) = essence.split_once('/') else {
        return false;
    };
    allowlist.iter().any(|raw_pat| {
        let pat = normalize_mime_essence(raw_pat);
        if pat == "*/*" {
            return true;
        }
        if let Some(pat_type) = pat.strip_suffix("/*") {
            return req_type == pat_type;
        }
        essence == pat
    })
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
/// Active content (`text/html`, `image/svg+xml`, `javascript`, `xml`, etc.) is always denied.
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
///
/// - Same-origin API responses (`same_origin == true`) ALWAYS return `Attachment`.
/// - Active/non-allowlisted MIME types ALWAYS return `Attachment`, even on the isolated download origin.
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

/// Builds an RFC 5987-compliant `Content-Disposition` header value with sanitized ASCII fallback
/// and UTF-8 `filename*`.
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
// Isolated download URL HMAC signer (:8081/c/{file_id})
// ---------------------------------------------------------------------------

/// Signed query fields authenticating isolated download requests (`/c/{file_id}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedDownloadParams {
    pub file_id: Uuid,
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

    /// Computes a URL-safe base64 HMAC signature covering every field with length framing.
    #[must_use]
    pub fn sign(&self, params: &SignedDownloadParams) -> String {
        let payload = canonical_download_payload(params);
        let mac = hmac_sha256(&self.secret, &payload);
        URL_SAFE_NO_PAD.encode(mac)
    }

    /// Verifies signature (constant-time) and expiration timestamp.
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

    /// Builds a complete signed URL rooted at `base_url` (e.g. `http://localhost:8081`).
    #[must_use]
    pub fn build_download_url(&self, base_url: &str, params: &SignedDownloadParams) -> String {
        let base = base_url.trim_end_matches('/');
        let safe_name = sanitize_filename(&params.filename);
        let canonical = SignedDownloadParams {
            file_id: params.file_id,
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

        format!("{base}/c/{}?{query}", canonical.file_id)
    }
}

fn canonical_download_payload(params: &SignedDownloadParams) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(b"file-api:dl:v1\0");
    write_len_prefixed(&mut buf, params.file_id.as_bytes());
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
// Strong ETag & keyset cursor helpers
// ---------------------------------------------------------------------------

/// Formats a strong opaque ETag for a bucket resource.
#[must_use]
pub fn format_bucket_etag(bucket_id: Uuid, version: i32) -> String {
    format!("\"bkt-{bucket_id}-v{version}\"")
}

/// Formats a strong opaque ETag for a file resource.
#[must_use]
pub fn format_file_etag(file_id: Uuid, version: i32) -> String {
    format!("\"file-{file_id}-v{version}\"")
}

/// Strong ETag comparison for `If-Match` preconditions.
/// Rejects weak ETags (`W/...`). Supports `*` and comma-separated lists.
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
/// Supports `*`, comma-separated lists, and strips optional `W/` prefixes.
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

/// Keyset cursor payload for file listing ordered by `(created_at DESC, id DESC)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileCursor {
    pub created_at: DateTime<Utc>,
    pub id: Uuid,
}

impl FileCursor {
    #[must_use]
    pub const fn new(created_at: DateTime<Utc>, id: Uuid) -> Self {
        Self { created_at, id }
    }

    pub fn encode(&self) -> Result<String, CursorError> {
        encode_cursor(self)
    }

    pub fn decode(token: &str) -> Result<Self, CursorError> {
        decode_cursor(token)
    }
}
